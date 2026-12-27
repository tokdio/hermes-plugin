"""Can somebody outside take over what GitHub Actions runs? zizmor reads workflows and actions."""

import re
import shutil
import tempfile
from pathlib import Path

from . import codetext, scanners
from .checked import Checked
from .findings import finding
from .process import AuditFailed, ProgramFailed, run

UNSAFE = "workflow/unsafe"
NO_INPUTS = 3  # zizmor's exit code when it could not parse any file it was given.
_COPIED = r"(\.github/workflows/\d+\.yml|a\d+/action\.yml)"
_COMPLETED = re.compile(r"completed \S*?" + _COPIED + r"$", re.MULTILINE)

# No rule for a password in the file: a new scan would call that repaired while the password still works.
# zizmor's name of the rule -> what a person is told. Only results it is highly sure of are used.
RULES = {
    "template-injection": {
        "severity": "high",
        "title": "Text from outside can run as a command in your build",
        "why": "A step puts a value straight into a command. Somebody who can choose that value, for example in a title, "
               "can make your build run their own commands.",
        "what_to_do": "Ask your coding agent to hand the value to the step as an environment variable and to use the "
                      "variable inside quotes.",
    },
    "excessive-permissions": {
        "severity": "medium",
        "title": "A build has more rights than it needs",
        "why": "A workflow gives a job rights to your repository that it may not need. If a step or an outside tool in "
               "that job is taken over, it can use them.",
        "what_to_do": "Ask your coding agent to give each job only the permissions it needs, on that job and not "
                      "for the whole workflow.",
    },
    "secrets-inherit": {
        "severity": "medium",
        "title": "All your secrets are handed to another workflow",
        "why": "One workflow passes every secret on to another one, also those the other one has no use for.",
        "what_to_do": "Ask your coding agent to name only the secrets the other workflow needs.",
    },
    "overprovisioned-secrets": {
        "severity": "medium",
        "title": "All your secrets are put into one build step",
        "why": "A workflow reads the whole set of secrets at once. Whatever runs there can see every one of them.",
        "what_to_do": "Ask your coding agent to pass only the secrets that are needed, each by its name.",
    },
    "artipacked": {
        "severity": "high",
        "title": "A build may publish its own access key",
        "why": "The checkout step leaves an access key in the folder, and a later step uploads files that may include it.",
        "what_to_do": "Ask your coding agent to set persist-credentials to false on the checkout step and to upload "
                      "only the files that are needed.",
    },
    "bot-conditions": {
        "severity": "medium",
        "title": "A check for a trusted bot can be fooled",
        "why": "A step runs only for a bot, but the way it checks who that is can be tricked by another person.",
        "what_to_do": "Ask your coding agent to check who opened the pull request, not who acted last.",
    },
}


def _is_wanted(path):
    if codetext.is_test(path):
        return False
    folder, _, name = path.rpartition("/")
    return name in ("action.yml", "action.yaml") or folder == ".github/workflows" and name.endswith((".yml", ".yaml"))


def look(code, deadline):
    not_read = []
    texts = dict(codetext.texts(codetext.own_files(code.folder, _is_wanted), not_read, deadline))
    if not texts:
        return Checked(result="nothing-to-scan", note="no GitHub Actions files", not_read=not_read)
    if shutil.which("zizmor") is None:
        return Checked(result="not-run", note=f"zizmor is not installed. Install it: {scanners.INSTALL_HINTS['zizmor']}")
    version = scanners.version_of("zizmor", ["--version"], deadline).removeprefix("zizmor").strip()
    wrapper, isolated_by = scanners.isolation()
    with tempfile.TemporaryDirectory(prefix="tokdio-zizmor-") as scratch:
        copy, log, paths = Path(scratch, "code"), Path(scratch, "log"), {}
        for number, (path, text) in enumerate(texts.items()):
            is_action = path.rpartition("/")[2].startswith("action.")
            name = f"a{number}/action.yml" if is_action else f".github/workflows/{number}.yml"
            paths[name] = path
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            (copy / name).write_text(text, encoding="utf-8", newline="")
        command = [
            *wrapper, "zizmor", "--offline", "--no-config", "--no-ignores", "--no-exit-codes", "--no-progress",
            "--color=never", "--collect=all", "--persona=pedantic", "--format=json-v1", ".",
        ]
        try:
            # What it says beside the result names the files it really audited. It stays in the scratch folder.
            output = run("zizmor", ["sh", "-c", '"$@" 2>"$0"', str(log), *command],
                         deadline=deadline, time_limit=scanners.SCAN_TIME_LIMIT_SECONDS, cwd=copy)
        except ProgramFailed as failure:
            if failure.error_output or f"exit code {NO_INPUTS}" not in str(failure):
                raise
            output = b"[]"
        audited = set(_COMPLETED.findall(log.read_text(errors="replace")))
    read = sorted(paths[name] for name in audited if name in paths)
    not_read += sorted(set(paths.values()) - set(read))
    return Checked(_findings(scanners.report_of("zizmor", output), paths), {UNSAFE: read}, not_read,
                   version=version, isolation=isolated_by)


def _findings(report, paths):
    """One finding for a rule and a file, at its first place."""
    first = {}
    try:
        for each in report:
            rule = each["ident"]
            if rule not in RULES or each["determinations"]["confidence"] != "High":
                continue
            place = next(at for at in each["locations"] if at["symbolic"]["kind"] == "Primary")
            annotation = place["symbolic"]["annotation"]
            # A right to read everything changes nothing in the repository.
            if rule == "excessive-permissions" and "read-all" in annotation:
                continue
            # The pedantic persona is asked for one thing only: zizmor files every right to write
            # given to a workflow of one job there. Its other such results are not told.
            if each["determinations"]["persona"] != "Regular" and "write-all" not in annotation:
                continue
            name = re.search(_COPIED + "$", place["symbolic"]["key"]["Local"]["verbatim_path"]).group()
            key, line = (paths[name], rule), place["concrete"]["location"]["start_point"]["row"] + 1
            first[key] = min(line, first.get(key, line))
    except (KeyError, TypeError, AttributeError, StopIteration):
        raise AuditFailed("zizmor gave output that cannot be read") from None
    return [
        finding("code", UNSAFE, rule, path, line, **RULES[rule])
        for (path, rule), line in sorted(first.items())
    ]
