"""Does the Python code hand outside input too much power? Bandit reads it; nothing is run."""

import shutil
import tempfile
from pathlib import Path

from . import codetext, scanners
from .checked import Checked
from .findings import finding
from .process import AuditFailed, run

RISKY_CODE = "python/risky-code"

# B608, a query built from text, is not here: on our own code each of its four finds was fixed text.
# subject, severity, title, why, what_to_do
RULES = {
    "B201": (
        "B201 flask debug mode", "high", "The web app is started with debug mode on",
        "Flask debug mode shows the inner workings of the app when an error happens, and can let a visitor run commands on the server.",
        "Ask your coding agent to switch debug mode off, or to allow it only on a developer's own computer.",
    ),
    "B602": (
        "B602 subprocess with shell", "high", "A system command is run through a shell",
        "The command is not fixed text. If any part of it comes from a person using the app, they could run commands of their own.",
        "Ask your coding agent to pass the command as a list of parts without a shell. If no part can come from outside, "
        "leave this finding with that reason.",
    ),
    "B605": (
        "B605 command through a shell", "high", "A system command is run through a shell",
        "The command is not fixed text. If any part of it comes from a person using the app, they could run commands of their own.",
        "Ask your coding agent to run the command as a list of parts without a shell. If no part can come from outside, "
        "leave this finding with that reason.",
    ),
    "B506": (
        "B506 unsafe yaml load", "medium", "A YAML file is read in a way that can run code",
        "If the file or text comes from somebody else, reading it this way can let them run commands on your computer.",
        "Ask your coding agent to use yaml.safe_load instead.",
    ),
    "B501": (
        "B501 certificate check off", "high", "A secure connection does not check who is on the other end",
        "With the certificate check off, somebody between the app and the other server can read and change what is sent.",
        "Ask your coding agent to switch the certificate check back on. If the other server has its own certificate, "
        "the app can be told to trust that one.",
    ),
    "B307": (
        "B307 eval", "medium", "Text is run as code with eval",
        "If any part of the text comes from a person using the app, they could run code of their own.",
        "Ask your coding agent to replace eval with something that only reads values, such as ast.literal_eval. "
        "If the text is always fixed, leave this finding with that reason.",
    ),
    "B102": (
        "B102 exec", "medium", "Text is run as code with exec",
        "If any part of the text comes from a person using the app, they could run code of their own.",
        "Ask your coding agent to do the same without exec. If the text is always fixed, leave this finding with that reason.",
    ),
    "B202": (
        "B202 unsafe tar unpacking", "medium", "An archive is unpacked without checking where its files go",
        "A prepared archive from somebody else could write files outside the folder meant for it.",
        'Ask your coding agent to unpack with filter="data".',
    ),
}


def _is_wanted(path):
    return path.endswith(".py") and not codetext.is_test(path)


def look(code, deadline):
    wanted, not_read = [], []
    wrapper, isolated_by = scanners.isolation()
    with tempfile.TemporaryDirectory(prefix="tokdio-bandit-") as scratch:
        copy = Path(scratch, "code")
        copy.mkdir()
        # Only the .py files go along, so bandit meets no .bandit settings of the audited code.
        for path, _ in codetext.texts(codetext.own_files(code.folder, _is_wanted), not_read, deadline):
            wanted.append(path)
            target = copy / path
            target.parent.mkdir(parents=True, exist_ok=True)
            # Byte for byte, so that an encoding named in the file still holds.
            shutil.copyfile(Path(code.folder, path), target)
        if not wanted:
            return Checked(result="nothing-to-scan", note="no Python files to read", not_read=not_read)
        if shutil.which("bandit") is None:
            return Checked(result="not-run", note=f"bandit is not installed. Install it: {scanners.INSTALL_HINTS['bandit']}")
        output = run("bandit", [
            *wrapper, "bandit", "--ignore-nosec", "--exit-zero", "--quiet", "--format", "json",
            # Bandit's own list of folders to leave out is replaced by none.
            "--exclude", "", "--tests", ",".join(RULES), "--recursive", "code",
        ], deadline=deadline, time_limit=scanners.SCAN_TIME_LIMIT_SECONDS, cwd=scratch)
    report = scanners.report_of("bandit", output)

    def named(name):
        return Path(name).relative_to("code").as_posix()

    try:
        unparsed = {named(each["filename"]) for each in report["errors"]}
        seen = {named(name) for name in report["metrics"] if name != "_totals"}
        places = sorted(
            (named(each["filename"]), each["test_id"], int(each["line_number"])) for each in report["results"]
            if "LOW" not in (each["issue_severity"], each["issue_confidence"])
        )
    except (KeyError, TypeError, ValueError):
        raise AuditFailed("bandit gave output that cannot be read") from None
    read = [path for path in wanted if path in seen and path not in unparsed]
    found = {}
    for path, rule, line in places:
        if (path, rule) not in found:
            subject, severity, title, why, what_to_do = RULES[rule]
            found[path, rule] = finding(
                "code", RISKY_CODE, subject, path, line, severity, title, why=why, what_to_do=what_to_do,
            )
    version = scanners.version_of("bandit", ["--version"], deadline).removeprefix("bandit").strip()
    return Checked(
        list(found.values()), {RISKY_CODE: read}, not_read + sorted(set(wanted) - set(read)),
        version=version, isolation=isolated_by,
    )
