"""Does anything check a change before it is merged, and can that check fail?

Workflows are YAML, which Python's standard library cannot read. Trivy can, offline, and it is
here anyway: a rule of one line makes it hand back each file as JSON."""

import json
import re
import tempfile
from pathlib import Path

from . import codetext, scanners
from .checked import Checked
from .findings import finding
from .process import run

NONE, CANNOT_FAIL, BUILD_IGNORES = (
    "checks/none-on-pull-requests", "checks/cannot-fail", "checks/build-ignores-errors"
)
WORKFLOW_FOLDERS = (".github/workflows", ".forgejo/workflows", ".gitea/workflows")
OTHER_SERVICES = {
    ".gitlab-ci.yml": "GitLab CI", ".circleci/config.yml": "CircleCI", "Jenkinsfile": "Jenkins",
    ".travis.yml": "Travis CI", "azure-pipelines.yml": "Azure Pipelines", "bitbucket-pipelines.yml": "Bitbucket Pipelines",
    ".buildkite": "Buildkite", ".woodpecker.yml": "Woodpecker", ".woodpecker": "Woodpecker", ".drone.yml": "Drone",
    "codemagic.yaml": "Codemagic", "bitrise.yml": "Bitrise", ".semaphore/semaphore.yml": "Semaphore",
}
YAML_AS_JSON = """# METADATA
# title: yaml as json
# custom:
#   id: KATA-0001
#   severity: LOW
#   input:
#     selector:
#     - type: yaml
package user.yaml_as_json

import rego.v1

deny contains res if {
	res := result.new(json.marshal(input), {})
}
"""

CHECKING_WORD = re.compile(
    r"(?<![\w./-])(tests?|lint|eslint|tsc|type-?check|check|rspec|pytest|unittest|jest|vitest|playwright|cypress|"
    r"rubocop|ruff|mypy|pyright|brakeman|audit|clippy|vet|golangci-lint|govulncheck|biome|build)(?![\w-]*[./=])\b", re.IGNORECASE
)
# Programs that start another by name, as in "npm run lint".
STARTERS = frozenset((
    "npm", "pnpm", "yarn", "bun", "bunx", "npx", "bundle", "make", "just", "rake", "rails", "go", "cargo", "uv", "uvx",
    "poetry", "python", "python3", "mvn", "mvnw", "gradle", "gradlew", "dotnet", "task", "mise", "composer", "flutter", "dart",
    "mix", "deno", "turbo", "nx", "swift", "xcodebuild",
))
CHECKING_SCRIPT = re.compile(r"(^|[-_.])(tests?|lint|check|verify)([-_.]|$)", re.IGNORECASE)
KEEPS_ITS_OUTPUT = re.compile(r"(?<![\d&])>{1,2}\s*(?!/dev/null|&)\S")
HERE_DOCUMENT = re.compile(r"(?<!<)<<-?\s*(['\"]?)([^\s'\"<>|&;()]+)\1")
MOST_CHARACTERS_OF_A_COMMAND = 10_000
THROWN_AWAY = re.compile(r"\|\|\s*(true|:|exit\s+0|echo\b[^|&;)}]*+|/bin/true)\s*(;|&&|$|\)|\})")
SCRIPT_THAT_CHECKS = re.compile(r"^(tests?|lint|type-?check|check|check-types|build|ci|verify|validate)(:|$)", re.IGNORECASE)
NEXT_SETTING = re.compile(r"\b(ignoreBuildErrors|ignoreDuringBuilds)\s*:\s*true\b")
CHECKED_ELSEWHERE = {
    "ignoreBuildErrors": re.compile(r"\btsc\b|type-?check|check-types|check:types", re.IGNORECASE),
    "ignoreDuringBuilds": re.compile(r"\blint\b|eslint|biome", re.IGNORECASE),
}

GREEN_ANYWAY = "The result of this command is thrown away, so the check stays green even when it finds a problem."
LET_IT_FAIL = ("Take away the part that hides the failure ({hidden}), run it once, and repair what it then shows. "
               "If it only gives a hint and is not meant to stop anything, leave this finding with that reason.")


def _workflows(folder, deadline):
    """({path: (workflow, its text)}, paths that could not be read, version, isolation)."""
    root, not_read = Path(folder), []
    files = [
        (path.relative_to(root).as_posix(), path) for place in WORKFLOW_FOLDERS
        for path in sorted((root / place).glob("*.y*ml")) if path.is_file()
    ]
    texts = dict(codetext.texts(files, not_read, deadline))
    if not texts:
        return {}, not_read, "", "read-only"
    paths = list(texts)
    scanners.require_tools("trivy")
    wrapper, isolated_by = scanners.isolation()
    with tempfile.TemporaryDirectory(prefix="tokdio-workflows-") as scratch:
        nothing, rules, copy = Path(scratch, "empty"), Path(scratch, "rules"), Path(scratch, "copy")
        nothing.write_text("")
        rules.mkdir()
        (rules / "yaml.rego").write_text(YAML_AS_JSON)
        copy.mkdir()
        for number, path in enumerate(paths):
            (copy / f"{number}.yaml").write_text(texts[path], encoding="utf-8", newline="")
        output = run("trivy", [
            *wrapper, "trivy", "fs", "--scanners", "misconfig", "--misconfig-scanners", "yaml",
            "--config-check", str(rules), "--check-namespaces", "user", "--skip-check-update", "--offline-scan",
            "--skip-version-check", "--disable-telemetry", "--ignorefile", str(nothing), "--config", str(nothing),
            "--cache-dir", str(Path(scratch) / "cache"), "--format", "json", "--quiet", str(copy),
        ], deadline=deadline, time_limit=scanners.SCAN_TIME_LIMIT_SECONDS, cwd=scratch)
    read = {}
    for result in scanners.report_of("trivy", output).get("Results") or []:
        documents = [json.loads(each["Message"]) for each in result.get("Misconfigurations") or [] if each["ID"] == "KATA-0001"]
        if len(documents) == 1 and _is_a_workflow(documents[0]):
            path = paths[int(Path(result["Target"]).stem)]
            read[path] = documents[0], texts[path]
    return read, not_read + sorted(set(paths) - set(read)), scanners.version_of("trivy", ["--version"], deadline), isolated_by


def _is_a_workflow(document):
    """Whether it has the shape that the rest of this file relies on."""
    if not isinstance(document, dict) or not isinstance(document.get("jobs"), dict):
        return False
    starts = document.get("on")
    if isinstance(starts, list):
        starts_well = all(isinstance(each, str) for each in starts)
    else:
        starts_well = isinstance(starts, str) or isinstance(starts, dict) and isinstance(starts.get("push") or {}, dict)
    return starts_well and all(
        isinstance(job, dict) and isinstance(job.get("steps") or [], list) for job in document["jobs"].values()
    )


def _is_started_by_a_change(workflow):
    """A pull request starts it, or a push to a branch that is not the main one."""
    starts = workflow.get("on")
    if isinstance(starts, str):
        starts = [starts]
    if isinstance(starts, list):
        starts = dict.fromkeys(starts)
    if {"pull_request", "pull_request_target", "merge_group"} & set(starts):
        types = (starts.get("pull_request") or {}).get("types") if isinstance(starts.get("pull_request"), dict) else None
        return types not in ("closed", ["closed"])
    if "push" not in starts:
        return False
    push = starts["push"] or {}
    if "branches" in push:
        branches = push["branches"] if isinstance(push["branches"], list) else [push["branches"]]
        return any("*" in str(branch) for branch in branches)
    return "tags" not in push


def _run_on_changes(workflows):
    """The workflows a change starts, with the ones in this repository that they call."""
    running = {path for path, (workflow, _) in workflows.items() if _is_started_by_a_change(workflow)}
    waiting = list(running)
    while waiting:
        for job in workflows[waiting.pop()][0]["jobs"].values():
            called = str(job.get("uses", ""))
            path = called.removeprefix("./")
            if called.startswith("./") and path in workflows and path not in running:
                running.add(path)
                waiting.append(path)
    return running


def _commands(script):
    """Its command lines, without comments and without the text that is fed to a command.
    ValueError when one is too long to be read."""
    lines = [line.strip() for line in script.replace("\\\n", " ").splitlines()]
    last_place = {line: number for number, line in enumerate(lines)}
    end_of_fed_text = ""
    for number, line in enumerate(lines):
        if end_of_fed_text:
            end_of_fed_text = "" if line == end_of_fed_text else end_of_fed_text
        elif line and not line.startswith("#"):
            if len(line) > MOST_CHARACTERS_OF_A_COMMAND:
                raise ValueError("a command is too long")
            opened = HERE_DOCUMENT.search(line)
            # Without its end further down it feeds nothing, as in "$((1 << shift))".
            if opened and "((" not in line and last_place.get(opened[2], 0) > number:
                end_of_fed_text = opened[2]
            yield line


def _checks_something(command):
    """Whether this one command tests, checks or builds. A clean-up or a report does not."""
    words = command.split()
    while words and ("=" in words[0] or words[0] in ("time", "exec", "env", "then", "do", "else", "{", "(")):
        words.pop(0)
    if not words or KEEPS_ITS_OUTPUT.search(command):
        return False
    program = words[0].rsplit("/", 1)[-1]
    if program in STARTERS:
        return CHECKING_WORD.search(" ".join(words[1:])) is not None
    if "/" in words[0]:
        return CHECKING_SCRIPT.search(program) is not None
    return program != "test" and CHECKING_WORD.fullmatch(program) is not None


def throws_its_result_away(command):
    """The hiding part of a shell line, or an empty text. A result that is kept in a variable or
    a file is read by something later, so it does not count."""
    if "$(" in command or "`" in command or KEEPS_ITS_OUTPUT.search(command):
        return ""
    hidden = THROWN_AWAY.search(command)
    if not hidden:
        return ""
    before = command[: hidden.start()].rsplit(";", 1)[-1]
    return "|| " + hidden[1].split()[0] if any(map(_checks_something, before.split("&&"))) else ""


def _line_of(text, *wanted):
    """The line of the first text that is in the file as it stands."""
    for each in wanted:
        position = text.find(each) if each else -1
        if position >= 0:
            return codetext.line_at(text, position)
    return 0


def _cannot_fail(path, subject, line, hidden):
    return finding(
        "code", CANNOT_FAIL, subject, path, line, "medium", f"A check that cannot fail: {subject}",
        why=GREEN_ANYWAY, what_to_do=LET_IT_FAIL.format(hidden=hidden), audit="checks",
    )


def _steps_that_cannot_fail(path, workflow, text, deadline):
    whole, found = json.dumps(workflow), {}
    for job_name, job in workflow["jobs"].items():
        for number, step in enumerate(job.get("steps") or [], 1):
            deadline.limit(1)
            # What also runs after a failure reports it; the failure itself is already red.
            if not isinstance(step, dict) or not isinstance(step.get("run"), str) or "always()" in str(step.get("if")):
                continue
            commands = list(_commands(step["run"]))
            checking = [each for each in commands if _checks_something(each)]
            outcome_is_read = step.get("id") and re.search(rf"steps\.{re.escape(str(step['id']))}\.(outcome|conclusion)", whole)
            hidden = next(filter(None, map(throws_its_result_away, commands)), "")
            if not hidden and checking and not outcome_is_read and True in (step.get("continue-on-error"), job.get("continue-on-error")):
                hidden = "continue-on-error"
            if hidden:
                subject = f"{job_name}, {step.get('name') or f'step {number}'}"
                guilty = next((each for each in commands if throws_its_result_away(each)), checking[0] if checking else "")
                found.setdefault(subject, _cannot_fail(path, subject, _line_of(text, guilty, str(step.get("name", ""))), hidden))
    return list(found.values())


def _scripts_that_cannot_fail(folder, deadline):
    """(findings, package.json files read, those that cannot be read)."""
    found, read, not_read = [], [], []
    lists = codetext.own_files(folder, lambda path: path.rsplit("/", 1)[-1] == "package.json")
    for path, text in codetext.texts(lists, not_read, deadline):
        try:
            scripts = json.loads(text).get("scripts") or {}
            commands = {str(name): list(_commands(str(command))) for name, command in scripts.items()}
        except (*codetext.UNREADABLE, AttributeError):
            not_read.append(path)
            continue
        read.append(path)
        for name, lines in commands.items():
            hidden = next(filter(None, map(throws_its_result_away, lines)), "") if SCRIPT_THAT_CHECKS.search(name) else ""
            if hidden:
                found.append(_cannot_fail(path, f"npm script {name}", _line_of(text, f'"{name}"'), hidden))
    return found, read, not_read


def _builds_that_ignore_errors(folder, commands_on_changes, deadline):
    """(findings, settings files read, those that are too long)."""
    found, read, not_read = [], [], []
    settings = codetext.own_files(folder, lambda path: re.fullmatch(r"next\.config\.\w+", path.rsplit("/", 1)[-1]))
    for path, text in codetext.texts(settings, not_read, deadline):
        read.append(path)
        text = codetext.without_comments(text)
        for setting in NEXT_SETTING.finditer(text):
            if CHECKED_ELSEWHERE[setting[1]].search(commands_on_changes):
                continue
            kind = "type errors" if setting[1] == "ignoreBuildErrors" else "lint errors"
            found.append(finding(
                "code", BUILD_IGNORES, setting[1], path, codetext.line_at(text, setting.start()), "medium",
                f"The build ignores {kind}", audit="checks",
                why=f"The app is built and put live even when the tools already know of {kind}, and no workflow in this repository looks for them.",
                what_to_do=f"Take {setting[1]} out, build once, and repair what it then shows.",
            ))
    return found, read, not_read


def look(code, deadline):
    if not code.commit:
        return Checked(result="not-run", note="a folder without git has no pull requests")
    workflows, not_read, version, isolated_by = _workflows(code.folder, deadline)
    on_changes = _run_on_changes(workflows)
    scripts_found, scripts_read, scripts_not_read = _scripts_that_cannot_fail(code.folder, deadline)
    commands_on_changes = "\n".join(json.dumps(workflows[path][0]) for path in on_changes)
    builds_found, builds_read, builds_not_read = _builds_that_ignore_errors(code.folder, commands_on_changes, deadline)
    found = scripts_found + builds_found
    steps_not_read = []
    for path in sorted(on_changes):
        try:
            found += _steps_that_cannot_fail(path, *workflows[path], deadline)
        except ValueError:
            steps_not_read.append(path)
    checked = Checked(
        found, {CANNOT_FAIL: sorted(set(workflows) - set(steps_not_read)) + scripts_read, BUILD_IGNORES: builds_read},
        not_read + steps_not_read + scripts_not_read + builds_not_read, version=version, isolation=isolated_by,
    )
    services = sorted({name for path, name in OTHER_SERVICES.items() if (code.folder / path).exists()})
    if services and not on_changes:
        checked.result = "not-run"
        checked.note = f"changes seem to be checked by {', '.join(services)}, which this audit cannot read"
    elif not_read:
        checked.note = "Some workflows cannot be read"
    else:
        checked.read[NONE] = [WORKFLOW_FOLDERS[0]]
        if not on_changes:
            found.append(_nothing_checks(bool(workflows)))
    return checked


def _nothing_checks(has_workflows):
    return finding(
        "code", NONE, "pull requests", WORKFLOW_FOLDERS[0], 0, "medium", "No automatic check of changes is set up in this repository",
        why=("There are automatic jobs, but none of them starts for a pull request. " if has_workflows else "")
        + "Without such a check, a change that breaks the app looks the same as one that works. Kata read only the files: "
          "a service such as Vercel or Netlify may check your changes without leaving a file here.",
        what_to_do="Open one of your pull requests and look for checks on it. If a service tests your changes there, leave "
                   "this finding with that reason. If not, ask your coding agent for a workflow that runs on every pull "
                   "request: install, build, run the tests. Then make that check required on the main branch.",
        audit="checks",
    )
