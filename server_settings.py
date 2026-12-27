"""Settings of servers, containers and cloud resources that leave a door open. Trivy's built-in checks, offline."""

import re
import shutil
import tempfile
from pathlib import Path

from . import codetext, scanners
from .checked import Checked
from .findings import finding
from .process import AuditFailed, run

CHECK = "server/unsafe-setting"
# Trivy obeys these comments and has no switch against them, so the copy gets them spoiled, on the same line.
IGNORE_MARK = re.compile(r"(trivy|tfsec)([ \t]*):([ \t]*)ignore", re.IGNORECASE)
CONTAINER_FILE = re.compile(r"(^|[./])(docker|container)file($|\.)", re.IGNORECASE)
OF_KUBERNETES = (re.compile(r"^apiVersion:", re.MULTILINE), re.compile(r"^kind:", re.MULTILINE))
# Trivy ends well on a file it cannot parse and says so only here. A broken Kubernetes file it does not name at all.
COULD_NOT_PARSE = re.compile(r'(?:Error parsing file|Failed to parse file).*?file_path="([^"]+)"')
INTENDED = " If this is on purpose, leave this finding with that reason."


def _rule(name, severity, title, why, what_to_do):
    return {"name": name, "severity": severity, "title": title, "why": why, "what_to_do": what_to_do + INTENDED}


# Its base image already runs as an ordinary user, which Trivy does not know.
FROM_LINE = re.compile(r"\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?\s*$", re.IGNORECASE)
USER_LINE = re.compile(r"\s*USER\s", re.IGNORECASE)
# With these a line that looks like FROM or USER may be something else.
HARD_TO_READ = re.compile(r"<<|^\s*#\s*escape\s*=", re.IGNORECASE | re.MULTILINE)
ORDINARY_USER = re.compile(r":[\w.-]*nonroot|unprivileged|rootless", re.IGNORECASE)

# No rule for a password in the file: a new scan would call that repaired while the password still works.
RULES = {
    "DS-0002": _rule(
        "container runs as root", "medium", "A container may run with full rights (as root)",
        "The build file names no other user. If somebody breaks into the app, they control everything inside its container.",
        "Ask your coding agent to run the container as an ordinary user and to check that the app still starts.",
    ),
    "KSV-0017": _rule(
        "privileged container", "high", "A container is allowed to control the server it runs on",
        "It is set as privileged. Whoever breaks into it can take over the whole server.",
        "Ask your coding agent to remove the privileged setting and give only the single right that is needed, if any.",
    ),
    "KSV-0006": _rule(
        "docker socket in container", "high", "A container can give orders to Docker on the server",
        "It gets the Docker socket. Whoever breaks into it can start anything on the server.",
        "Ask your coding agent to take the Docker socket away from this container.",
    ),
    "AWS-0092": _rule(
        "public storage bucket (AWS)", "high", "A storage bucket is open to the public",
        "Its access setting lets people without an account reach it.",
        "Ask your coding agent to make the bucket private.",
    ),
    "GCP-0001": _rule(
        "public storage bucket (Google)", "high", "A storage bucket is open to the public",
        "Access is given to everybody on the internet or to anybody with a Google account.",
        "Ask your coding agent to give access only to the accounts that need it.",
    ),
    "AZU-0007": _rule(
        "public storage container (Azure)", "high", "A storage container is open to the public",
        "People without an account can read files in it.",
        "Ask your coding agent to make the container private.",
    ),
    "AWS-0107": _rule(
        "remote login open to the internet", "high", "Remote login to a server is open to the whole internet",
        "A firewall rule lets any address reach the port used to log in to a server, where people try passwords all day.",
        "Ask your coding agent to allow only your own addresses, or to close the port.",
    ),
    "AWS-0180": _rule(
        "public database (AWS)", "high", "A database can be reached from the internet",
        "It is set as publicly accessible, so only its password and firewall rules may stand between it and strangers.",
        "Ask your coding agent to switch public access off and connect from inside your own network.",
    ),
    "GCP-0017": _rule(
        "public database (Google)", "high", "A database can be reached from the internet",
        "It has a public address or lets every address connect.",
        "Ask your coding agent to allow only private connections or your own addresses.",
    ),
}


def _is_wanted(path):
    return (".terraform/" not in path and not codetext.is_test(path)
            and bool(CONTAINER_FILE.search(path) or path.endswith((".tf", ".yaml", ".yml"))))


def _copy(code, copy, not_read, deadline):
    paths = []
    for path, text in codetext.texts(codetext.own_files(code.folder, _is_wanted), not_read, deadline):
        if path.endswith((".yaml", ".yml")) and not CONTAINER_FILE.search(path):
            if Path(path).stem == "kustomization" or not all(mark.search(text) for mark in OF_KUBERNETES):
                continue
            if "{{" in text and "templates" in Path(path).parts:  # A Helm template is not YAML until it is filled in.
                not_read.append(path)
                continue
        target = copy / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(IGNORE_MARK.sub(r"\1\2-\3ignore", text), encoding="utf-8", newline="")
        paths.append(path)
    return paths


def _has_an_ordinary_user(path):
    """Only when the last stage surely starts from such an image and nothing on the way names a user.
    In doubt it says no, and the finding is told."""
    text = path.read_text(encoding="utf-8")
    if not CONTAINER_FILE.search(path.name) or HARD_TO_READ.search(text):
        return False
    lines = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    stages, name, is_ordinary = {}, None, False
    for line in re.sub(r"\\[ \t]*\n", " ", lines).splitlines():
        if start := FROM_LINE.match(line):
            image, name = start.groups()
            is_ordinary = stages.get(image.lower(), ORDINARY_USER.search(image) is not None)
        elif USER_LINE.match(line):
            is_ordinary = False
        else:
            continue
        if name:
            stages[name.lower()] = is_ordinary
    return is_ordinary


def look(code, deadline):
    if shutil.which("trivy") is None:
        return Checked(result="not-run", note=f"trivy is not installed. Install it: {scanners.INSTALL_HINTS['trivy']}")
    not_read = []
    wrapper, isolated_by = scanners.isolation()
    with tempfile.TemporaryDirectory(prefix="tokdio-server-settings-") as scratch:
        copy, nothing, errors = Path(scratch, "code"), Path(scratch, "empty"), Path(scratch, "errors")
        copy.mkdir()
        nothing.write_text("")
        paths = _copy(code, copy, not_read, deadline)
        if not paths:
            return Checked(result="nothing-to-scan", note="no container, Kubernetes or Terraform files", not_read=not_read)
        version = scanners.version_of("trivy", ["--version"], deadline)
        output = run("trivy", [
            *wrapper, "sh", "-c", 'exec "$@" 2>"$0"', str(errors),
            "trivy", "fs", "--scanners", "misconfig", "--misconfig-scanners", "dockerfile,kubernetes,terraform",
            "--skip-check-update", "--offline-scan", "--skip-version-check", "--disable-telemetry",
            "--ignorefile", str(nothing), "--config", str(nothing), "--cache-dir", str(Path(scratch, "cache")),
            "--format", "json", str(copy),
        ], deadline=deadline, time_limit=scanners.SCAN_TIME_LIMIT_SECONDS, cwd=scratch)
        ordinary = {path for path in paths if _has_an_ordinary_user(copy / path)}
        broken = set(COULD_NOT_PARSE.findall(errors.read_text(errors="replace")))
    report = scanners.report_of("trivy", output)
    if not isinstance(report, dict) or "SchemaVersion" not in report:
        raise AuditFailed("trivy gave output that cannot be read")
    results = report.get("Results") or []
    reported = {result.get("Target") for result in results}
    # Terraform is read folder by folder, so a good .tf file may have no result of its own.
    read = [path for path in paths if path not in broken and (path.endswith(".tf") or path in reported)]
    if read and not results:
        raise AuditFailed("trivy said nothing about the files it was given")
    found = {}
    for result in results:
        path = result.get("Target", "")
        for each in result.get("Misconfigurations") or []:
            rule = RULES.get(each.get("ID"))
            if rule is None or path not in paths or each.get("Status", "FAIL") != "FAIL":
                continue
            if each["ID"] == "DS-0002" and path in ordinary:
                continue
            line = (each.get("CauseMetadata") or {}).get("StartLine") or 0
            key = path, each["ID"]
            found[key] = min(found.get(key, line), line)
    findings = [
        finding("code", CHECK, f"{number} {RULES[number]['name']}", path, line, RULES[number]["severity"],
                RULES[number]["title"], why=RULES[number]["why"], what_to_do=RULES[number]["what_to_do"])
        for (path, number), line in sorted(found.items())
    ]
    return Checked(findings, {CHECK: read}, sorted(set(not_read) | set(paths) - set(read)),
                   note="Helm charts and CloudFormation are not checked", version=version, isolation=isolated_by)
