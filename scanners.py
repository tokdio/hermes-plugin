"""Run gitleaks and Trivy over a copy of the code, without network."""

import json
import os
import shutil
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .process import (
    SCANNER_MISSING,
    AuditFailed,
    Deadline,
    ProgramFailed,
    bare_environment,
    run,
)

SCAN_TIME_LIMIT_SECONDS = 600
INSTALL_HINTS = {
    "git": "brew install git",
    "gitleaks": "brew install gitleaks (https://github.com/gitleaks/gitleaks#installing)",
    "trivy": "brew install trivy (https://trivy.dev/latest/getting-started/installation/)",
    "jscpd": "brew install jscpd (https://jscpd.dev)",
    "zizmor": "brew install zizmor (https://docs.zizmor.sh)",
    "bandit": "brew install bandit (https://bandit.readthedocs.io)",
}
NO_NETWORK_PROFILE = "(version 1)(allow default)(deny network*)"
# Kata lends an audit out for 30 minutes; a long history must not use them up.
HISTORY_TIME_LIMIT_SECONDS = 300
# `gitleaks dir` and `gitleaks git` came with 8.19. Ubuntu 24.04 packages 8.16.
TOO_OLD_GITLEAKS = (
    "this gitleaks is too old: 8.19 or newer is needed, and Ubuntu's own package is older. "
    "Take it from https://github.com/gitleaks/gitleaks/releases"
)
GITLEAKS_SETTINGS = "[extend]\nuseDefault = true\n"


@dataclass
class SecretHit:
    """One secret gitleaks found. `value` stays in memory: it is only used to blank it."""

    rule: str
    path: str
    line: int
    end_line: int
    value: str
    commit: str = ""
    date: str = ""


def require_tools(*names):
    for name in names:
        if shutil.which(name) is None:
            raise AuditFailed(f"{name} is not installed. Install it: {INSTALL_HINTS[name]}", SCANNER_MISSING)


def isolation():
    """The wrapper that takes the network away, and its name for the coverage."""
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        return ["sandbox-exec", "-p", NO_NETWORK_PROFILE], "sandbox-exec"
    if shutil.which("bwrap"):
        wrapper = ["bwrap", "--unshare-net", "--dev-bind", "/", "/", "--die-with-parent"]
        try:
            run("bwrap", [*wrapper, "true"], deadline=Deadline(), time_limit=10)
        except AuditFailed:
            return [], "none"
        return wrapper, "bwrap"
    return [], "none"


def version_of(name, arguments, deadline):
    output = run(name, [name, *arguments], deadline=deadline, time_limit=60).decode()
    return output.strip().splitlines()[0].removeprefix("Version:").strip()


def _coverage(step, version, result, isolated_by, data="", note=""):
    return {
        "step": step, "version": version[:100], "data": data, "result": result,
        "isolation": isolated_by, "note": note[:300],
    }


def report_of(name, output):
    try:
        return json.loads(output)
    except ValueError:
        raise AuditFailed(f"{name} gave output that cannot be read") from None


def _gitleaks(mode, root, deadline, **limits):
    """What gitleaks finds with its own rules only, and which isolation it ran in."""
    wrapper, isolated_by = isolation()
    with tempfile.TemporaryDirectory(prefix="tokdio-gitleaks-") as scratch:
        settings = Path(scratch) / "gitleaks.toml"
        settings.write_text(GITLEAKS_SETTINGS)
        no_ignores = Path(scratch) / "ignore"
        no_ignores.write_text("")
        # Not redacted, so that the values can be blanked wherever they turn up. The report
        # goes to our pipe only and is never written down.
        command = [
            *wrapper, "gitleaks", mode, str(root), "--ignore-gitleaks-allow",
            "--config", str(settings), "--gitleaks-ignore-path", str(no_ignores),
            "--exit-code", "0", "--report-format", "json", "--report-path", "-",
            "--no-banner", "--log-level", "error",
        ]
        try:
            output = run("gitleaks", command, deadline=deadline, cwd=scratch, **limits)
        except ProgramFailed as failure:
            if f'unknown command "{mode}"' not in failure.error_output:
                raise
            raise AuditFailed(TOO_OLD_GITLEAKS, SCANNER_MISSING) from None
    return report_of("gitleaks", output) or [], isolated_by


def scan_secrets(folder, deadline):
    """Every secret in the folder, and the coverage line."""
    require_tools("gitleaks")
    version = version_of("gitleaks", ["version"], deadline)
    root = Path(folder).resolve()
    entries, isolated_by = _gitleaks("dir", root, deadline, time_limit=SCAN_TIME_LIMIT_SECONDS)
    hits = [
        SecretHit(
            rule=entry["RuleID"],
            path=Path(entry["File"]).relative_to(root).as_posix(),
            line=entry["StartLine"],
            end_line=entry["EndLine"],
            value=entry["Secret"],
        )
        for entry in entries
    ]
    return hits, _coverage("gitleaks", version, "ran", isolated_by)


def scan_history(history, deadline):
    """Every secret any commit ever added, oldest first, and the coverage line. `history` is
    a source.History. gitleaks ends well even when git could not read a commit, and says so
    only in its error output."""
    version = version_of("gitleaks", ["version"], deadline)
    git_without_settings = bare_environment(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    entries, isolated_by = _gitleaks(
        "git", history.git_folder.resolve(), deadline, time_limit=HISTORY_TIME_LIMIT_SECONDS,
        env=git_without_settings, silent_when_well=True,
    )
    hits = [
        SecretHit(
            rule=entry["RuleID"], path=entry["File"], line=entry["StartLine"], end_line=entry["EndLine"],
            value=entry["Secret"], commit=entry["Commit"], date=entry["Date"],
        )
        for entry in entries
    ]
    hits.sort(key=lambda hit: (hit.date, hit.commit, hit.path, hit.line))
    if history.is_partial:
        return hits, _coverage("history", version, "failed", isolated_by,
                               note="only a part of the git history is in this folder, and only that was searched")
    return hits, _coverage("history", version, "ran", isolated_by,
                           note="only keys of a known form are told, and none that stood in a test")


def _update_database(cache, deadline):
    """The one scanner step with network, and it sees no code. Returns a note."""
    environment = bare_environment(
        **{name: value for name, value in os.environ.items() if name.upper().endswith("_PROXY")}
    )
    command = ["trivy", "fs", "--download-db-only", "--cache-dir", str(cache), "--quiet",
               "--disable-telemetry", "--skip-version-check"]
    with tempfile.TemporaryDirectory(prefix="tokdio-trivy-") as scratch:
        try:
            run("trivy", command, deadline=deadline, time_limit=SCAN_TIME_LIMIT_SECONDS,
                cwd=scratch, env=environment)
        except ProgramFailed as failure:
            if not (cache / "db" / "metadata.json").is_file():
                raise AuditFailed(
                    f"Trivy could not download its vulnerability database: {failure.last_line()}"
                ) from None
            return "the database update failed; the copy from the data date was used"
    return ""


def scan_packages(folder, cache, deadline):
    """Trivy's report and the coverage line."""
    require_tools("trivy")
    version = version_of("trivy", ["--version"], deadline)
    note = _update_database(cache, deadline)
    try:
        data_date = json.loads((cache / "db" / "metadata.json").read_text())["UpdatedAt"][:19] + "Z"
    except (OSError, ValueError, KeyError):
        raise AuditFailed("Trivy's vulnerability database has no date") from None
    wrapper, isolated_by = isolation()
    with tempfile.TemporaryDirectory(prefix="tokdio-trivy-") as scratch:
        nothing = Path(scratch) / "empty"
        nothing.write_text("")
        command = [
            *wrapper, "trivy", "fs", "--scanners", "vuln", "--include-dev-deps", "--list-all-pkgs",
            "--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-version-check",
            "--disable-telemetry", "--cache-dir", str(cache), "--ignorefile", str(nothing),
            "--config", str(nothing), "--format", "json", "--quiet", str(Path(folder).resolve()),
        ]
        output = run("trivy", command, deadline=deadline, time_limit=SCAN_TIME_LIMIT_SECONDS, cwd=scratch)
    report = report_of("trivy", output)
    if not isinstance(report, dict) or "SchemaVersion" not in report:
        raise AuditFailed("trivy gave output that cannot be read")
    found_any = any(result.get("Packages") for result in report.get("Results") or [])
    result = "ran" if found_any else "nothing-to-scan"
    return report, _coverage("trivy", version, result, isolated_by, data=data_date, note=note)
