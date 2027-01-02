"""One audit: scan, group, read, check our own output, and only then deliver."""

import datetime
import functools
import json
import os
import re
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path

from . import (
    change_checks,
    data_rules,
    licences,
    lockfiles,
    malicious,
    named_settings,
    old_versions,
    passwords,
    payments,
    public_packages,
    python_code,
    reading,
    redaction,
    report,
    running,
    scanners,
    server_settings,
    source_maps,
    upkeep,
    workflow_safety,
    written_tests,
)
from .checked import (
    MOST_TOLD,
    TIME_LIMIT_SECONDS,
    Checked,
    checked,
    why_it_stopped,
    with_not_read,
)
from .findings import dependency_findings, history_findings, ordered, secret_findings
from .process import AuditFailed, Deadline

PLUGIN_VERSION = re.search(
    r"^version: (\S+)", Path(__file__).with_name("plugin.yaml").read_text(), re.MULTILINE
).group(1)
MOST_FINDINGS = 2_000
MOST_PACKAGES = 50_000
MOST_BYTES = 5_000_000
MOST_BYTES_OF_PATHS = 300_000


@dataclass
class Audit:
    document: dict
    findings_file: Path
    report_file: Path
    reading_failure: str = ""
    reading_partial: bool = False
    reading_may_be_retried: bool = False
    reading_ran: bool = False


def run(code, data_folder, deadline, *, llm=None, job_id=None, scrub=None, ask_registries=False, second_model=None):
    """`code` is a source.Code. Without `llm` no model is used. Only with `ask_registries` do the
    names of packages leave the machine. `second_model(deadline)` says whether the person set one."""
    scanners.require_tools("gitleaks", "trivy")
    hits, gitleaks_line = scanners.scan_secrets(code.folder, deadline)
    cache = Path(data_folder) / "trivy-cache"
    cache.mkdir(parents=True, exist_ok=True)
    trivy_report, trivy_line = scanners.scan_packages(code.folder, cache, deadline)
    trivy_line = _with_lists_not_read(trivy_line, code.folder, deadline)
    malicious_note = malicious.refresh(cache, deadline)
    found, packages = dependency_findings(trivy_report)
    found += secret_findings(hits)
    past_hits, history_line, past_findings = _history(code, hits, deadline)
    found += past_findings
    hits += past_hits

    steps = {
        "pull-request-checks": checked(change_checks.look, code, deadline),
        "data-rules": checked(data_rules.look, code, deadline),
        "browser-names": checked(data_rules.look_at_browser_names, code, deadline),
        "copies": checked(upkeep.look_for_copies, code, deadline),
        "file-size": checked(upkeep.look_at_sizes, code, deadline),
        "settings": checked(named_settings.look, code, deadline),
        "running": checked(running.look, code, deadline),
        "payments": checked(payments.look, code, deadline),
        "server-settings": checked(server_settings.look, code, deadline),
        "workflow-safety": checked(workflow_safety.look, code, deadline),
        "python-code": checked(python_code.look, code, deadline),
        "written-tests": checked(written_tests.look, code, deadline),
        "passwords": checked(passwords.look, code, deadline),
        "source-maps": checked(source_maps.look, code, deadline),
        "licences": checked(functools.partial(licences.look, trivy_report), code, deadline),
        "versions": checked(functools.partial(old_versions.look, trivy_report=trivy_report), code, deadline),
    }
    steps["malicious-packages"] = checked(
        functools.partial(malicious.look, trivy_report=trivy_report, cache=cache, note=malicious_note), code, deadline
    )
    if ask_registries:
        steps["registries"] = checked(public_packages.look, code, deadline)
    found += [each for step in steps.values() for each in step.findings]

    found, dropped, model, reading_line, failure = _reading(llm, code.folder, found, hits, scrub, deadline, second_model)
    if len(found) > MOST_FINDINGS or len(packages) > MOST_PACKAGES:
        raise AuditFailed(f"{len(found)} findings and {len(packages)} packages are more than findings/1 holds")

    document = redaction.blank_everywhere({
        "format": "findings/1",
        "audit_id": str(uuid.uuid4()),
        "job_id": job_id,
        "source": {"repo": code.repository[:200], "commit": code.commit, "dirty": code.dirty},
        "made": {
            "at": datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "plugin": PLUGIN_VERSION,
            "model": model,
        },
        "coverage": [
            gitleaks_line, trivy_line, reading_line, history_line,
            *(step.coverage(name) for name, step in steps.items()),
        ],
        "checks": [
            {"check": check, "read": _within_limit(paths)}
            for step in steps.values() for check, paths in step.read.items()
        ],
        "pins": [pin for step in steps.values() for pin in step.pins],
        "skipped": {
            "links": code.links,
            "submodules": code.submodules,
            "settings_not_followed": [path[:1000] for path in code.settings_not_followed[:1000]],
        },
        "dropped": dropped,
        "packages": packages,
        "findings": ordered(found),
    }, redaction.secret_parts(hits))
    # After a model, a reply that came in for too long must not cost the scanners' findings.
    delivery = deadline if llm is None else Deadline(reading.SECONDS_KEPT_TO_DELIVER)
    findings_file, report_file = _deliver(document, Path(data_folder), delivery)
    return Audit(
        document, findings_file, report_file, str(failure or ""),
        reading_partial=bool(failure and failure.got), reading_may_be_retried=bool(failure and failure.is_passing),
        reading_ran=reading_line["result"] == "ran",
    )


def _within_limit(paths):
    """What does not fit is left out: a finding in such a file waits, and is never called gone."""
    listed, bytes_left = [], MOST_BYTES_OF_PATHS
    for path in paths:
        bytes_left -= len(json.dumps(path)) + 4
        if bytes_left < 0:
            break
        listed.append(path[:1000])
    return listed


def _with_lists_not_read(trivy_line, folder, deadline):
    """"nothing-to-scan" stays only where there is no list of packages that somebody could have missed."""
    without_versions, unknown_kinds, notes = [], [], [trivy_line["note"]]
    nothing_read = trivy_line["result"] == "nothing-to-scan"
    try:
        limit = deadline.within(TIME_LIMIT_SECONDS)
        without_versions = lockfiles.without_versions(folder, limit)
        unknown_kinds = lockfiles.of_a_kind_not_read(folder, limit)
        if without_versions:
            notes.append(lockfiles.NO_VERSIONS)
        if unknown_kinds:
            notes.append(lockfiles.KIND_NOT_READ)
        if nothing_read and not without_versions and not unknown_kinds and lockfiles.has_a_language_with_other_lists(folder):
            notes.append(lockfiles.NO_LIST_KNOWN)
    except Exception as error:  # noqa: BLE001 told as this step's own failure
        notes.append(f"nobody could tell which package lists were not read: {why_it_stopped(error)}")
    was_missed = nothing_read and len(notes) > 1
    line = with_not_read({
        **trivy_line, "result": "not-run" if was_missed else trivy_line["result"], "note": ". ".join(filter(None, notes))[:300],
    }, without_versions + unknown_kinds)
    named = [path for path in line.get("not_read", []) if path in {each[:1000] for each in unknown_kinds}]
    return {**line, "unknown_kinds": named} if named else line


def _history(code, hits_in_files, deadline):
    """(hits, coverage line, findings). A failed search says so and leaves the rest of the audit alone."""
    if code.history is None:
        return [], Checked(result="not-run", note="a folder without git has no history").coverage("history"), []
    try:
        hits, line = scanners.scan_history(code.history, deadline)
        found = history_findings(hits, hits_in_files)
    except Exception as error:  # noqa: BLE001 told as this step's own failure
        return [], Checked(result="failed", note=why_it_stopped(error)).coverage("history"), []
    if len(found) > MOST_TOLD:
        line = {**line, "note": f"{len(found) - MOST_TOLD} more keys are not told. {line['note']}"[:300]}
    return hits, line, found[:MOST_TOLD]


def _reading(llm, folder, found, hits, scrub, deadline, second_model):
    """(findings, dropped, model, coverage line, failure or None). A failed reading never takes the scanners'
    findings with it, nor what the model said before it failed. Such a step is "failed", never "ran":
    only a step that ran lets Kata call an old finding gone."""
    line = {
        "step": "reading", "version": "", "data": "", "result": "not-run",
        "isolation": "model-without-tools", "note": "asked for without a model",
    }
    if llm is None:
        return found, 0, None, line, None
    failure = None
    try:
        read, dropped, model = reading.read(llm, folder, found, hits, scrub, deadline, second_model)
        line.update(result="ran", note="")
    except reading.ReadingFailed as stopped:
        failure = stopped
        line.update(result="failed", note=str(stopped)[:300])
        read, dropped, model = stopped.got or (found, 0, None)
    return read, dropped, (model or "")[:200] or None, line, failure


def _deliver(document, data_folder, deadline):
    """Write both files aside, scan them for secrets, then move them into place."""
    content = json.dumps(document, indent=1).encode("ascii")
    if len(content) > MOST_BYTES:
        raise AuditFailed("the findings file is larger than findings/1 allows")
    repository = re.sub(r"[^\w.-]+", "--", document["source"]["repo"]).strip(".-") or "folder"
    stamp = re.sub(r"\D", "", document["made"]["at"])
    final = data_folder / "audits" / repository / f"{stamp}-{document['audit_id'][:8]}"
    data_folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=data_folder, prefix="writing-") as scratch:
        written = Path(scratch) / "result"
        written.mkdir()
        (written / "findings.json").write_bytes(content)
        (written / "report.html").write_text(report.render(document), encoding="utf-8", errors="replace")
        own_hits, _ = scanners.scan_secrets(written, deadline)
        if own_hits:
            rules = ", ".join(sorted({f"{hit.rule} in {hit.path}" for hit in own_hits}))
            raise AuditFailed(f"the result would have held a secret ({rules}); nothing was delivered")
        final.parent.mkdir(parents=True, exist_ok=True)
        os.replace(written, final)
    return final / "findings.json", final / "report.html"
