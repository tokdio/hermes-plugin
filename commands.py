"""What a person or the agent can ask for: an audit, or one round with Kata."""

import json
from collections import Counter
from pathlib import Path

from . import audit, settings, source, tick
from .kata import Kata, KataFailed
from .process import AuditFailed, Deadline
from .report import not_run

MOST_FINDINGS_TOLD = 20


def run_audit(services, target, no_model):
    """(Audit, what happened with Kata). `services` are what Hermes gives a plugin."""
    configured = settings.load(services)
    deadline = Deadline()
    listed = target in configured.repositories
    if listed:
        code_of = source.cloned(configured.repositories[target], target, deadline)
    elif Path(target).expanduser().is_dir():
        code_of = source.copied(Path(target).expanduser(), deadline)
    else:
        names = ", ".join(sorted(configured.repositories)) or "none"
        raise AuditFailed(f"{target!r} is neither a folder nor a listed repository (listed: {names})")
    with code_of as code:
        result = audit.run(
            code, services.data_dir, deadline, llm=None if no_model else services.llm, scrub=services.redaction.redact,
            ask_registries=configured.ask_public_registries,
        )
    return result, _send(configured, result, listed)


def _send(configured, result, listed):
    if not configured.kata_is_set:
        return "Nothing was sent anywhere: no Kata server is set."
    if not listed:
        return "Not sent to Kata: only listed repositories are."
    try:
        Kata(configured.kata_url, configured.kata_token, configured.ca_file).send_audit(
            result.findings_file.read_bytes()
        )
    except KataFailed as failure:
        return f"NOT sent to Kata: {failure}"
    return "Sent to Kata."


def summary(result, sent):
    """Facts from scanners only. A model wrote its words after reading code that may try to
    give the agent orders, so those stay in the report."""
    findings = result.document["findings"]
    return {
        "report": str(result.report_file),
        "findings_file": str(result.findings_file),
        "not_run": not_run(result.document),
        "reading_failed": result.reading_failure,
        "count_by_severity": dict(Counter(each["severity"] for each in findings)),
        "found_by_the_model": sum(each["found_by"] == "model" for each in findings),
        "first_findings": [
            {
                "kind": each["kind"], "severity": each["severity"], "what": each["subject"],
                "where": each["path"], "line": each["line"], "found_by": each["found_by"],
                "fixed_in": each["evidence"].get("fixed", ""), "what_to_do": each.get("what_to_do", ""),
            }
            for each in findings[:MOST_FINDINGS_TOLD]
        ],
        "kata": sent,
    }


def tool(services, target, no_model):
    try:
        result, sent = run_audit(services, target, no_model)
    except (AuditFailed, settings.BadSettings) as failure:
        return json.dumps({"error": f"No result: the audit failed. {failure}"})
    return json.dumps(summary(result, sent))


def audit_command(services, say, target, no_model):
    """The exit code of `hermes tokdio audit`. `say` shows the person one text."""
    try:
        result, sent = run_audit(services, target, no_model)
    except (AuditFailed, settings.BadSettings) as failure:
        say(f"tokdio: no result, the audit failed. {failure}")
        return 1
    say(_in_words(summary(result, sent)))
    if result.reading_failure:
        say("\nThe model did not read the code. To audit with scanners only, add --no-model.")
    return 0


def tick_command(services, say):
    """The exit code of `hermes tokdio tick`."""
    try:
        configured = settings.load(services)
    except settings.BadSettings as failure:
        say(f"tokdio: no result, the tick failed. {failure}")
        return 1
    return tick.tick(services, say, configured)


def _in_words(told):
    total = sum(told["count_by_severity"].values())
    by_severity = ", ".join(f"{count} {severity}" for severity, count in told["count_by_severity"].items())
    lines = [f"{total} findings" + (f" ({by_severity})" if total else "")]
    for each in told["first_findings"]:
        fixed = f", fixed in {each['fixed_in']}" if each["fixed_in"] else ""
        place = f"{each['where']}:{each['line']}" if each["line"] else each["where"]
        lines.append(f"  {each['severity']:8} {each['what']}  {place}{fixed}")
    if total > len(told["first_findings"]):
        lines.append(f"  and {total - len(told['first_findings'])} more in the report")
    lines += ["", "Did not run:", *(f"  {line}" for line in told["not_run"])]
    lines += ["", f"Report: {told['report']}", f"Findings: {told['findings_file']}", told["kata"]]
    return "\n".join(lines)
