"""What a person or the agent can ask for: an audit, or one round with Kata."""

import json
from collections import Counter
from pathlib import Path

from . import audit, settings, source, tick
from .kata import Kata, KataFailed
from .process import AuditFailed, Deadline
from .report import not_run

TOOL_SCHEMA = {
    "name": "tokdio_audit",
    "description": (
        "Security audit of one repository: vulnerable packages, leaked keys, and a model's reading "
        "for access and injection flaws. Writes a report to disk. It never runs the audited code. "
        "Load the skill tokdio:audit before telling the person the result."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "A repository name from the plugin's list, or a folder path."},
            "no_model": {"type": "boolean", "description": "Scanners only, no model reads the code."},
        },
        "required": ["target"],
    },
}
MOST_FINDINGS_TOLD = 20


def run_audit(ctx, data_folder, target, no_model=False):
    """(Audit, what happened with Kata)."""
    configured = settings.load(ctx)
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
            code, data_folder, deadline, llm=None if no_model else ctx.llm,
            scrub=lambda text: ctx.redact_text(text, force=True),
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


def tool(ctx, data_folder, arguments):
    try:
        result, sent = run_audit(ctx, data_folder(), str(arguments["target"]), bool(arguments.get("no_model")))
    except (AuditFailed, settings.BadSettings) as failure:
        return json.dumps({"error": f"No result: the audit failed. {failure}"})
    return json.dumps(summary(result, sent))


def set_up_parser(parser):
    actions = parser.add_subparsers(dest="action", required=True)
    one = actions.add_parser("audit", help="Audit a listed repository or a folder")
    one.add_argument("target", help="A name from the repositories setting, or a folder")
    one.add_argument("--no-model", action="store_true", help="Scanners only")
    actions.add_parser("tick", help="One round with Kata, for a scheduled job")


def command(ctx, data_folder, arguments):
    """The exit code of `hermes tokdio ...`."""
    try:
        if arguments.action == "tick":
            return tick.tick(ctx, settings.load(ctx), data_folder())
        result, sent = run_audit(ctx, data_folder(), arguments.target, arguments.no_model)
    except (AuditFailed, settings.BadSettings) as failure:
        print(f"tokdio: no result, the {arguments.action} failed. {failure}")
        return 1
    _print(summary(result, sent))
    if result.reading_failure:
        print("\nThe model did not read the code. To audit with scanners only, add --no-model.")
    return 0


def _print(told):
    total = sum(told["count_by_severity"].values())
    by_severity = ", ".join(f"{count} {severity}" for severity, count in told["count_by_severity"].items())
    print(f"{total} findings" + (f" ({by_severity})" if total else ""))
    for each in told["first_findings"]:
        fixed = f", fixed in {each['fixed_in']}" if each["fixed_in"] else ""
        place = f"{each['where']}:{each['line']}" if each["line"] else each["where"]
        print(f"  {each['severity']:8} {each['what']}  {place}{fixed}")
    if total > len(told["first_findings"]):
        print(f"  and {total - len(told['first_findings'])} more in the report")
    print("\nDid not run:")
    for line in told["not_run"]:
        print(f"  {line}")
    print(f"\nReport: {told['report']}\nFindings: {told['findings_file']}\n{told['kata']}")
