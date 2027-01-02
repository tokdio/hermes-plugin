"""What a person or the agent can ask for: an audit, or one round with Kata."""

import contextlib
import functools
import json
from collections import Counter
from pathlib import Path

from . import audit, connect, customer_reports, doctor, reading, reading_retries, schedule, settings, source, tick
from .kata import Kata, KataFailed
from .process import AuditFailed, Deadline
from .reading import ReadingFailed
from .report import not_run

MOST_FINDINGS_TOLD = 20
SENT = "Sent to Kata."


def run_audit(services, target, no_model):
    """(Audit, what happened with Kata). `services` are what Hermes gives a plugin."""
    configured = settings.load(services)
    deadline = Deadline()
    address = configured.address_of(target)
    is_folder = target not in configured.repositories and Path(target).expanduser().is_dir()
    listed = address is not None and not is_folder
    if listed:
        code_of = source.cloned(address, target, deadline)
    elif is_folder:
        code_of = source.copied(Path(target).expanduser(), deadline)
    else:
        names = ", ".join(sorted(configured.repositories)) or "none"
        raise AuditFailed(
            f"{target!r} is neither a folder nor a listed repository (listed: {names}), "
            "nor one of your connected_accounts"
        )
    with code_of as code:
        result = audit.run(
            code, services.data_dir, deadline, llm=None if no_model else services.llm, scrub=services.redaction.redact,
            ask_registries=configured.ask_public_registries, second_model=functools.partial(reading.has_second_model, services),
        )
    sent = _send(configured, result, listed, no_model)
    if sent == SENT:
        with contextlib.suppress(OSError):  # The audit is done and sent; only a later try would be lost.
            reading_retries.after_audit(services.data_dir, target, result)
    return result, sent


def _send(configured, result, listed, no_model):
    """What happened with Kata, and whether anything of this run went elsewhere."""
    if not configured.kata_is_set and no_model and not configured.ask_public_registries:
        return "Nothing was sent anywhere: no Kata server is set, and no model or package registry was asked."
    model_note = " Your model provider got the findings and the source files it read." if not no_model else ""
    if not configured.kata_is_set:
        registries = " Package names went to the public registries." if configured.ask_public_registries else ""
        return f"Not sent to Kata: no Kata server is set.{model_note}{registries}"
    if not listed:
        return f"Not sent to Kata: only listed repositories are.{model_note}"
    try:
        Kata(configured.kata_url, configured.kata_token, configured.ca_file).send_audit(
            result.findings_file.read_bytes()
        )
    except KataFailed as failure:
        return f"NOT sent to Kata: {failure}{model_note}"
    return SENT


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
    if result.reading_partial:
        say(f"\nNot finished: {result.reading_failure}.")
    elif result.reading_failure:
        say("\nThe model did not read the code. To audit with scanners only, add --no-model.")
    return 0


def report_command(services, say, repository, message):
    """The exit code of `hermes tokdio report`. The agent has no such tool: the message is a stranger's text, and
    an agent with tools must not read it."""
    try:
        configured = settings.load(services)
        if not configured.kata_is_set:
            raise AuditFailed("no Kata server is set")
        address = configured.address_of(repository)
        if address is None:
            names = ", ".join(sorted(configured.repositories)) or "none"
            raise AuditFailed(
                f"{repository!r} is not a listed repository (listed: {names}), nor one of your connected_accounts"
            )
        if not message.strip():
            raise AuditFailed("the message is empty")
        if len(message) > customer_reports.MOST_LETTERS_OF_MESSAGE:
            raise AuditFailed(f"the message is longer than {customer_reports.MOST_LETTERS_OF_MESSAGE} letters")
        deadline = Deadline()
        with source.cloned(address, repository, deadline) as code:
            written, question = customer_reports.brief_from(
                services.llm, code, message, deadline, services.redaction.redact
            )
        if question:
            say(
                f"Not sent to Kata: the message says too little to start with. "
                f"Your model provider got the scrubbed message and the code it read. "
                f"You could ask the customer:\n\n{question}"
            )
            return 0
        Kata(configured.kata_url, configured.kata_token, configured.ca_file).send_customer_report(
            customer_reports.as_sent(repository, written)
        )
    except (AuditFailed, ReadingFailed, KataFailed, settings.BadSettings) as failure:
        say(f"tokdio: not sent to Kata. {failure}")
        return 1
    say(
        f"{written['title']}\n\n{written['brief']}\n\nSent to Kata. Read it there and decide. "
        "The message itself stayed here; your model provider got the scrubbed text."
    )
    return 0


def tick_command(services, say):
    """The exit code of `hermes tokdio tick`."""
    try:
        configured = settings.load(services)
    except settings.BadSettings as failure:
        say(f"tokdio: no result, the tick failed. {failure}")
        return 1
    return tick.tick(services, say, configured)


def doctor_command(services, say, ui=None):
    """The exit code of `hermes tokdio doctor`."""
    def ask(prompt, default=""):
        return None if ui is None else ui.ask(prompt, default=default)

    def confirm(prompt, default=False):
        return False if ui is None else ui.confirm(prompt, default=default)

    return doctor.run(services, say, ask=ask, confirm=confirm)


def schedule_command(services, say, minutes, deliver):
    """The exit code of `hermes tokdio schedule`."""
    try:
        if not settings.load(services).kata_is_set:
            raise AuditFailed("no Kata address or token is set (hermes plugins config tokdio)")
        say(schedule.set_up(services.profile_home, minutes, deliver, Deadline(), prefix=services.cli_prefix))
    except (AuditFailed, settings.BadSettings, OSError) as failure:
        say(f"tokdio: no job was set up. {failure}")
        return 1
    return 0


def connect_command(services, say, kata_url, name, ui=None):
    """The exit code of `hermes tokdio connect`."""
    def ask(prompt, default=""):
        return None if ui is None else ui.ask(prompt, default=default)

    def confirm(prompt, default=False):
        return False if ui is None else ui.confirm(prompt, default=default)

    try:
        return connect.connect(services, say, kata_url=kata_url, name=name, ask=ask, confirm=confirm)
    except (AuditFailed, settings.BadSettings, KataFailed, OSError) as failure:
        say(f"tokdio: not connected. {failure}")
        return 1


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
