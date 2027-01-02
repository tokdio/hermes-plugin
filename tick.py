"""One round with Kata, for a scheduled job: print what a person should hear, or nothing."""

import functools
import json
import os
from pathlib import Path

from . import advice, audit, levels, reading, reading_retries, source
from .checked import why_it_stopped
from .kata import Kata, KataFailed, KataRefused
from .process import ACCOUNT_NOT_ALLOWED, OTHER_FAILURE, AuditFailed, Deadline
from .reading import ReadingFailed

# Inside the 30 minutes Kata lends a job out for.
AUDIT_TIME_LIMIT_SECONDS = 20 * 60
LEVELS_TIME_LIMIT_SECONDS = 5 * 60
TAKEN_FILE = "notices-printed.json"


def _pass_on_notices(kata, say, notices, data_folder):
    """Each notice is printed once, also when telling Kata fails."""
    taken_file = Path(data_folder) / TAKEN_FILE
    try:
        printed = json.loads(taken_file.read_text())
    except FileNotFoundError:
        printed = []
    for notice in notices:
        # Ids and addresses keep two servers' notices apart.
        key = f"{notice['id']} {notice['url']}"
        if key not in printed:
            say(f"{notice['text']}\n{notice['url']}".strip())
            printed = [*printed[-999:], key]
            replacement = taken_file.with_suffix(".new")
            replacement.write_text(json.dumps(printed))
            os.replace(replacement, taken_file)
        kata.take_notice(notice["id"])


def _address(settings, repository):
    address = settings.address_of(repository)
    if address is None:
        raise AuditFailed(
            f"Kata asked for {repository!r}, which is not on the list of repositories "
            "nor in one of the connected_accounts", ACCOUNT_NOT_ALLOWED,
        )
    return address


def _advise(kata, services, settings, request, deadline):
    try:
        address = _address(settings, request["repo"])
        with source.before_and_after(address, request["repo"], deadline, request["commit"]) as (before, after, changed):
            given = advice.advise(
                services.llm, before, after, changed, request["packages"], request["path"], request["claim"], request["checks"],
                services.data_dir, deadline, scrub=services.redaction.redact,
            )
        kata.send_advice({"job_id": request["job_id"], **given})
    except Exception as failure:
        if isinstance(failure, KataFailed) and not isinstance(failure, KataRefused):
            raise  # Kata was not there. It hands the advice out again.
        try:
            kata.send_failure(request["job_id"], getattr(failure, "reason", OTHER_FAILURE))
        except KataFailed as not_told:
            raise AuditFailed(f"{failure}. Kata does not know: {not_told}") from None
        raise


def _verify(kata, settings, request, data_folder, deadline):
    """The audit Kata asks for: our own list's address, the named commit, no model."""
    repository = request["repo"]
    with source.cloned(_address(settings, repository), repository, deadline, request["commit"]) as code:
        result = audit.run(
            code, data_folder, deadline, job_id=request["job_id"], ask_registries=settings.ask_public_registries,
        )
    kata.send_audit(result.findings_file.read_bytes())
    reading_retries.after_audit(data_folder, repository, result)


def _look(kata, services, settings, request, deadline):
    """A first or a new look at a repository: the default branch as it is now, read by the
    model too. Kata shows the person why it failed, in fixed words."""
    repository = request["repo"]
    try:
        with source.cloned(_address(settings, repository), repository, deadline) as code:
            result = audit.run(
                code, services.data_dir, deadline, llm=services.llm, job_id=request["job_id"], scrub=services.redaction.redact,
                ask_registries=settings.ask_public_registries,
                second_model=functools.partial(reading.has_second_model, services),
            )
        kata.send_audit(result.findings_file.read_bytes())
    except Exception as failure:
        if isinstance(failure, KataFailed) and not isinstance(failure, KataRefused):
            raise  # Kata was not there. It hands the look out again.
        try:
            kata.send_failure(request["job_id"], getattr(failure, "reason", OTHER_FAILURE))
        except KataFailed as not_told:
            raise AuditFailed(f"{failure}. Kata does not know: {not_told}") from None
        raise
    reading_retries.after_audit(services.data_dir, repository, result)


def _read_again(kata, services, settings, deadline):
    """A reading that stopped for a passing reason, tried once more: the default branch as it is now,
    sent to Kata without having been asked for."""
    taken = reading_retries.take(services.data_dir)
    if taken is None:
        return
    repository = taken.repository
    address = settings.address_of(repository)
    if address is None or repository.casefold() not in (name.casefold() for name in kata.repositories()):
        reading_retries.forget(services.data_dir, repository)
        return
    with source.cloned(address, repository, deadline) as code:
        result = audit.run(
            code, services.data_dir, deadline, llm=services.llm, scrub=services.redaction.redact,
            ask_registries=settings.ask_public_registries, second_model=functools.partial(reading.has_second_model, services),
        )
    if not reading_retries.is_still_wanted(services.data_dir, taken):
        return
    # A try that read nothing tells Kata nothing new.
    if not result.reading_failure or result.reading_partial:
        try:
            kata.send_audit(result.findings_file.read_bytes())
        except KataRefused:
            reading_retries.finish(services.data_dir, taken, again=False)
            raise
    reading_retries.finish(services.data_dir, taken, again=result.reading_may_be_retried)


def _do_the_work(services, say, settings):
    kata = Kata(settings.kata_url, settings.kata_token, settings.ca_file)
    # The account suggestions are for connect; a later call changes no setting.
    audits, wanted_advice, notices, _ = kata.work()
    services.data_dir.mkdir(parents=True, exist_ok=True)
    _pass_on_notices(kata, say, notices, services.data_dir)
    if audits and audits[0]["commit"]:
        _verify(kata, settings, audits[0], services.data_dir, Deadline(AUDIT_TIME_LIMIT_SECONDS))
    elif audits:
        _look(kata, services, settings, audits[0], Deadline(AUDIT_TIME_LIMIT_SECONDS))
    if wanted_advice:
        _advise(kata, services, settings, wanted_advice[0], Deadline(AUDIT_TIME_LIMIT_SECONDS))
    if not audits and not wanted_advice:
        _read_again(kata, services, settings, Deadline(AUDIT_TIME_LIMIT_SECONDS))


def _exchange_levels(_services, _say, settings):
    kata = Kata(settings.kata_url, settings.kata_token, settings.ca_file)
    levels.exchange(kata, settings, Deadline(LEVELS_TIME_LIMIT_SECONDS))


def tick(services, say, settings):
    """The exit code. Silence means there was nothing to do."""
    if not settings.kata_is_set:
        say("tokdio tick: no Kata address or token is set (hermes plugins config tokdio)")
        return 1
    exit_code = 0
    for part in (_do_the_work, _exchange_levels):
        try:
            part(services, say, settings)
        except (AuditFailed, KataFailed, ReadingFailed, levels.LevelsFailed, OSError) as failure:
            say(f"tokdio tick failed: {failure}")
            exit_code = 1
            if isinstance(failure, KataFailed) and not isinstance(failure, KataRefused):
                break  # Kata is not there for the next part either.
        except Exception as error:  # noqa: BLE001 told, and the round ends red
            say(f"tokdio tick failed: {why_it_stopped(error)}")
            exit_code = 1
    return exit_code
