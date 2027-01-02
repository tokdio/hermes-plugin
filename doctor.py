"""Check, and repair where it can, everything that keeps a Hermes from doing Kata's work."""

import contextlib
import contextvars
import json
import os
import re
import shutil
import threading
from concurrent.futures import ThreadPoolExecutor

from . import reading, schedule, scanners, settings, source
from .kata import Kata, KataFailed
from .process import AuditFailed, Deadline, run as run_program

REQUIRED_SCANNERS = ("git", "gitleaks", "trivy")
OPTIONAL_SCANNERS_ADD = {
    "jscpd": "copied code",
    "zizmor": "unsafe GitHub workflows",
    "bandit": "risky Python code",
    "oxlint": "JavaScript and TypeScript tests that check nothing",
}
REPOSITORY_TIME_LIMIT_SECONDS = 30
ALL_REPOSITORIES_TIME_LIMIT_SECONDS = 60
REPOSITORIES_AT_ONCE = 8
MODEL_TIME_LIMIT_SECONDS = 40
MODEL_CALL_TIME_LIMIT_SECONDS = 30
# Holds nothing of any repository.
MODEL_QUESTION = 'Answer with the JSON {"ready": true}.'
WHY_NO_ANSWER = {
    "busy": "the model is busy or over its limit. Try again later, or choose another model",
    "refused": "the model's provider refused the sign-in. Sign in again",
    "slow": "no answer in time. Try again, or choose another model",
    "other": "the test question failed. Check your model",
}
_ACCOUNT = re.compile(r"[A-Za-z0-9-]+")


def _no_ask(_prompt, default=""):
    return None


def _no_confirm(_prompt, default=False):
    return False


def missing_scanners(which=shutil.which):
    """(required, optional) tools the audit uses that are not installed."""
    required = REQUIRED_SCANNERS
    optional = tuple(name for name in scanners.INSTALL_HINTS if name not in required)
    return (
        [name for name in required if which(name) is None],
        [name for name in optional if which(name) is None],
    )


def _scanner_hints(required):
    return "; ".join(scanners.INSTALL_HINTS[name] for name in required)


def _scanners_line(required, optional):
    if required:
        return f"✗ Scanners: missing {', '.join(required)}. Install: {_scanner_hints(required)}"
    line = "✓ Scanners: git, gitleaks and trivy are installed."
    if optional:
        line += " Optional not installed: " + ", ".join(optional) + "."
    return line


def check_kata(services, say, deadline):
    """Kata is reached with the kept token, without taking work or copying a key."""
    prefix = services.cli_prefix
    url = str(services.settings.get("kata_url", "") or "").strip().rstrip("/")
    token = settings.token_of(services)
    if not url or not token:
        say(f"✗ Kata: no address or token is kept. Run: {prefix} tokdio connect")
        return False
    ca_file = os.path.expanduser(str(services.settings.get("ca_file", "") or ""))
    try:
        Kata(url, token, ca_file).check()
    except KataFailed as failure:
        say(f"✗ Kata: {failure}. Run: {prefix} tokdio connect")
        return False
    say(f"✓ Kata: reached {url} with the kept token.")
    return True


def _can_read(deadline, address):
    try:
        return source.can_read(deadline.within(REPOSITORY_TIME_LIMIT_SECONDS), address)
    except AuditFailed:
        return None  # no time was left to start on it


def _how_to_give_access(unread, prefix):
    """`unread` is {repository: the address git was asked for}."""
    lines = [f"✗ Repositories: this computer cannot read {', '.join(unread)}."]
    on_github = False
    for address in unread.values():
        if address.startswith(settings.GITHUB + "/"):
            on_github = True
            address = "git@github.com:" + address.removeprefix(settings.GITHUB + "/")
        shown = re.sub(r"(https?://)[^/@]+@", r"\1", address)  # never a password that stands in an address
        lines.append(f"  Test it: git ls-remote {shown} HEAD")
    if on_github:
        lines.append("  Give this computer access: add an SSH key at https://github.com/settings/keys (one that asks for "
                     "no passphrase each time), or run gh auth login and then gh auth setup-git.")
    else:
        lines.append("  Give this computer access to it.")
    lines.append(f"  Then run: {prefix} tokdio doctor")
    return "\n".join(lines)


def check_repositories(services, say, deadline):
    """Kata only names a repository: the code is fetched with this computer's own sign-in."""
    prefix = services.cli_prefix
    url = str(services.settings.get("kata_url", "") or "").strip().rstrip("/")
    ca_file = os.path.expanduser(str(services.settings.get("ca_file", "") or ""))
    try:
        kata = Kata(url, settings.token_of(services), ca_file)
        names = kata.repositories()
        configured = settings.load(services)
    except (KataFailed, settings.BadSettings) as failure:
        say(f"✗ Repositories: could not be checked: {failure}")
        return False
    addresses = {name: configured.address_of(name) for name in names}
    not_allowed = [name for name, address in addresses.items() if address is None]
    allowed = {name: address for name, address in addresses.items() if address is not None}
    all_of_them = deadline.within(ALL_REPOSITORIES_TIME_LIMIT_SECONDS)
    with ThreadPoolExecutor(REPOSITORIES_AT_ONCE) as together:
        answers = dict(zip(allowed, together.map(lambda address: _can_read(all_of_them, address), allowed.values()),
                           strict=True))
    checked = {name: answer for name, answer in answers.items() if answer is not None}
    if checked:
        # An older Kata does not take this, and the check is the person's whether Kata hears of it or not.
        with contextlib.suppress(Exception):
            kata.send_readable(checked)
    unread = {name: allowed[name] for name, answer in checked.items() if not answer}
    not_in_time = [name for name in allowed if name not in checked]
    if not_allowed:
        say(f"✗ Repositories: this Hermes is not allowed to audit {', '.join(not_allowed)}. "
            f"Run: {prefix} plugins config tokdio")
    if unread:
        say(_how_to_give_access(unread, prefix))
    if not_in_time:
        say(f"✗ Repositories: not checked in time: {', '.join(not_in_time)}. Run: {prefix} tokdio doctor")
    if not_allowed or unread or not_in_time:
        return False
    say(f"✓ Repositories: this computer can read all {len(names)} that Kata names." if names
        else "✓ Repositories: Kata names none to read yet.")
    return True


def check_job(services, say, confirm, deadline):
    prefix = services.cli_prefix
    try:
        if schedule.job_is_there(services.profile_home, deadline):
            say(f"✓ Job: the job that calls Kata every {schedule.JOB_MINUTES} minutes is set up.")
            return True
    except AuditFailed as failure:
        say(f"✗ Job: could not be checked: {failure}. Run: {prefix} tokdio schedule")
        return False
    if not confirm(f"The job that calls Kata every {schedule.JOB_MINUTES} minutes is missing. Add it now, without a model?", default=True):
        say(f"✗ Job: missing. Run: {prefix} tokdio schedule")
        return False
    try:
        schedule.set_up(services.profile_home, schedule.JOB_MINUTES, "local", deadline, prefix=prefix)
    except (AuditFailed, OSError) as failure:
        say(f"✗ Job: could not be added: {failure}. Run: {prefix} tokdio schedule")
        return False
    try:
        if schedule.job_is_there(services.profile_home, deadline):
            say("✓ Job: added.")
            return True
    except AuditFailed as failure:
        say(f"✗ Job: could not be checked again: {failure}. Run: {prefix} tokdio schedule")
        return False
    say(f"✗ Job: still missing after it was set up. Run: {prefix} tokdio schedule")
    return False


def check_gateway(services, say, confirm, deadline):
    prefix = services.cli_prefix
    try:
        if schedule.gateway_is_running(services.profile_home, deadline):
            say("✓ Gateway: Hermes's gateway is running.")
            return True
    except AuditFailed as failure:
        say(f"✗ Gateway: could not be checked: {failure}. Run: {prefix} gateway install")
        return False
    question = ("Kata can only reach you while Hermes's gateway runs. It is Hermes's own background service, "
                "so it also runs your other scheduled jobs and chat connections. Start it now?")
    if not confirm(question, default=True):
        say(f"✗ Gateway: not running. Run: {prefix} gateway install")
        return False
    try:
        schedule.start_gateway(services.profile_home, deadline, prefix=prefix)
    except (AuditFailed, OSError) as failure:
        say(f"✗ Gateway: not started: {failure}. Run: {prefix} gateway install")
        return False
    say("✓ Gateway: started.")
    return True


def _accounts_are_valid(services):
    accounts = services.settings.get("connected_accounts", []) or []
    return (
        isinstance(accounts, list)
        and len(accounts) > 0
        and all(_ACCOUNT.fullmatch(str(name)) for name in accounts)
    )


def check_accounts(services, say, ask, confirm, deadline, asks=True):
    prefix = services.cli_prefix
    if _accounts_are_valid(services):
        accounts = services.settings.get("connected_accounts", []) or []
        say("✓ connected_accounts: " + ", ".join(str(name) for name in accounts) + ".")
        return True
    if asks:
        from . import connect  # the same account question connect uses
        connect._ask_connected_accounts(services, say, ask, confirm)
    if _accounts_are_valid(services):
        accounts = services.settings.get("connected_accounts", []) or []
        say("✓ connected_accounts: " + ", ".join(str(name) for name in accounts) + ".")
        return True
    say(f"✗ connected_accounts: not set. Run: {prefix} plugins config tokdio")
    return False


def _model_is_set(value):
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, dict):
        return _model_is_set(value.get("default") or value.get("model"))
    return False


def _in_background(work):
    """Start `work` now. The returned call waits for it, and gives None when it is not over in time."""
    outcome = []
    context = contextvars.copy_context()  # Hermes may keep whose call this is there

    def keep():
        try:
            outcome.append((context.run(work), None))
        except BaseException as failure:  # noqa: BLE001 raised again by the one who waits
            outcome.append((None, failure))

    thread = threading.Thread(target=keep, daemon=True)
    thread.start()

    def wait(seconds=None):
        thread.join(seconds)
        if not outcome:
            return None
        result, failure = outcome[0]
        if failure is not None:
            raise failure
        return result

    return wait


def _why_no_answer(failure):
    """One of WHY_NO_ANSWER. The provider's own words are never shown: they may hold a key."""
    words = f"{type(failure).__name__} {failure}".lower()
    if isinstance(failure, TimeoutError) or re.search(r"timed out|timeout", words):
        return "slow"
    if re.search(r"\b(429|402|503|529)\b|rate.?limit|overloaded|quota|insufficient", words):
        return "busy"
    if re.search(r"\b(401|403)\b|authentication|unauthorized|permission.?denied|invalid.{0,3}api.{0,3}key", words):
        return "refused"
    return "other"


def _ask_model(llm):
    """"" when the model answered, else why not. Asked as an audit asks, so the same settings apply."""
    try:
        llm.structured(
            MODEL_QUESTION, ["Answer now."], task=reading.LLM_TASK, purpose="tokdio.doctor",
            timeout=MODEL_CALL_TIME_LIMIT_SECONDS,
        )
    except Exception as failure:  # noqa: BLE001 any provider or configuration error of the host
        return _why_no_answer(failure)
    return ""


def check_model(services, say, deadline):
    prefix = services.cli_prefix
    try:
        output = schedule.hermes_output(
            services.profile_home, deadline, "config", "get", "model", "--json", time_limit=30
        )
        value = json.loads(output.decode() or '""')
    except (AuditFailed, OSError, ValueError, UnicodeDecodeError) as failure:
        say(f"✗ Model: could not be checked: {failure}. Run: {prefix} model")
        return False
    if not _model_is_set(value):
        say(f"✗ Model: no model is set. Run: {prefix} model")
        return False
    why = _in_background(lambda: _ask_model(services.llm))(deadline.limit(MODEL_TIME_LIMIT_SECONDS))
    if why is None:
        why = "slow"
    if not why:
        say("✓ Model: Hermes's model answered a test question.")
        return True
    line = f"✗ Model: {WHY_NO_ANSWER[why]}: {prefix} model"
    if not reading.has_second_model(services, deadline):
        line += ("\n  Hermes can use a second model when the first is busy or does not answer. "
                 f"Add one with: {prefix} fallback add")
    say(line)
    return False


def _offer_optional_scanners(say, confirm, deadline, which, missing):
    """One question for all of them. The audit works without, so no answer here is a failure."""
    brew = which("brew")
    if not brew:
        say("\n".join(["  To add the optional ones, if you want them:", *(
            f"  {name}, for {OPTIONAL_SCANNERS_ADD.get(name, 'more checks')}: {scanners.INSTALL_HINTS[name]}"
            for name in missing
        )]))
        return
    adds = "; ".join(f"{name} finds {OPTIONAL_SCANNERS_ADD.get(name, 'more')}" for name in missing)
    if not confirm(f"Add the optional scanners with brew now? The audit works without them. {adds}.", default=True):
        return
    say(f"Installing {', '.join(missing)} with brew. This can take a few minutes.")
    # What is there afterwards counts, not how brew ended.
    with contextlib.suppress(AuditFailed, OSError):
        run_program("brew", [brew, "install", *missing], deadline=deadline, time_limit=900)
    left = [name for name in missing if which(name) is None]
    if left:
        say(f"  Optional scanners that could not be installed: {', '.join(left)}. The audit works without them.")
    else:
        say(f"✓ Scanners: installed {', '.join(missing)}.")


def check_scanners(services, say, confirm, confirm_optional, deadline, which):
    required, optional = missing_scanners(which)
    if not required:
        say(_scanners_line([], optional))
        if optional:
            _offer_optional_scanners(say, confirm_optional, deadline, which, optional)
        return True
    brew = which("brew")
    if brew and confirm(f"Missing scanners: {', '.join(required)}. Install them with brew now?", default=True):
        say(f"Installing {', '.join(required)} with brew. This can take a few minutes.")
        try:
            run_program("brew", [brew, "install", *required], deadline=deadline, time_limit=900)
        except (AuditFailed, OSError) as failure:
            say(f"✗ Scanners: install failed: {failure}. Install: {_scanner_hints(required)}")
            return False
        required, optional = missing_scanners(which)
        if not required:
            say(_scanners_line([], optional))
            if optional:
                _offer_optional_scanners(say, confirm_optional, deadline, which, optional)
            return True
    say(_scanners_line(required, optional))
    return not required


def run(services, say, *, ask=None, confirm=None, confirm_gateway=None, confirm_optional=None, deadline=None,
        which=shutil.which, asks_accounts=True):
    """The exit code of `hermes tokdio doctor`: 0 when all seven checks pass."""
    ask = ask or _no_ask
    confirm = confirm or _no_confirm
    deadline = deadline or Deadline()
    # The model can be slow to answer, so it is asked while the other checks run.
    about_model = []
    model = _in_background(lambda: check_model(services, about_model.append, deadline))

    def tell_model():
        passed = model()
        for line in about_model:
            say(line)
        return passed

    results = [
        check_kata(services, say, deadline),
        check_job(services, say, confirm, deadline),
        check_gateway(services, say, confirm_gateway or confirm, deadline),
        check_accounts(services, say, ask, confirm, deadline, asks_accounts),
        check_repositories(services, say, deadline),
        tell_model(),
        check_scanners(services, say, confirm, confirm_optional or confirm, deadline, which),
    ]
    return 0 if all(results) else 1
