"""Check, and repair where it can, everything that keeps a Hermes from doing Kata's work."""

import json
import os
import re
import shutil

from . import schedule, scanners, settings, source
from .kata import Kata, KataFailed
from .process import AuditFailed, Deadline, run as run_program

REQUIRED_SCANNERS = ("git", "gitleaks", "trivy")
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


def check_repositories(services, say, deadline):
    """Kata only names a repository: the code is fetched with this computer's own sign-in."""
    prefix = services.cli_prefix
    url = str(services.settings.get("kata_url", "") or "").strip().rstrip("/")
    ca_file = os.path.expanduser(str(services.settings.get("ca_file", "") or ""))
    try:
        names = Kata(url, settings.token_of(services), ca_file).repositories()
        configured = settings.load(services)
    except (KataFailed, settings.BadSettings) as failure:
        say(f"✗ Repositories: could not be checked: {failure}")
        return False
    not_allowed, unread = [], []
    for name in names:
        address = configured.address_of(name)
        if address is None:
            not_allowed.append(name)
        elif not source.can_read(deadline.within(60), address):
            unread.append(name)
    if not_allowed:
        say(f"✗ Repositories: this Hermes is not allowed to audit {', '.join(not_allowed)}. "
            f"Run: {prefix} plugins config tokdio")
    if unread:
        say(f"✗ Repositories: this computer cannot read {', '.join(unread)}. Sign in to GitHub here "
            f"with an account that can: add an SSH key to it, or run gh auth login, then gh auth setup-git. Then run: {prefix} tokdio doctor")
    if not_allowed or unread:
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
    if _model_is_set(value):
        say("✓ Model: a model is set.")
        return True
    say(f"✗ Model: no model is set. Run: {prefix} model")
    return False


def check_scanners(services, say, confirm, deadline, which):
    required, optional = missing_scanners(which)
    if not required:
        say(_scanners_line([], optional))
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
            return True
    say(_scanners_line(required, optional))
    return not required


def run(services, say, *, ask=None, confirm=None, confirm_gateway=None, deadline=None, which=shutil.which,
        asks_accounts=True):
    """The exit code of `hermes tokdio doctor`: 0 when all seven checks pass."""
    ask = ask or _no_ask
    confirm = confirm or _no_confirm
    deadline = deadline or Deadline()
    results = [
        check_kata(services, say, deadline),
        check_job(services, say, confirm, deadline),
        check_gateway(services, say, confirm_gateway or confirm, deadline),
        check_accounts(services, say, ask, confirm, deadline, asks_accounts),
        check_repositories(services, say, deadline),
        check_model(services, say, deadline),
        check_scanners(services, say, confirm, deadline, which),
    ]
    return 0 if all(results) else 1
