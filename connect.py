"""Connect this Hermes to Kata with a short code, without a pasted token."""

import os
import re
import shutil
import time

from . import scanners, schedule, settings
from .kata import (
    Kata,
    KataFailed,
    KataPending,
    begin_connection,
    checked_opener,
    fetch_connection_token,
)
from .process import AuditFailed, Deadline

DEFAULT_KATA_URL = "https://kata.tokdio.com"
JOB_MINUTES = 2
_ACCOUNT = re.compile(r"[A-Za-z0-9-]+")


def _no_ask(_prompt, default=""):
    return None


def _no_confirm(_prompt, default=False):
    return False


def missing_scanners(which=shutil.which):
    """(required, optional) tools the audit uses that are not installed."""
    required = ("git", "gitleaks", "trivy")
    optional = tuple(name for name in scanners.INSTALL_HINTS if name not in required)
    return (
        [name for name in required if which(name) is None],
        [name for name in optional if which(name) is None],
    )


def _say_missing_scanners(say, which):
    required, optional = missing_scanners(which)
    if not required and not optional:
        say("All the scanners the audit uses are installed.")
        return
    if required:
        say("Missing scanners (needed for an audit):")
        for name in required:
            say(f"  {name}: {scanners.INSTALL_HINTS[name]}")
    if optional:
        say("Optional scanners not installed:")
        for name in optional:
            say(f"  {name}: {scanners.INSTALL_HINTS[name]}")
    say("Nothing was installed.")


def _ask_connected_accounts(services, say, ask, confirm):
    say("If you name GitHub accounts, whoever controls Kata may have any repository of theirs audited "
        "that this computer can read, and get its findings. Not its code, and no found secret.")
    current = services.settings.get("connected_accounts", []) or []
    left_as_it_is = "connected_accounts is left as it is." + (
        "" if current else f" Until you set it, audits asked for in Kata fail: {services.cli_prefix} plugins config tokdio"
    )
    if not confirm("Name your GitHub accounts now? Without them this Hermes refuses the audits you ask for in Kata.", default=not current):
        say(left_as_it_is)
        return None
    if isinstance(current, list) and current:
        say("Now Kata may name: " + ", ".join(str(name) for name in current))
    typed = ask("GitHub accounts Kata may name, with commas between (empty changes nothing)", default="")
    if not (typed or "").strip():
        say(left_as_it_is)
        return None
    names = [part.strip() for part in typed.replace(" ", ",").split(",") if part.strip()]
    if not all(_ACCOUNT.fullmatch(name) for name in names):
        say('Each account has only letters, digits and hyphens, such as "me". Nothing was changed.')
        return None
    services.settings.set("connected_accounts", names)
    say("Kata may name repositories of these GitHub accounts: " + ", ".join(names))
    return names


def _set_up_job(services, say, confirm, deadline):
    if not confirm(f"Add the job that calls Kata every {JOB_MINUTES} minutes, without a model?", default=True):
        say(f"No job was added. Set it up later with: {services.cli_prefix} tokdio schedule")
        return
    try:
        say(schedule.set_up(services.profile_home, JOB_MINUTES, "local", deadline, prefix=services.cli_prefix))
    except (AuditFailed, OSError) as failure:
        say(f"The job was not set up: {failure}")
        say(f"Set it up with this one command: {services.cli_prefix} tokdio schedule")


def _wait_for_token(url, start, ca_file, sleep, clock):
    interval = max(1, int(start["interval"]))
    ends_at = clock() + max(1, int(start["expires_in"]))
    while True:
        try:
            return fetch_connection_token(url, start["secret"], ca_file)
        except KataPending:
            if clock() >= ends_at:
                raise KataFailed("Kata did not get a Connect in time. Run hermes tokdio connect again.") from None
            sleep(interval)


def connect(services, say, *, kata_url="", name="", ask=None, confirm=None, sleep=time.sleep,
            clock=time.monotonic, which=shutil.which, deadline=None):
    """The exit code of `hermes tokdio connect`."""
    ask = ask or _no_ask
    confirm = confirm or _no_confirm
    deadline = deadline or Deadline()
    chosen = (kata_url or "").strip()
    if not chosen:
        chosen = str(services.settings.get("kata_url", "") or "").strip()
    chosen = (chosen or DEFAULT_KATA_URL).rstrip("/")
    ca_file = os.path.expanduser(str(services.settings.get("ca_file", "") or ""))
    checked_opener(chosen, ca_file, "Kata")
    computer_name = (name or "").strip() or "hermes"
    start = begin_connection(chosen, computer_name, ca_file)
    say("On Repositories in Kata, type this code:")
    say("")
    say(f"    {start['code']}")
    say("")
    say(f"Kata: {chosen}")
    say("Waiting for you to press Use this code, then Connect.")
    token = _wait_for_token(chosen, start, ca_file, sleep, clock)
    kept = settings.keep_token(services, token)
    say(f"Token kept in {kept}. It is never shown.")
    exit_code = 0
    try:
        services.settings.set("kata_url", chosen)
    except Exception as failure:  # noqa: BLE001 told, and the health of the connection is checked next
        say(f"Kata's address could not be saved in Hermes's settings: {failure}")
        say(f"Set it with: {services.cli_prefix} plugins config tokdio")
        exit_code = 1
    try:
        Kata(chosen, token, ca_file).work()
    except KataFailed as failure:
        say(f"The token was kept, but Kata's first call failed: {failure}")
        return 1
    say(f"Connected as {computer_name}. Kata's Repositories page shows it now.")
    _ask_connected_accounts(services, say, ask, confirm)
    _set_up_job(services, say, confirm, deadline)
    _say_missing_scanners(say, which)
    return exit_code
