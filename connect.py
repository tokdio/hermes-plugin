"""Connect this Hermes to Kata with a short code, without a pasted token."""

import os
import re
import shutil
import time
import urllib.parse

from . import doctor, settings
from .kata import (
    Kata,
    KataFailed,
    KataPending,
    begin_connection,
    checked_opener,
    fetch_connection_token,
)
from .process import Deadline

DEFAULT_KATA_URL = "https://kata.tokdio.com"
_ACCOUNT = re.compile(r"[A-Za-z0-9-]+")


def _no_ask(_prompt, default=""):
    return None


def _no_confirm(_prompt, default=False):
    return False


def _yes(_prompt, default=False):
    """Connecting does what is the plugin's own without asking. The gateway is Hermes's: that is asked."""
    return True


def _ask_connected_accounts(services, say, ask, confirm, suggested=()):
    say("If you name GitHub accounts, whoever controls Kata may have any repository of theirs audited "
        "that this computer can read, and get its findings. Not its code, and no found secret.")
    current = services.settings.get("connected_accounts", []) or []
    existing = [str(name) for name in current] if isinstance(current, list) else []
    left_as_it_is = "connected_accounts is left as it is." + (
        "" if current else f" Until you set it, audits asked for in Kata fail: {services.cli_prefix} plugins config tokdio"
    )
    valid = []
    for name in suggested:
        if isinstance(name, str) and _ACCOUNT.fullmatch(name) and name.lower() not in {each.lower() for each in valid}:
            valid.append(name)
    if valid:
        say("Kata has these GitHub accounts connected: " + ", ".join(valid))
        known = {name.lower() for name in existing}
        names = existing + [name for name in valid if name.lower() not in known]
        services.settings.set("connected_accounts", names)
        say("Kata may name repositories of these GitHub accounts: " + ", ".join(names))
        say(f"To change that: {services.cli_prefix} plugins config tokdio")
        return names
    if not confirm("Name your GitHub accounts now? Without them this Hermes refuses the audits you ask for in Kata.", default=not current):
        say(left_as_it_is)
        return None
    if existing:
        say("Now Kata may name: " + ", ".join(existing))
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
    say("Before you connect: this computer must be able to clone your repositories with git, over SSH or with gh. "
        "Test it: git ls-remote git@github.com:OWNER/REPO.git HEAD")
    # Kata fills the code in only for a browser on this network, and a link alone never connects.
    say("Open this page and press Connect:")
    say(f"{chosen}/settings/hermes?{urllib.parse.urlencode({'code': start['code']})}")
    say(f"If the page asks for the code, type: {start['code']}")
    say("Waiting for you to press Connect.")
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
        _, _, _, suggested_accounts = Kata(chosen, token, ca_file).work()
    except KataFailed as failure:
        say(f"The token was kept, but Kata's first call failed: {failure}")
        return 1
    say(f"Connected as {computer_name}. Kata's Repositories page shows it now.")
    # Set here, from what Kata suggests; the checks then only report it.
    _ask_connected_accounts(services, say, ask, confirm, suggested_accounts)
    checked = doctor.run(services, say, ask=ask, confirm=_yes, confirm_gateway=confirm,
                         confirm_optional=confirm, deadline=deadline, which=which, asks_accounts=False)
    if exit_code == 0:
        exit_code = checked
    if exit_code == 0:
        say("This Hermes now does what you ask for in Kata, while its gateway runs.")
    else:
        say(f"Connected, but not everything is ready. Fix what is marked ✗ above, then run: {services.cli_prefix} tokdio doctor")
    return exit_code
