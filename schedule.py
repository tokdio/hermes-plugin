"""Let Hermes itself do a round with Kata every few minutes: its own scheduled job, without a model."""

import os
import re
import shlex
import shutil
from pathlib import Path

from .process import AuditFailed, ProgramFailed, bare_environment, run

SCRIPT_NAME = "tokdio-tick.sh"
JOB_NAME = "Kata: scans and notices"
JOB_MINUTES = 2
TIME_LIMIT_SECONDS = 60
GATEWAY_TIME_LIMIT_SECONDS = 120
# The scheduler's PATH is short, so the script names the folders these are in now.
_PROGRAMS = ("git", "gitleaks", "trivy", "zizmor", "bandit", "oxlint", "jscpd", "bwrap")
_WHERE_NOTICES_GO = re.compile(r"[\w@:.+-]{1,200}")


def _script(hermes, hermes_home):
    folders = dict.fromkeys(str(Path(found).parent) for found in map(shutil.which, _PROGRAMS) if found)
    return (
        "#!/bin/bash\n# One round with Kata: scan what it asks for, print what a person should hear.\n"
        f"export HERMES_HOME={shlex.quote(str(hermes_home))}\n"
        f"export PATH={shlex.quote(os.pathsep.join(folders))}:\"$PATH\"\n"
        f"exec {shlex.quote(hermes)} tokdio tick\n"
    )


def hermes_output(hermes_home, deadline, *arguments, time_limit=TIME_LIMIT_SECONDS):
    hermes = shutil.which("hermes")
    if hermes is None:
        raise AuditFailed("the program hermes was not found")
    environment = bare_environment(HERMES_HOME=str(hermes_home))
    return run("hermes " + arguments[0], [hermes, *arguments], deadline=deadline, time_limit=time_limit, env=environment)


def job_is_there(hermes_home, deadline):
    """Whether Hermes has the job that runs the tick script."""
    return SCRIPT_NAME.encode() in hermes_output(hermes_home, deadline, "cron", "list", "--all")


# Hermes says a gateway is up in each of these ways, on each platform.
_RUNNING_GATEWAY_LINES = (
    "gateway is running",
    "gateway service is running",
    "gateway is supervised by launchd",
    "detached fallback process is running",
    "detached gateway process is running",
    "gateway process running",
    "gateway process is running",
)


def gateway_is_running(hermes_home, deadline):
    """What `hermes gateway status` says, read from its own words. The stopped
    forms (`Gateway is not running`, `gateway service is stopped`, `Gateway
    service is not loaded`, `No gateway process detected`) match none of these."""
    output = hermes_output(hermes_home, deadline, "gateway", "status", time_limit=GATEWAY_TIME_LIMIT_SECONDS)
    said = output.decode("utf-8", "replace").lower()
    return any(line in said for line in _RUNNING_GATEWAY_LINES)


def start_gateway(hermes_home, deadline, prefix="hermes"):
    """Install and start Hermes's background gateway through Hermes's own commands, and prove it runs."""
    if gateway_is_running(hermes_home, deadline):
        return f"The gateway was already running. Check it with: {prefix} gateway status"
    try:
        hermes_output(hermes_home, deadline, "gateway", "install", "--start-now", time_limit=GATEWAY_TIME_LIMIT_SECONDS)
    except ProgramFailed as failure:
        raise AuditFailed(f"the gateway could not be started: {failure.last_line()}") from None
    if not gateway_is_running(hermes_home, deadline):
        try:
            hermes_output(hermes_home, deadline, "gateway", "start", time_limit=GATEWAY_TIME_LIMIT_SECONDS)
        except ProgramFailed as failure:
            raise AuditFailed(f"the gateway could not be started: {failure.last_line()}") from None
    if not gateway_is_running(hermes_home, deadline):
        raise AuditFailed("the gateway is not running yet")
    return f"The gateway is installed and running. Check it with: {prefix} gateway status\nTo stop it: {prefix} gateway stop"


def set_up(hermes_home, minutes, deliver, deadline, prefix="hermes"):
    """What to tell the person. A job that is there already stays as it is."""
    if not 1 <= minutes <= 60:
        raise AuditFailed("the minutes between two rounds are 1 to 60")
    if not _WHERE_NOTICES_GO.fullmatch(deliver) or deliver.startswith("-"):
        raise AuditFailed(f"{deliver!r} is no place Hermes can deliver to")
    hermes = shutil.which("hermes")
    if hermes is None:
        raise AuditFailed("the program hermes was not found")
    environment = bare_environment(HERMES_HOME=str(hermes_home))

    def ask_hermes(*arguments):
        return run("hermes cron", [hermes, "cron", *arguments], deadline=deadline, time_limit=TIME_LIMIT_SECONDS, env=environment)

    if SCRIPT_NAME.encode() in ask_hermes("list", "--all"):
        return f"Hermes already has a job that runs {SCRIPT_NAME}. Nothing was changed. See it with: hermes cron list --all"
    script = hermes_home / "scripts" / SCRIPT_NAME
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(_script(hermes, hermes_home))
    script.chmod(0o700)
    ask_hermes("create", f"every {minutes}m", "--name", JOB_NAME, "--script", SCRIPT_NAME, "--no-agent", "--deliver", deliver)
    if SCRIPT_NAME.encode() not in ask_hermes("list"):
        raise AuditFailed("Hermes did not keep the job")
    kept = "are kept on this computer only" if deliver == "local" else f"go to {deliver}"
    return (f"Hermes now does a round with Kata every {minutes} minutes, without a model unless Kata asks for a reading. Notices {kept}.\n"
            f"It runs while Hermes's gateway runs: {prefix} gateway status\n"
            f"To end it: {prefix} cron list, then {prefix} cron remove <its number>")
