"""Let Hermes itself do a round with Kata every few minutes: its own scheduled job, without a model."""

import os
import re
import shlex
import shutil
from pathlib import Path

from .process import AuditFailed, bare_environment, run

SCRIPT_NAME = "tokdio-tick.sh"
JOB_NAME = "Kata: scans and notices"
TIME_LIMIT_SECONDS = 60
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
