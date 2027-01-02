"""Run outside programs with a time limit and a small environment."""

import os
import subprocess
import time

# The only words about a failure that Kata is sent: a message could quote the code.
CANNOT_CLONE = "cannot_clone"
ACCOUNT_NOT_ALLOWED = "account_not_allowed"
SCANNER_MISSING = "scanner_missing"
TOOK_TOO_LONG = "took_too_long"
TOO_BIG = "too_big"
OTHER_FAILURE = "audit_failed"


class AuditFailed(Exception):
    """The audit cannot be trusted, so no result is delivered."""

    def __init__(self, message, reason=OTHER_FAILURE):
        super().__init__(message)
        self.reason = reason


class Deadline:
    """The moment by which a whole audit must be over."""

    def __init__(self, seconds=None):
        self._ends_at = None if seconds is None else time.monotonic() + seconds

    def within(self, seconds):
        """A deadline of its own for one part, never later than this one."""
        return Deadline(self.limit(seconds))

    def limit(self, step_limit_seconds):
        if self._ends_at is None:
            return step_limit_seconds
        remaining = self._ends_at - time.monotonic()
        if remaining <= 0:
            raise AuditFailed("the audit ran out of time", TOOK_TOO_LONG)
        return min(step_limit_seconds, remaining)


def bare_environment(**extra):
    """PATH and HOME are what a program needs to be found and to start."""
    kept = {name: os.environ[name] for name in ("PATH", "HOME", "TMPDIR") if name in os.environ}
    return {**kept, **extra}


def proxy_environment():
    """The proxy this computer names, for a program that goes out through the network."""
    return {name: value for name, value in os.environ.items() if name.upper().endswith("_PROXY")}


def run(name, command, *, deadline, time_limit, cwd=None, env=None, silent_when_well=False, ends_well=(0,)):
    """Return the standard output. The error output of a scanner may quote the code, so it
    is never passed on; only programs that quote none (git) set it in their message.
    `silent_when_well` is for a program that reports a failure there and still ends well.
    `ends_well` are the exit codes that come with a whole output."""
    seconds = deadline.limit(time_limit)
    try:
        finished = subprocess.run(
            command, cwd=cwd, env=env or bare_environment(), capture_output=True,
            timeout=seconds, stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        raise AuditFailed(f"{name} did not finish within {int(seconds)} seconds", TOOK_TOO_LONG) from None
    except OSError as error:
        raise AuditFailed(f"{name} could not be started: {error.strerror}") from None
    if finished.returncode not in ends_well:
        raise ProgramFailed(name, finished.returncode, finished.stderr.decode("utf-8", "replace"))
    if silent_when_well and finished.stderr.strip():
        raise AuditFailed(f"{name} reported an error and may not have read everything")
    return finished.stdout


class ProgramFailed(AuditFailed):
    def __init__(self, name, exit_code, error_output):
        reason = f"was killed by signal {-exit_code}" if exit_code < 0 else f"ended with exit code {exit_code}"
        super().__init__(f"{name} {reason}")
        self.error_output = error_output

    def last_line(self):
        """What the program said last. Only for a step that sees no audited code."""
        lines = self.error_output.strip().splitlines() or ["no message"]
        return lines[-1][-300:]
