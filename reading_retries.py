"""Which repositories' code a model is to read again, because its reading stopped for a passing reason.

One small file in the plugin's own data folder, changed only under a lock: two ticks may run at once."""

import contextlib
import fcntl
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

FILE = "reading-retries.json"
MOST_TRIES = 3
SECONDS_BETWEEN_TRIES = 30 * 60


@dataclass
class Try:
    repository: str
    queued_as: str  # Another one after a newer audit of the repository, or none: then this try is not sent.


def _read(file):
    try:
        entries = json.loads(file.read_text())
        return {
            name: {"tries": int(each["tries"]), "not_before": float(each["not_before"]), "queued_as": str(each["queued_as"])}
            for name, each in entries.items()
        }
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return {}  # Lost entries cost a retry, not an audit: the next reading queues them again.


@contextlib.contextmanager
def _entries(data_folder):
    """The entries, to read and change; written back when changed."""
    folder = Path(data_folder)
    folder.mkdir(parents=True, exist_ok=True)
    with open(folder / (FILE + ".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        entries = _read(folder / FILE)
        before = json.dumps(entries)
        yield entries
        if json.dumps(entries) != before:
            replacement = folder / (FILE + ".new")
            replacement.write_text(json.dumps(entries))
            os.replace(replacement, folder / FILE)


def waiting(data_folder):
    """The repositories that wait for another try."""
    return sorted(_read(Path(data_folder) / FILE))


def after_audit(data_folder, repository, result):
    """An audit of the repository was delivered. Only one whose reading ran ends what waited: after any other the
    code is still unread, but a try that runs just now has older code and is not to be sent."""
    if result.reading_may_be_retried:
        with _entries(data_folder) as entries:
            entries[repository] = {"tries": 0, "not_before": time.time() + SECONDS_BETWEEN_TRIES, "queued_as": uuid.uuid4().hex}
    elif (Path(data_folder) / FILE).exists():
        with _entries(data_folder) as entries:
            if result.reading_ran:
                entries.pop(repository, None)
            elif repository in entries:
                entries[repository]["queued_as"] = uuid.uuid4().hex


def forget(data_folder, repository):
    with _entries(data_folder) as entries:
        entries.pop(repository, None)


def take(data_folder):
    """The try that is due longest, counted as made, or None. Nobody else is given it for half an hour."""
    if not (Path(data_folder) / FILE).exists():
        return None
    with _entries(data_folder) as entries:
        for repository in [name for name, each in entries.items() if each["tries"] >= MOST_TRIES]:
            if entries[repository]["not_before"] <= time.time():
                del entries[repository]
        due = [name for name, each in entries.items() if each["not_before"] <= time.time()]
        if not due:
            return None
        repository = min(due, key=lambda name: entries[name]["not_before"])
        entry = entries[repository]
        entry.update(tries=entry["tries"] + 1, not_before=time.time() + SECONDS_BETWEEN_TRIES)
        return Try(repository, entry["queued_as"])


def is_still_wanted(data_folder, taken):
    return _read(Path(data_folder) / FILE).get(taken.repository, {}).get("queued_as") == taken.queued_as


def finish(data_folder, taken, again):
    """`again` says that this try stopped for a passing reason too."""
    with _entries(data_folder) as entries:
        entry = entries.get(taken.repository)
        if entry is None or entry["queued_as"] != taken.queued_as:
            return
        if again and entry["tries"] < MOST_TRIES:
            entry["not_before"] = time.time() + SECONDS_BETWEEN_TRIES
        else:
            del entries[taken.repository]
