"""What one of our own checks hands back: findings, and which files it read."""

import json
import re
import traceback
from dataclasses import dataclass, field
from pathlib import Path

from . import schema_check
from .findings import SEVERITIES
from .process import AuditFailed

MOST_NAMED = 100
# So that one check cannot fill the findings file and take the package scan with it.
MOST_TOLD = 200
TIME_LIMIT_SECONDS = 120
_SCHEMA = json.loads(Path(__file__).with_name("findings-1.schema.json").read_text())
FINDING = _SCHEMA["properties"]["findings"]["items"]
# A NUL, and half of a pair: Postgres keeps neither in a JSON document.
_CANNOT_BE_KEPT = re.compile("[\0\ud800-\udfff]")


@dataclass
class Checked:
    findings: list = field(default_factory=list)
    read: dict = field(default_factory=dict)  # check -> paths
    not_read: list = field(default_factory=list)
    result: str = "ran"
    note: str = ""
    version: str = ""
    isolation: str = "read-only"
    data: str = ""  # the date of the data it judged by
    pins: list = field(default_factory=list)  # which release line each file names

    def coverage(self, step):
        line = {
            "step": step, "version": self.version[:100], "data": self.data, "result": self.result,
            "isolation": self.isolation, "note": self.note[:300],
        }
        return with_not_read(line, self.not_read)


def with_not_read(line, paths):
    if not paths:
        return line
    note = line["note"]
    if len(paths) > MOST_NAMED:
        note = f"{note} ({len(paths) - MOST_NAMED} more are not named)".strip()
    return {**line, "note": note[:300], "not_read": [path[:1000] for path in sorted(paths)[:MOST_NAMED]]}


def why_it_stopped(error):
    """Never the error's own text: it could quote the audited code."""
    if isinstance(error, AuditFailed):
        return str(error)
    place = traceback.extract_tb(error.__traceback__)[-1]
    return f"stopped by an error of its own: {type(error).__name__} at {Path(place.filename).name}:{place.lineno}"


def _fits(result):
    """Kata refuses a whole audit for one finding of another form."""
    texts = [*result.not_read, *(path for paths in result.read.values() for path in paths)]
    for finding in result.findings:
        texts += [value for value in (*finding.values(), *finding["evidence"].values()) if isinstance(value, str)]
    return not any(map(_CANNOT_BE_KEPT.search, texts)) and not any(schema_check.problems(each, FINDING) for each in result.findings)


def checked(check, code, deadline):
    """A check that fails, in whatever way, says so in its own line and leaves the rest of the audit alone."""
    try:
        result = check(code, deadline.within(TIME_LIMIT_SECONDS))
    except Exception as error:  # noqa: BLE001 told as this check's own failure
        return Checked(result="failed", note=why_it_stopped(error))
    if len(result.findings) > MOST_TOLD:
        ranked = sorted(result.findings, key=lambda each: SEVERITIES.index(each["severity"]))
        result.findings, left_out = ranked[:MOST_TOLD], ranked[MOST_TOLD:]
        result.note = f"{len(left_out)} more findings are not told. {result.note}"
        for each in left_out:  # What is not told must not look repaired.
            result.read.pop(each["check"], None)
    if not _fits(result):
        return Checked(result="failed", note="it made a finding or named a file that does not fit the format")
    return result
