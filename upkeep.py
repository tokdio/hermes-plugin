"""Can AI keep working on this? Code that stands in two places, and very large files."""

import json
import re
import shutil
import tempfile
from collections import Counter
from pathlib import Path

from . import codetext, scanners, source
from .checked import Checked
from .findings import finding
from .process import AuditFailed, run

COPIED_CODE, LARGE_FILE = "upkeep/copied-code", "upkeep/large-file"
# Chosen, and tried on our own repositories.
MOST_LINES = 1_500
SHORTEST_COPY_LINES, SHORTEST_COPY_TOKENS = 60, 250
# A long table of texts has almost no line that does something. Of our own files the tables were at
# 12 percent or less and the written code at 20 or more.
LINE_OF_CODE = re.compile(
    r"\b(if|else|elsif|elif|return|for|while|await|throw|raise|def|func|fn|function|const|let|var|try|catch|except|case|end|do|"
    r"switch|class|import|from)\b|=>|\)\s*;?$"
)
QUOTED_TEXT = re.compile(r"\"[^\"]*\"|'[^']*'")
LEAST_SHARE_OF_CODE = 0.15
SKIP_MARK = re.compile(r"jscpd:ignore", re.IGNORECASE)


def _is_a_table(text):
    lines = [line for line in text.splitlines() if line.strip()]
    return sum(LINE_OF_CODE.search(QUOTED_TEXT.sub("", line)) is not None for line in lines) < LEAST_SHARE_OF_CODE * len(lines)


def look_at_sizes(code, deadline):
    found, read, not_read = [], [], []
    for path, text in codetext.written_texts(code.folder, not_read, deadline):
        read.append(path)
        lines = text.count("\n")
        if lines > MOST_LINES and not _is_a_table(text):
            found.append(finding(
                "code", LARGE_FILE, path, path, 0, "low", f"A very large file: {lines:,} lines", audit="upkeep",
                why="A person or an agent that changes one thing here has to read all of it, and easily breaks another.",
                what_to_do="Ask your coding agent to move one part at a time into a file of its own, changing nothing the app "
                           "does, and to run the tests after each step.",
            ))
    return Checked(found, {LARGE_FILE: read}, not_read)


def look_for_copies(code, deadline):
    if shutil.which("jscpd") is None:
        return Checked(result="not-run", note=f"jscpd is not installed. Install it: {scanners.INSTALL_HINTS['jscpd']}")
    read, not_read = [], []
    wrapper, isolated_by = scanners.isolation()
    with tempfile.TemporaryDirectory(prefix="tokdio-jscpd-") as scratch:
        copy, output, settings = Path(scratch, "code"), Path(scratch, "result"), Path(scratch, "settings.json")
        settings.write_text("{}")
        copy.mkdir()
        for path, text in codetext.written_texts(code.folder, not_read, deadline):
            read.append(path)
            target = copy / path
            target.parent.mkdir(parents=True, exist_ok=True)
            # jscpd skips what stands between two such marks, and has no switch against it.
            target.write_text(SKIP_MARK.sub("jscpd-ignore", text), encoding="utf-8", newline="")
        if not read:
            return Checked(result="nothing-to-scan", note="no source files", not_read=not_read)
        run("jscpd", [
            *wrapper, "jscpd", "--config", str(settings), "--no-gitignore", "--reporters", "json", "--output", str(output),
            "--mode", "weak", "--min-lines", str(SHORTEST_COPY_LINES), "--min-tokens", str(SHORTEST_COPY_TOKENS), "--silent", "--no-tips",
            # Its own limit is lower and says nothing. Ours has named what is longer.
            "--max-size", str(4 * codetext.MOST_BYTES), "--max-lines", str(codetext.MOST_BYTES), ".",
        ], deadline=deadline, time_limit=scanners.SCAN_TIME_LIMIT_SECONDS, cwd=copy)
        try:
            report = json.loads((output / "jscpd-report.json").read_text())
            copies = [
                (Path(each["firstFile"]["name"]).as_posix(), Path(each["secondFile"]["name"]).as_posix(),
                 int(each["lines"]), int(each["firstFile"]["start"]))
                for each in report["duplicates"]
            ]
        except (OSError, ValueError, KeyError, TypeError):
            raise AuditFailed("jscpd gave output that cannot be read") from None
    version = scanners.version_of("jscpd", ["--version"], deadline).removeprefix("jscpd").strip()
    has_whole_history = code.history is not None and not code.history.is_partial
    changes = source.changes_of_files(code.history, deadline) if copies and has_whole_history else Counter()
    note = "" if has_whole_history or not copies else "The longest copies come first, because the whole git history is not here"
    return Checked(_copied(copies, changes), {COPIED_CODE: read}, not_read, note=note, version=version, isolation=isolated_by)


def _copied(copies, changes):
    """One finding for two files, however many blocks they share, what was changed most often first.
    A repeat inside one file is not told."""
    shared = {}
    for first, second, lines, start in copies:
        if first != second:
            (one, start), other = ((first, start), second) if first < second else ((second, 0), first)
            before = shared.get((one, other), (0, start))
            shared[one, other] = before[0] + lines, before[1]
    return [
        finding(
            "code", COPIED_CODE, f"{one} and {other}", one, start, "low", f"{lines} lines stand in two files", audit="upkeep",
            why=f"The same code is in {one} and in {other}. A repair in one of them leaves the fault in the other."
                + (f" The two files were changed {changes[one] + changes[other]} times." if changes else ""),
            what_to_do="Ask your coding agent to keep this code in one place and use it from both files, changing nothing the "
                       "app does, and to run the tests afterwards.",
        )
        for (one, other), (lines, start) in sorted(shared.items(), key=lambda each: (-sum(changes[path] for path in each[0]), -each[1][0], each[0]))
    ]
