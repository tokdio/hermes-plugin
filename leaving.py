"""Could this app leave its builder? Tables that no file creates, and services only the builder has.

Not seen: columns, rules and functions that no file records, users and files in the builder's cloud,
other builders, and tables asked for by a name in a variable."""

import re
from pathlib import PurePosixPath

from . import codetext
from .checked import Checked
from .findings import finding
from .person_deletion import JAVASCRIPT_ENDINGS, first_path, is_app_code

NO_DATABASE_HISTORY, BUILDER_ONLY_PART = "running/no-database-history", "running/builder-only-part"
_USES_SUPABASE = re.compile(r"""["']@supabase/""")
_USES_BASE44 = re.compile(r"""["']@base44/""")
_PACKAGE = r"""["'](?:npm:)?"""
# Every pattern has a bound or never goes back, so that a file made to be slow ends soon.
_PARTS_OF = {
    "Lovable": re.compile(
        r"https://(?:ai\.gateway|connector-gateway)\.lovable\.dev|"
        rf"""{_PACKAGE}@lovable\.dev/(?:cloud-auth-js|email-js|webhooks-js)["'@/]"""
    ),
    "Base44": re.compile(
        rf"""(?:\bfrom|\bimport|\brequire)\s{{0,9}}\(?\s{{0,9}}{_PACKAGE}@base44/sdk["'@/]|https://base44\.app/api"""
    ),
}
_ASKS_FOR_A_TABLE = re.compile(
    r"""\.from(?:<[^<>()\n]{0,80}>)?\s{0,9}\(\s{0,20}(["'`])([A-Za-z_]\w{0,62})\1\s{0,9}[),]"""
)
# What stands before .from and makes it something else: a bucket, a list, another schema.
_NO_TABLE_BEFORE = re.compile(r"(?:storage|Array|Buffer|Readable|Object|schema\([^()\n]{0,80}\))\??$")
_CREATES = re.compile(
    r"\b(?:create\s{1,20}(?:or\s{1,9}replace\s{1,9})?(?:(?:global|local|temp|temporary|unlogged|foreign|materialized|recursive)"
    r"""\s{1,9}){0,3}(?:table|view)(?:\s{1,9}if\s{1,9}not\s{1,9}exists)?|rename\s{1,9}to)"""
    # Looked ahead at, not taken: in "-- create table" the next line's own "create" must still be found.
    r"""(?=\s{1,40}(?:[\w"`]{1,64}\.)?["`]?(\w{1,63}))""",
    re.IGNORECASE,
)
_DRIZZLE_TABLE = re.compile(r"""\bpg(?:Table|View|MaterializedView)\s{0,9}\(\s{0,20}["'`](\w{1,63})""")
_PRISMA_TABLE = re.compile(r"""^[ \t]*(?:model|view)[ \t]+(\w{1,63})|@@map\(\s{0,9}(?:name:\s{0,9})?"(\w{1,63})""", re.MULTILINE)
_RECORDS_TABLES = codetext.SOURCE_ENDINGS | {".sql", ".txt", ".md", ".prisma"}


def look(code, package_lists, deadline):
    """`package_lists` holds the text of each package list by its path."""
    uses_supabase = [path for path, text in package_lists.items() if _USES_SUPABASE.search(text)]
    asked, parts, not_read = set(), {}, []
    for path, text in codetext.texts(codetext.own_files(code.folder, is_app_code), not_read, deadline):
        if PurePosixPath(path).suffix in JAVASCRIPT_ENDINGS:
            text = codetext.without_comments(text)
            if uses_supabase:
                asked.update(_tables_asked_for(text))
        for builder, part in _PARTS_OF.items():
            if place := part.search(text):
                parts.setdefault(builder, {})[path] = codetext.line_at(text, place.start())
    if not (uses_supabase or parts or any(map(_USES_BASE44.search, package_lists.values()))):
        return Checked(result="nothing-to-scan", not_read=not_read)
    found = []
    if asked:
        unrecorded = sorted(asked - _tables_recorded(code.folder, not_read, deadline))
        if unrecorded:
            found.append(_no_database_history(first_path(uses_supabase), unrecorded))
    for builder, lines in sorted(parts.items()):
        first = first_path(lines)
        app = first_path(package_lists) if package_lists else first
        found.append(_builder_only_part(builder, app, len(lines), f"{first}:{lines[first]}"))
    read = sorted({*package_lists, *(each["path"] for each in found)})
    return Checked(found, {NO_DATABASE_HISTORY: read, BUILDER_ONLY_PART: read}, not_read)


def _tables_asked_for(text):
    for asked in _ASKS_FOR_A_TABLE.finditer(text):
        if not _NO_TABLE_BEFORE.search(text[max(0, asked.start() - 100):asked.start()].rstrip()):
            yield asked[2].lower()


def _tables_recorded(folder, not_read, deadline):
    """Each table and view that any file creates, tests and documents included."""
    recorded = set()
    files = codetext.own_files(folder, lambda path: PurePosixPath(path).suffix in _RECORDS_TABLES)
    for path, text in codetext.texts(files, not_read, deadline):
        names = _CREATES.findall(text) + _DRIZZLE_TABLE.findall(text)
        if path.endswith(".prisma"):
            names += [model or mapped for model, mapped in _PRISMA_TABLE.findall(text)]
        recorded.update(name.lower() for name in names)
    return recorded


def _no_database_history(path, tables):
    *others, last = tables[:3]
    named = f"{', '.join(others)} and {last}" if others else last
    counted = "1 table that no file here creates" if len(tables) == 1 else f"{len(tables)} tables that no file here creates"
    return finding(
        "code", NO_DATABASE_HISTORY, "the tables", path, 0, "medium", "Your database could not be rebuilt from this repository",
        audit="checks",
        why=f"The app uses {counted}, such as {named}. If you change builder or host, or the database is lost, nobody can see "
            "from here how they were built.",
        what_to_do="Ask your coding agent to write the shape of the live database into a first migration (supabase db dump), and "
                   "to build an empty database from it once to see that it works. If another repository of yours holds it, leave "
                   "this finding with that reason.",
    )


def _builder_only_part(builder, path, count, place):
    files = "1 file uses" if count == 1 else f"{count} files use"
    return finding(
        "code", BUILDER_ONLY_PART, builder, path, 0, "low", f"Parts of this app work only with {builder}", audit="checks",
        why=f"{files} a service that only {builder} offers, first {place}. If you leave, or its prices change, those parts stop "
            "until somebody replaces them.",
        what_to_do="You need to do nothing while you stay: leave this finding with that reason. If you want to be able to leave, "
                   "ask your coding agent for a list of these parts and what would replace each. You need an account of your own "
                   "with every service that takes their place. Then say that this is done.",
    )
