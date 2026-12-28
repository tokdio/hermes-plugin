"""Are the users' passwords kept readable? Code that compares the stored one with the typed one shows it:
that only works when the stored one is readable. A column's name is no evidence, because most hold a hash.

Not seen: a readable password that is never compared this way, or stands behind another name; Java's
`equals`; the database itself."""

import re
from pathlib import PurePosixPath

from . import codetext
from .checked import Checked
from .findings import finding

KEPT_READABLE = "data/readable-password"
# Every pattern has a bound or never goes back, so that a file made to be slow ends soon.
_STORED = r"""(?<![\w$])(?P<owner>[\w$]++)(?:\[[^\]\n]{0,40}\])?[?!]?(?:\.|->|\[['":])password(?:['"]?\])?(?![\w$(\[.]|->|\?\.)"""
_TYPED = r"""(?P<typed>(?<![\w$])(?:[\w$]++(?:\??\.|->|\[['":])){0,4}[\w$]++(?<=password)(?:['"]?\])?)(?![\w$(\[.]|->|\?\.)"""
_COMPARISONS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    rf"{_STORED}\s{{0,9}}[=!]==?\s{{0,9}}{_TYPED}", rf"{_TYPED}\s{{0,9}}[=!]==?\s{{0,9}}{_STORED}",
))
_KEEPS_USERS = re.compile(r"user|account|customer|member|admin|student|employee|teacher|patient|row|result|record", re.IGNORECASE)
_ANOTHER_FIELD = re.compile(
    r"(confirm\w*|conf|repeat\w*|(?<![a-z])re|retype\w*|(?<![a-z])c|old|new|current|previous|verify|second)[_-]?password", re.IGNORECASE
)
_A_SETTING = re.compile(r"config|settings|env", re.IGNORECASE)
_NOT_A_VALUE = r"(?!\s*+(?:true|false|null|none|nil|undefined|\d|[{'\"]))"
_QUERIES = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    # where email = ? and password = ?   The text of the query ends at a quote before a comma or a bracket.
    r"""\bwhere\b(?:(?!["'`]\s{0,9}[,)])[^;]){0,300}?\bpassword[`"\]]?\s*+=\s*+['"\\\s]*+[?$:@%{#.+]""",
    r"""\b(?:eq|where)\(\s*+['"]password['"]\s*+,(?!\s*+(?:null|nil|none)\b)""",
    r"""\bfind\w{0,20}\(\s*+\{\s*+(?:where\s*+:\s*+\{)?[^{};]{0,300}?(?<![\w$.'"])password\s*+(?:[,}]|:""" + _NOT_A_VALUE + ")",
    r"""\b(?:filter|filter_by|find_by|where)\([^(){};]{0,300}?\bpassword(?:=(?!=)|:\s)""" + _NOT_A_VALUE,
))
_HASHES = re.compile(r"hash|crypt|argon2|pbkdf2|digest|hmac|md5|\bsha_?\d|(check|verify|compare)_?password", re.IGNORECASE)
_NUMBER_SIGN_STARTS_A_REMARK = frozenset((".py", ".rb", ".php", ".ex", ".exs"))
_REMARK = re.compile(r"(?<!\S)#(?!\{)[^\n]*")


def look(code, deadline):
    found, read, not_read = [], [], []
    for path, text in codetext.written_texts(code.folder, not_read, deadline):
        read.append(path)
        position = _first_place(path, text)
        if position is not None:
            found.append(_readable_password(path, codetext.line_at(text, position)))
    if not read:
        result, note = ("not-run", "No source file could be read") if not_read else ("nothing-to-scan", "no source code was found")
        return Checked(result=result, note=note, not_read=not_read)
    return Checked(found, {KEPT_READABLE: read}, not_read)


def _first_place(path, text):
    if "password" not in text.lower():
        return None
    if PurePosixPath(path).suffix in _NUMBER_SIGN_STARTS_A_REMARK:
        text = _REMARK.sub(lambda remark: " " * len(remark.group()), text)
    text = codetext.without_comments(text)
    if _HASHES.search(text):
        return None
    places = [match.start() for pattern in _COMPARISONS for match in pattern.finditer(text) if _is_stored_against_typed(match)]
    places += [match.start() for pattern in _QUERIES if (match := pattern.search(text))]
    return min(places, default=None)


def _is_stored_against_typed(match):
    owner, typed = match["owner"], match["typed"]
    names = re.findall(r"[\w$]+", typed)
    return (
        _KEEPS_USERS.search(owner) is not None
        and not (len(names) > 1 and names[0] == owner)  # Two fields of the same form.
        and not names[-1].isupper()  # A fixed value in the code.
        and not _ANOTHER_FIELD.search(typed) and not _A_SETTING.search(typed)
    )


def _readable_password(path, line):
    return finding(
        "code", KEPT_READABLE, path, path, line, "high", "Your users' passwords seem to be kept readable",
        why="This code compares the typed password with the stored one letter by letter. That only works when the stored one is "
            "readable. Whoever gets a copy of your database can then sign in as your users, here and wherever they use the same "
            "password.",
        what_to_do="Ask your coding agent to store only a hash of each password (argon2 or bcrypt), to change the stored ones in one "
                   "migration, and to test that people can still sign in. Old backups still hold the readable ones, so delete those "
                   "when you can. Then say that this is done.",
    )
