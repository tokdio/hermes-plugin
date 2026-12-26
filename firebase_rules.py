"""Firebase rules that let everybody in. The rules files are read, never evaluated."""

import datetime
import re

from .codetext import json_with_comments, line_at, without_comments
from .findings import finding

OPEN_FIREBASE_RULE = "data/open-firebase-rule"
# No part of it goes back over what it has read, so a long file ends as well.
_PART = re.compile(r"\bmatch\s++(?P<match>/[^\s{]*+(?:\{[^{}\s]*+\}[^\s{]*+)*+)\s*+\{|(?P<open>\{)|(?P<close>\})|"
                   r"\ballow\s++(?P<allow>\w++(?:\s*+,\s*+\w++)*+)\s*+(?::\s*+if\s++(?P<condition>[^;}]*+))?(?:;|(?=\})|\Z)")
_UNTIL = re.compile(r"request\.time\s*<\s*timestamp\.date\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)")
_UNTIL_MILLISECONDS = re.compile(r"\(?\s*now\s*<\s*(\d+)\s*\)?")
READS = {"read", "get", "list"}


def _open_until(condition, today):
    """"" when always open, a date when open until then, None when something is asked."""
    condition = condition.strip()
    while condition.startswith("(") and condition.endswith(")"):
        condition = condition[1:-1].strip()
    if condition in ("", "true"):
        return ""
    if until := _UNTIL.fullmatch(condition):
        try:
            last = datetime.date(*map(int, until.groups()))
        except ValueError:
            return None
        return last.isoformat() if last > today else None
    return None


def _open_rule(path, line, place, allowed, until):
    can_change = not allowed <= READS | {"create"}
    does = " and ".join(filter(None, (
        "read" if allowed & READS else "", "change" if can_change else "add something to" if "create" in allowed else "",
    )))
    severity = "high" if can_change else "medium"
    title = f"Everybody can {does} {place}" + (f" until {until}" if until else "")
    return finding(
        "code", OPEN_FIREBASE_RULE, f"{place}: {', '.join(sorted(allowed))}", path, line, severity, title,
        why="The rule asks nothing about who is there. The app's Firebase address is in every browser that opens it, so "
            "strangers can use it without your app. Kata read the file, not the rules that are live.",
        what_to_do="Is that meant to be so, as for a public list of articles or a contact form? Then leave this finding with that reason. "
                   "If not, say who may do it and have the rule ask for that person, then publish the rules.",
    )


def rules_findings(path, text, today, deadline):
    """Of a firestore.rules or storage.rules file."""
    text = without_comments(text)
    found, places = {}, []
    for part in _PART.finditer(text):
        deadline.limit(1)
        if part["match"]:
            places.append(part["match"])
        elif part["open"]:
            places.append("")
        elif part["close"]:
            if places:
                places.pop()
        else:
            until = _open_until(part["condition"] or "", today)
            if until is None:
                continue
            place = "".join(places) or "/"
            place = re.sub(r"^/databases/\{\w+\}/documents|^/b/\{\w+\}/o", "", place) or "/"
            if re.fullmatch(r"/\{\w+=\*\*\}", place):
                place = "everything"
            allowed = set(re.split(r"[\s,]+", part["allow"]))
            each = _open_rule(path, line_at(text, part.start()), place, allowed, until)
            found[each["id"]] = each
    return list(found.values())


def database_findings(path, text, today):
    """Of a database.rules.json file; ValueError when it cannot be read."""
    rules = json_with_comments(text)
    if not isinstance(rules, dict) or not isinstance(rules.get("rules"), dict):
        raise ValueError("no rules")
    found = []

    def walk(node, place):
        for key, value in node.items():
            if isinstance(value, dict):
                walk(value, f"{place}/{key}")
            elif key in (".read", ".write"):
                until = _database_open_until(value, today)
                if until is not None:
                    where = place or "everything"
                    found.append(_open_rule(path, 0, where, {key[1:]}, until))

    walk(rules["rules"], "")
    return found


def _database_open_until(value, today):
    if value is True or str(value).strip() == "true":
        return ""
    if until := _UNTIL_MILLISECONDS.fullmatch(str(value).strip()):
        try:
            last = datetime.datetime.fromtimestamp(int(until[1]) / 1000, datetime.UTC).date()
        except (ValueError, OverflowError, OSError):
            return None
        return last.isoformat() if last > today else None
    return None
