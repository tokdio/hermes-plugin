"""Which Supabase tables, rows and storage buckets are open, by replaying the committed
migrations in order. It reads the few statements that decide this and runs none of them."""

import re
from dataclasses import dataclass, field

from .findings import finding

NO_ROW_SECURITY, OPEN_ROW_RULE, PUBLIC_STORAGE = "data/no-row-security", "data/open-row-rule", "data/public-storage"
TRUSTS_USER_METADATA = "data/rule-trusts-user-metadata"

_TOKEN = re.compile(r"""
    (?P<skip>\s+|--[^\n]*|/\*.*?\*/)
  | (?P<body>\$(?P<tag>\w*)\$.*?\$(?P=tag)\$)
  | (?P<text>[eE]'(?:\\.|''|[^'\\])*+'|'(?:''|[^'])*+')
  | (?P<quoted>"(?:""|[^"])*+")
  | (?P<open>/\*|\$\w*\$|[eE]?'|")
  | (?P<word>[A-Za-z_][\w$]*)
  | (?P<other>.)
""", re.VERBOSE | re.DOTALL)
STRANGERS, SIGNED_IN = {"public", "anon"}, "authenticated"
# A column that says whose a row is, or something about one person.
_OF_SOMEBODY = re.compile(
    r"(\w+_)?(email|phone|phone_number|address|street|date_of_birth|birth_date|birthday|salary|iban|ssn|passport_number|tax_id|"
    r"user_id|owner|owner_id|author_id|created_by|customer_id|account_id|member_id|patient_id|tenant_id|organi[sz]ation_id|org_id|"
    r"team_id|workspace_id)"
)
_SWITCHES_ROW_SECURITY = re.compile(r"\b(en|dis)able\s+row\s+level\s+security", re.IGNORECASE)

# Supabase gives both of them every table; while one keeps it, a browser reaches the table.
BROWSER_ROLES = {"anon", SIGNED_IN}


@dataclass
class Token:
    kind: str
    value: str
    line: int


@dataclass
class Rule:
    name: str
    path: str
    line: int
    command: str = "all"
    roles: set = field(default_factory=lambda: {"public"})
    using: str = ""
    check: str = ""
    only_narrows: bool = False


@dataclass
class Table:
    name: str
    path: str
    line: int
    is_secured: bool = False
    is_reachable: bool = True
    rules: dict = field(default_factory=dict)
    of_somebody: set = field(default_factory=set)


@dataclass
class Bucket:
    name: str
    path: str
    line: int
    is_public: bool


def statements(sql):
    """ValueError when a quote, a comment or a body never ends."""
    current, line, counted_to = [], 1, 0
    for found in _TOKEN.finditer(sql):
        kind = found.lastgroup if found.lastgroup != "tag" else "body"
        if kind == "skip":
            continue
        if kind == "open":
            raise ValueError("something is left open")
        value = found.group(kind)
        if kind == "other" and value == ";":
            if current:
                yield current
            current = []
            continue
        if kind == "word":
            value = value.lower()
        elif kind == "quoted":
            kind, value = "word", value[1:-1].replace('""', '"')
        elif kind == "text":
            value = value[value.index("'") + 1 : -1].replace("''", "'")
        line += sql.count("\n", counted_to, found.start())
        counted_to = found.start()
        current.append(Token(kind, value, line))
    if current:
        yield current


class _Statement:
    """A cursor over the tokens of one statement."""

    def __init__(self, tokens):
        self.tokens, self.at = tokens, 0
        self.line = tokens[0].line

    def peek(self):
        return self.tokens[self.at].value if self.at < len(self.tokens) else ""

    def take(self, *words):
        """Step over these words when they come next."""
        values = [token.value for token in self.tokens[self.at : self.at + len(words)]]
        if values != list(words) or any(token.kind == "text" for token in self.tokens[self.at : self.at + len(words)]):
            return False
        self.at += len(words)
        return True

    def next(self):
        value = self.peek()
        self.at += 1
        return value

    def name(self):
        """`schema.name`; without a schema it is public's."""
        first = self.next()
        if not first:
            raise ValueError("a name is missing")
        return f"{first}.{self.next()}" if self.take(".") else f"public.{first}"

    def names(self):
        found = [self.name()]
        while self.take(","):
            found.append(self.name())
        return found

    def bracketed(self):
        """The tokens inside the brackets that open here."""
        if not self.take("("):
            return []
        start, depth = self.at, 1
        while depth and self.at < len(self.tokens):
            depth += {"(": 1, ")": -1}.get(self.next(), 0)
        return self.tokens[start : self.at - 1]

    def skip_to(self, *words):
        """Move behind the first place outside brackets where these words stand."""
        depth = 0
        while self.at < len(self.tokens):
            if depth == 0 and self.take(*words):
                return True
            depth += {"(": 1, ")": -1}.get(self.next(), 0)
        return False


class _BucketsNotFollowed(Exception):
    """A statement about storage buckets that this does not follow."""


class Replay:
    def __init__(self, deadline):
        self.deadline = deadline
        self.tables, self.buckets = {}, {}
        self.is_reachable_by_default = True
        # Migrations that switch row security on by a program: no reading can say for which tables.
        self.programs = []
        # Files with an open rule on a table where a second rule takes something back. A person has to look.
        self.undecided = set()
        # Files after which nobody can say from here which buckets are public.
        self.buckets_not_followed = set()

    def read(self, path, sql):
        """ValueError when it says something about row security that this cannot follow."""
        for tokens in statements(sql):
            self.deadline.limit(1)
            statement = _Statement(tokens)
            if statement.peek() != "comment" and any(token.kind in ("body", "text") and _SWITCHES_ROW_SECURITY.search(token.value) for token in tokens):
                self.programs.append(path)
                continue
            for words, act in self.ACTIONS:
                if statement.take(*words):
                    try:
                        act(self, statement, path)
                    except _BucketsNotFollowed:
                        self.buckets_not_followed.add(path)
                    break

    def _create_table(self, statement, path):
        already_there = statement.take("if", "not", "exists")
        name = statement.name()
        if not (already_there and name in self.tables):
            self.tables[name] = Table(name, path, statement.line, is_reachable=self.is_reachable_by_default)
            self.tables[name].of_somebody = _of_somebody(statement.bracketed())

    def _drop_table(self, statement, _path):
        statement.take("if", "exists")
        for name in statement.names():
            self.tables.pop(name, None)

    def _alter_table(self, statement, _path):
        statement.take("if", "exists")
        statement.take("only")
        name = statement.name()
        table = self.tables.get(name)
        if table is None:
            return
        rest = _Statement(statement.tokens[statement.at :] or statement.tokens)
        if rest.peek() == "add":
            table.of_somebody |= _of_somebody(rest.tokens)
        for words, is_secured in (("enable", True), ("disable", False)):
            rest.at = 0
            if rest.skip_to(words, "row", "level", "security"):
                table.is_secured = is_secured
        for words, renamed in (
            (("rename", "to"), lambda new: f"{name.split('.', 1)[0]}.{new}"),
            (("set", "schema"), lambda new: f"{new}.{name.split('.', 1)[1]}"),
        ):
            rest.at = 0
            if rest.take(*words):
                table.name = renamed(rest.next())
                self.tables[table.name] = self.tables.pop(name)

    def _table_of_rule(self, statement):
        statement.take("if", "exists")
        rule_name = statement.next()
        statement.take("on")
        return rule_name, self.tables.get(statement.name())

    @staticmethod
    def _fill(rule, statement):
        while statement.peek():
            if statement.take("as"):
                rule.only_narrows = statement.next() == "restrictive"
            elif statement.take("for"):
                rule.command = statement.next()
            elif statement.take("to"):
                rule.roles = {statement.next()}
                while statement.take(","):
                    rule.roles.add(statement.next())
            elif statement.take("using"):
                rule.using = _condition(statement.bracketed())
            elif statement.take("with", "check"):
                rule.check = _condition(statement.bracketed())
            else:
                statement.next()

    def _create_rule(self, statement, path):
        rule_name, table = self._table_of_rule(statement)
        if table is not None:
            table.rules[rule_name] = rule = Rule(rule_name, path, statement.line)
            self._fill(rule, statement)

    def _alter_rule(self, statement, _path):
        rule_name, table = self._table_of_rule(statement)
        if table is not None and rule_name in table.rules:
            if statement.take("rename", "to"):
                rule = table.rules.pop(rule_name)
                rule.name = statement.next()
                table.rules[rule.name] = rule
            else:
                self._fill(table.rules[rule_name], statement)

    def _drop_rule(self, statement, _path):
        rule_name, table = self._table_of_rule(statement)
        if table is not None:
            table.rules.pop(rule_name, None)

    def _change_rights(self, statement, is_given):
        """GRANT and REVOKE, as far as they decide whether a browser reaches a table at all."""
        takes_all = statement.take("all", "privileges", "on") or statement.take("all", "on")
        if not takes_all and not (is_given and statement.skip_to("on")):
            return
        if statement.take("all", "tables", "in", "schema"):
            schema = statement.next()
            names = [name for name in self.tables if name.startswith(f"{schema}.")]
        else:
            statement.take("table")
            if statement.peek() in ("schema", "function", "sequence", "all", "database"):
                return
            names = statement.names()
        statement.skip_to("to" if is_given else "from")
        named = {token.value for token in statement.tokens[statement.at :]}
        if (named & BROWSER_ROLES) if is_given else named >= BROWSER_ROLES:
            for name in names:
                if name in self.tables:
                    self.tables[name].is_reachable = is_given

    def _grant(self, statement, _path):
        self._change_rights(statement, is_given=True)

    def _revoke(self, statement, _path):
        self._change_rights(statement, is_given=False)

    def _change_default_rights(self, statement, _path):
        values = {token.value for token in statement.tokens}
        if statement.skip_to("in", "schema") and "public.public" not in statement.names() or "tables" not in values:
            return
        if "grant" in values and values & BROWSER_ROLES:
            self.is_reachable_by_default = True
        elif values >= {"revoke", "all"} | BROWSER_ROLES:
            self.is_reachable_by_default = False

    def _add_buckets(self, statement, path):
        columns = [token.value for token in statement.bracketed() if token.kind == "word"]
        if columns and "public" not in columns:
            return
        if not columns or not statement.skip_to("values"):
            raise _BucketsNotFollowed("buckets that are not written out")
        while True:
            values = _split(statement.bracketed())
            if len(values) == len(columns):
                row = dict(zip(columns, values, strict=True))
                name = row.get("id") or row.get("name")
                if not name:
                    raise _BucketsNotFollowed("a bucket without a name")
                self.buckets.setdefault(name, Bucket(name, path, statement.line, False))
                if row["public"] == "true":
                    self.buckets[name] = Bucket(name, path, statement.line, True)
            if not statement.take(","):
                return

    def _change_buckets(self, statement, path):
        if not statement.skip_to("public", "="):
            return
        is_public = statement.next() == "true"
        for name in self._chosen_buckets(statement):
            self.buckets[name] = Bucket(name, path, statement.line, is_public)

    def _delete_buckets(self, statement, _path):
        for name in self._chosen_buckets(statement):
            self.buckets.pop(name, None)

    def _chosen_buckets(self, statement):
        """All of them, or the one in `where id = 'name'`. Any other choice is not followed."""
        if not statement.skip_to("where"):
            return list(self.buckets)
        chosen = statement.tokens[statement.at :]
        if [token.value for token in chosen[:2]] not in (["id", "="], ["name", "="]) or len(chosen) != 3 or not chosen[2].value:
            raise _BucketsNotFollowed("a choice of buckets that is not followed")
        return [chosen[2].value]

    ACTIONS = (
        (("create", "table"), _create_table), (("create", "unlogged", "table"), _create_table),
        (("drop", "table"), _drop_table), (("alter", "table"), _alter_table),
        (("create", "policy"), _create_rule), (("alter", "policy"), _alter_rule), (("drop", "policy"), _drop_rule),
        (("grant",), _grant), (("revoke",), _revoke), (("alter", "default", "privileges"), _change_default_rights),
        (("insert", "into", "storage", ".", "buckets"), _add_buckets),
        (("update", "storage", ".", "buckets"), _change_buckets),
        (("delete", "from", "storage", ".", "buckets"), _delete_buckets),
    )


def _split(tokens):
    """The values of one row, as plain texts."""
    values, current, depth = [], [], 0
    for token in tokens:
        depth += {"(": 1, ")": -1}.get(token.value, 0) if token.kind == "other" else 0
        if token.value == "," and depth == 0 and token.kind == "other":
            values.append("".join(current))
            current = []
        else:
            current.append(token.value)
    return [*values, "".join(current)]


def _of_somebody(tokens):
    """The columns that say so, and a column of any name that points at who signs in."""
    words = [token.value for token in tokens]
    named = {token.value for token in tokens if token.kind == "word" and _OF_SOMEBODY.fullmatch(token.value)}
    if any(words[at : at + 3] == ["auth", ".", "users"] for at in range(len(words))):
        named.add("a reference to auth.users")
    return named


def _condition(tokens):
    """The words without the brackets around them. The brackets of a call without arguments stay."""
    words = " ".join(token.value for token in tokens).replace("( )", "()").split(" ")
    return " ".join(word for word in words if word not in ("(", ")"))


def _is_always_true(condition):
    return condition in ("true", "1 = 1")


_AS_TEXT = r"(?: : : text)?"
_WHO_ASKS = rf"(?:select )?auth \. uid \(\)(?: as \w+)?{_AS_TEXT}"
_COLUMN = rf"\w+(?: \. \w+)*{_AS_TEXT}"
_ONLY_SIGNED_IN = re.compile(
    rf"{_WHO_ASKS} is not null|(?:select )?auth \. role \(\)(?: as \w+)?{_AS_TEXT} = {SIGNED_IN}{_AS_TEXT}"
)
_IS_THEIR_OWN = re.compile(rf"{_WHO_ASKS} = {_COLUMN}|{_COLUMN} = {_WHO_ASKS}")


def _who_passes(rule, *conditions):
    """Who passes all of these conditions whatever the row says, or None."""
    if all(map(_is_always_true, conditions)) and rule.roles & STRANGERS:
        return "Anybody"
    if all(_is_always_true(each) or _ONLY_SIGNED_IN.fullmatch(each) for each in conditions) and rule.roles & {"public", SIGNED_IN}:
        return "Everybody who signs in"
    return None


def _who_and_what(rule):
    """(who, what, severity) of a rule that lets everybody in, or None. Postgres asks `using` about
    the row as it was and `with check` about the row as it will be, so a delete is asked only the first."""
    if rule.only_narrows:
        return None
    reaches = _who_passes(rule, rule.using)
    changes = _who_passes(rule, rule.using, rule.check or rule.using)
    if rule.command == "insert":
        adds = _who_passes(rule, rule.check)
        return (adds, "add rows to", "medium") if adds else None
    if rule.command == "delete" and reaches:
        return reaches, "delete every row of", "high"
    if rule.command == "update":
        if changes:
            return changes, "change every row of", "high"
        # The check compares with who signed in, so a stranger never passes it.
        if reaches and rule.roles & {"public", SIGNED_IN} and _IS_THEIR_OWN.fullmatch(rule.check):
            return "Everybody who signs in", "take over every row of", "high"
    if rule.command == "all" and reaches:
        return reaches, "read, change and delete every row of" if changes == reaches else "read and delete every row of", "high"
    if rule.command == "select" and reaches == "Anybody":
        return reaches, "read every row of", "medium"
    return None


def _shows_somebody_s_rows_to_all(rule, table):
    """Many tables are rightly read by all who signed in, so this is asked only of one whose rows
    have an owner or say something about people."""
    return bool(
        table.of_somebody and SIGNED_IN in rule.roles and not rule.only_narrows
        and rule.command in ("select", "all") and _is_always_true(rule.using)
    )


# Who signed in writes `user_metadata` about themselves, with one call from the browser. Supabase's own
# linter rejects a rule that reads it: https://github.com/supabase/splinter, lint 0015.
_THE_TOKEN = re.compile(r"auth \. jwt\b|request\.jwt\.claim")


def _trusts_user_metadata(rule):
    return any(
        "raw_user_meta_data" in condition or "user_metadata" in condition and _THE_TOKEN.search(condition)
        for condition in (rule.using, rule.check)
    )


def findings_of(replay, open_schemas):
    found = []
    for table in replay.tables.values():
        replay.deadline.limit(1)
        schema, name = table.name.split(".", 1)
        if schema not in open_schemas or not table.is_reachable:
            continue
        shown = name if schema == "public" else table.name
        if not table.is_secured:
            if not replay.programs:
                found.append(_no_row_security(table, shown))
            continue
        is_narrowed = any(rule.only_narrows for rule in table.rules.values())
        for rule in table.rules.values():
            if _trusts_user_metadata(rule):
                found.append(_trusting_rule(rule, shown))
            open_to = _who_and_what(rule)
            if open_to is None and not _shows_somebody_s_rows_to_all(rule, table):
                continue
            if is_narrowed:
                replay.undecided.add(rule.path)
            else:
                found.append(_open_rule(rule, shown, *open_to) if open_to else _who_may_see(rule, table, shown))
    if not replay.buckets_not_followed:
        found += [_public_bucket(bucket) for bucket in replay.buckets.values() if bucket.is_public]
    return found


def _no_row_security(table, shown):
    return finding(
        "code", NO_ROW_SECURITY, shown, table.path, table.line, "high", f"The table {shown} has no row security",
        why="In Supabase the browser may ask for a table directly, with a key that everybody can see. Without row "
            "security nothing then decides who sees which row. Kata read the migrations, not the live database.",
        what_to_do="First say who may read and who may change which rows. Then have a migration switch row security on "
                   "for this table and add those rules in the same step: switched on without rules, it locks everybody out.",
    )


def _trusting_rule(rule, shown):
    return finding(
        "code", TRUSTS_USER_METADATA, f"{shown}: {rule.name}", rule.path, rule.line, "high",
        f"A user can give themselves the rights that protect {shown}",
        why=f"The rule \"{rule.name}\" believes user_metadata, which every signed-in user can change about themselves. "
            "Kata read the migrations, not the live database.",
        what_to_do="Keep who may do what where only your server can write it: in app_metadata, or in a table users cannot "
                   "change. Move the values people have today, then have a migration replace the rule.",
    )


def _open_rule(rule, shown, who, what, severity):
    asks = "lets every request through" if who == "Anybody" else "asks only that a person is signed in"
    if what in ("take over every row of", "read and delete every row of"):
        asks = "limits only how a row may look after a change, and not whose row it was"
    return finding(
        "code", OPEN_ROW_RULE, f"{shown}: {rule.name}", rule.path, rule.line, severity, f"{who} can {what} {shown}",
        why=f"The rule \"{rule.name}\" {asks}. Kata read the migrations, not the live database.",
        what_to_do="Is that meant to be so, as for a public list of articles? Then leave this finding with that reason. "
                   "If not, say who may do it, and have a migration replace the rule with one that names them.",
    )


def _who_may_see(rule, table, shown):
    return finding(
        "code", OPEN_ROW_RULE, f"{shown}: {rule.name}", rule.path, rule.line, "medium",
        f"Who may see {shown}? Everybody who signs in reads every row",
        why=f"The rule \"{rule.name}\" asks only that a person is signed in, and the table has {', '.join(sorted(table.of_somebody))}. "
            "That is right for a list that colleagues share and wrong for what belongs to one customer, and Kata cannot know which "
            "this is. It read the migrations, not the live database.",
        what_to_do="Say who may see these rows. If everybody who signs in may, leave this finding with that reason. If not, have "
                   "a migration replace the rule with one that names them.",
    )


def _public_bucket(bucket):
    return finding(
        "code", PUBLIC_STORAGE, bucket.name, bucket.path, bucket.line, "medium",
        f"Everybody can open the files in the storage {bucket.name}",
        why="The storage is public: whoever has or guesses the address of a file can open it, without signing in.",
        what_to_do="Is everything in it meant for everybody, as profile pictures may be? Then leave this finding with that "
                   "reason. If not, make the storage private and have the app hand out links that end after a while.",
    )
