"""Could this run anywhere but my laptop? Settings the code needs and no committed file names."""

import re
from pathlib import Path

from . import codetext
from .checked import Checked
from .data_rules import PACKAGE_LISTS
from .findings import finding

NOT_NAMED = "config/setting-not-named"
MOST_NAMED_IN_ONE_FINDING = 8
_NAME = r"([A-Z][A-Z0-9_]{2,})"
_READ = re.compile(
    rf"""\b(?:process\.env|import\.meta\.env|Bun\.env)(?:\.{_NAME}\b|\[['"]{_NAME}['"]\])"""
    # getenv is Python's, PHP's and Java's.
    rf"""|\b(?:os\.environ\.get|getenv|GetEnvironmentVariable)\(\s*['"]{_NAME}['"](?=\s*\))|(?:\bos\.environ|\$_ENV)\[['"]{_NAME}['"]\]"""
    rf"""|\bENV\[['"]{_NAME}['"]\]|\bENV\.fetch\(\s*['"]{_NAME}['"]\s*\)(?!\s*(?:\{{|do\b))"""
    rf"""|\bos\.Getenv\("{_NAME}"\)|\benv::var\("{_NAME}"\)|\bDeno\.env\.get\(['"]{_NAME}['"]\)"""
)
# What follows shows that the code also works without it: another value, or a question whether it is there.
_WORKS_WITHOUT = re.compile(r"(\s++as\s[\w |]{1,60}+)?\s*+[)\]]*+\s*+(\?|\|\||&&|===?|!==?|\.(presence|present|blank|to_s|nil)\b|(or|and|if|unless)\b)")
_ASKS_WHETHER_IT_IS_THERE = re.compile(r"\b(if|unless)\s*\(?$")
# Set by the language, the build, or the service that runs the code.
_SET_BY_OTHERS = re.compile(
    r"(NODE_ENV|PORT|HOST|HOSTNAME|CI|HOME|PATH|USER|TMPDIR|PWD|SHELL|TERM|DEBUG|LOG_LEVEL|TZ|LANG|EDITOR|DEV|PROD|MODE|SSR|BASE_URL|"
    r"RACK_ENV|NO_COLOR|FORCE_COLOR|"
    r"(RAILS|BUNDLE|VERCEL|NEXT_PUBLIC_VERCEL|NEXT_RUNTIME|NETLIFY|GITHUB|GITLAB|RENDER|FLY|RAILWAY|HEROKU|CF_PAGES|JEST|VITEST|"
    r"PLAYWRIGHT|KUBERNETES|XDG|AWS_LAMBDA|EXPO_OS)(_\w+)?)"
)
_COMMENT_LINE = re.compile(r"^\s*(//|#|\*|/\*)")
# Run by hand by whoever works on the code, not by the app.
_RUN_BY_HAND = re.compile(r"(^|/)(scripts?|bin|tools?|docs?|db|e2e|benchmarks?|coverage|lib/tasks|\.[\w-]+)/|(playwright|vitest|jest|cypress)[\w.]*$|coverage_\w+\.\w+$")
_EXAMPLE_FILE = re.compile(r"(^|/)(\.?env[\w.-]*[.-](example|sample|template|dist)|(example|sample)\.env)$", re.IGNORECASE)
_REAL_SETTINGS = re.compile(r"(^|/)\.env[^/]*$")
_CAPITALS = re.compile(r"\b[A-Z][A-Z0-9_]{2,}\b")


def _may_name_settings(path):
    if _EXAMPLE_FILE.search(path):
        return True
    return not _REAL_SETTINGS.search(path) and (
        Path(path).suffix in (".md", ".mdx", ".yml", ".yaml", ".toml", ".txt", ".example", ".sample") or "Dockerfile" in path
        or path.rsplit("/", 1)[-1] in PACKAGE_LISTS
    ) and "lock" not in Path(path).name


def _app_of(path, app_folders):
    """The nearest folder above with a package list; "" for the whole repository."""
    return next((parent.as_posix() for parent in Path(path).parents if parent.as_posix() in app_folders), "")


def look(code, deadline):
    """One finding for each app: one example file mends it. No value is read."""
    needed, works_without, not_read = {}, set(), []
    for path, text in codetext.written_texts(code.folder, not_read, deadline):
        if _RUN_BY_HAND.search(path):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for used in () if _COMMENT_LINE.match(line) else _READ.finditer(line):
                name = next(filter(None, used.groups()))
                if _WORKS_WITHOUT.match(line, used.end()) or _ASKS_WHETHER_IT_IS_THERE.search(line, max(0, used.start() - 12), used.start()):
                    works_without.add(name)
                elif not _SET_BY_OTHERS.fullmatch(name):
                    needed.setdefault(name, (path, number))
    examples, app_folders, named = [], set(), set()
    for path, text in codetext.texts(codetext.own_files(code.folder, _may_name_settings), not_read, deadline):
        named.update(_CAPITALS.findall(text))
        if _EXAMPLE_FILE.search(path):
            examples.append(path)
        elif path.rsplit("/", 1)[-1] in PACKAGE_LISTS and "/" in path:
            app_folders.add(path.rsplit("/", 1)[0])
    if not needed:
        return Checked(result="nothing-to-scan", note="the code needs no setting from outside", not_read=not_read)
    example_of = {}
    for path in sorted(examples, key=lambda path: (path.count("/"), "example" not in path, path)):
        example_of.setdefault(_app_of(path, app_folders), path)
    missing_in = {}
    for name in sorted(set(needed) - works_without - named):
        missing_in.setdefault(_app_of(needed[name][0], app_folders), []).append(name)
    file_of = {app: example_of.get(app, f"{app}/.env.example".lstrip("/")) for app in {"", *app_folders}}
    found = [_not_named(names, needed, file_of[app], app in example_of) for app, names in missing_in.items()]
    # A file that was not read may need a setting too, and an example file that nobody made cannot have been mended.
    return Checked(found, {NOT_NAMED: [] if not_read else sorted(example_of.values())}, not_read)


def _not_named(missing, needed, example, exists):
    count = f"{len(missing)} settings" if len(missing) > 1 else "One setting"
    shown = ", ".join(f"{name} ({needed[name][0]}:{needed[name][1]})" for name in missing[:MOST_NAMED_IN_ONE_FINDING])
    more = f" and {len(missing) - MOST_NAMED_IN_ONE_FINDING} more" if len(missing) > MOST_NAMED_IN_ONE_FINDING else ""
    return finding(
        "code", NOT_NAMED, "settings nobody wrote down", example, 0, "low", f"{count} the app reads are written down nowhere"
        if len(missing) > 1 else f"{count} the app reads is written down nowhere", audit="upkeep",
        why=f"Whoever sets this app up on another machine does not learn that it needs them: {shown}{more}.",
        what_to_do=f"Ask your coding agent to {'add them to' if exists else 'make'} {example}"
                   f"{'' if exists else ' with every setting the app reads'}, each with one line on what it is for and an "
                   "invented value. Never put a real key into that file.",
    )
