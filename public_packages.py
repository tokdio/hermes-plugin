"""Are these packages real? A coding agent sometimes invents a name, and somebody else may then publish
it. The names go to the public registries, so this runs only when the person switched it on."""

import datetime
import json
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import codetext
from .checked import Checked
from .findings import finding

UNKNOWN_NAME, NEW_PACKAGE = "packages/unknown-name", "packages/new-package"
NPM, NPM_DOWNLOADS = "https://registry.npmjs.org", "https://api.npmjs.org/downloads/point"
RUBYGEMS, PYPI = "https://rubygems.org/api/v1/versions", "https://pypi.org/pypi"
NEW_FOR_DAYS = 30
MOST_NAMES = 1_000
MOST_BYTES = 20_000_000
SECONDS_FOR_AN_ANSWER = 20
ASKED_AT_ONCE = 8
REGISTRY_OF = {"package.json": "npm", "Gemfile": "RubyGems", "requirements.txt": "PyPI", "pyproject.toml": "PyPI"}
_NAME = re.compile(r"(@[\w.~-]+/)?[A-Za-z0-9_][\w.~-]*")
_PLAIN_NPM_VERSION = re.compile(r"[\s\w.*^~<>=|+-]*")
_GEM = re.compile(r"^[ \t]*gem[ \t(]+['\"]([\w.-]+)['\"]([^\n]*)", re.MULTILINE)
_FROM_ELSEWHERE = re.compile(r"\b(git|github|path|source|gist|bitbucket)\b\s*(:|=>)")
_PYTHON_NAME = re.compile(r"\s*([A-Za-z0-9][\w.-]*)")
_OTHER_REGISTRY = re.compile(r"registry\s*[=:]|npmRegistryServer|--(extra-)?index-url|--find-links|^[ \t]*-i\s|tool\.uv\.(index|sources)|"
                             r"tool\.poetry\.source|^[ \t]*source\b(?![ \t]*\(?['\"]https://rubygems\.org/?['\"]\)?[ \t\r]*$)", re.MULTILINE)


_ASKS_FOR_MORE = re.compile(r"^[ \t]*(-r|-c|--requirement|--constraint|eval_gemfile|gemspec)\b|^\[(tool\.poetry|dependency-groups)\b", re.MULTILINE)


def names_another_registry(text):
    return _OTHER_REGISTRY.search(text) is not None


class NoAnswer(Exception):
    pass


class TooLarge(NoAnswer):
    pass


def _names_in(name, text):
    """The packages a list asks for by name; one of codetext.UNREADABLE when it cannot be read, or
    asks for more in a way that is not followed here."""
    if _ASKS_FOR_MORE.search(text):
        raise ValueError("packages are named somewhere else too")
    if name == "package.json":
        content = json.loads(text)
        wanted = {}
        for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            wanted.update(content.get(key) or {})
        return {each for each, version in wanted.items() if _PLAIN_NPM_VERSION.fullmatch(str(version))}
    if name == "Gemfile":
        return {each for each, rest in _GEM.findall(text) if not _FROM_ELSEWHERE.search(rest)}
    if name == "pyproject.toml":
        project = codetext.toml(text).get("project") or {}
        lines = [*project.get("dependencies", []), *(each for group in project.get("optional-dependencies", {}).values() for each in group)]
    else:
        lines = [re.split(r"(?:^|\s)#", line, maxsplit=1)[0] for line in text.splitlines() if not line.lstrip().startswith("-")]
    return {found[1] for line in lines if "@" not in line and "://" not in line and (found := _PYTHON_NAME.match(line))}


def ask(address, method="GET"):
    """The answer, or None when there is no such thing."""
    question = urllib.request.Request(address, method=method, headers={"User-Agent": "package-check"})
    try:
        with urllib.request.urlopen(question, timeout=SECONDS_FOR_AN_ANSWER) as answer:
            content = answer.read(MOST_BYTES + 1)
            if len(content) > MOST_BYTES:
                raise TooLarge
            return answer.headers, content
    except urllib.error.HTTPError as error:
        error.close()
        if error.code == 404:
            return None
        raise NoAnswer from None
    except (OSError, ValueError):
        raise NoAnswer from None


def _day(text):
    return datetime.date.fromisoformat(text[:10])


def _npm_day(name, today):
    address = f"{NPM}/{name.replace('/', '%2F')}"
    answer = ask(address, "HEAD")
    if answer is None:
        return None
    changed = datetime.datetime.strptime(answer[0]["Last-Modified"], "%a, %d %b %Y %H:%M:%S %Z").date()
    before = today - datetime.timedelta(NEW_FOR_DAYS + 1)
    if changed <= before:
        return changed
    try:
        document = ask(address)
        return document and _day(json.loads(document[1])["time"]["created"])
    except TooLarge:  # Such as "next". The counter of downloads refuses many questions, so it is asked only here.
        downloads = ask(f"{NPM_DOWNLOADS}/{before - datetime.timedelta(60)}:{before}/{name}")
        if downloads and json.loads(downloads[1])["downloads"] > 0:
            return before
        raise


def first_day(registry, name, today):
    """A day on which the package was public already, exact when it is new; None when nobody published it."""
    try:
        if registry == "npm":
            return _npm_day(name, today)
        answer = ask(f"{RUBYGEMS}/{name}.json" if registry == "RubyGems" else f"{PYPI}/{name}/json")
        if answer is None:
            return None
        content = json.loads(answer[1])
        if registry == "RubyGems":
            return min(_day(each["created_at"]) for each in content)
        return min(_day(file["upload_time"]) for files in content["releases"].values() for file in files)
    except (ValueError, KeyError, TypeError, AttributeError):
        raise NoAnswer from None


def look(code, deadline, today=None):
    today = today or datetime.datetime.now(datetime.UTC).date()
    asked_in, not_read, read, own_names = {}, [], [], set()
    root = Path(code.folder)
    files = codetext.own_files(root, lambda path: path.rsplit("/", 1)[-1] in REGISTRY_OF and not codetext.is_test(path))
    settings = codetext.own_files(root, lambda path: path.rsplit("/", 1)[-1] in (".npmrc", ".yarnrc.yml"))
    npm_is_elsewhere = any(_OTHER_REGISTRY.search(text) for _, text in codetext.texts(settings, not_read, deadline))
    for path, text in codetext.texts(files, not_read, deadline):
        name = path.rsplit("/", 1)[-1]
        try:
            names = _names_in(name, text)
            if name == "package.json":
                own_names.add(json.loads(text).get("name"))
        except (*codetext.UNREADABLE, AttributeError, TypeError):
            not_read.append(path)
            continue
        # A private registry knows names the public one does not, and those are nobody else's business.
        if (npm_is_elsewhere if name == "package.json" else _OTHER_REGISTRY.search(text)) or not all(map(_NAME.fullmatch, names)):
            not_read.append(path)
            continue
        read.append(path)
        for each in names:
            asked_in.setdefault((REGISTRY_OF[name], each), []).append(path)
    asked = sorted(each for each in asked_in if each[1] not in own_names)
    if not asked:
        return Checked(result="nothing-to-scan", note="no list of packages that can be asked about", not_read=not_read)
    if len(asked) > MOST_NAMES:
        return Checked(result="not-run", note=f"{len(asked):,} names are too many to ask about", not_read=not_read)

    def answer_for(package):
        deadline.limit(1)
        try:
            return first_day(*package, today)
        except NoAnswer:
            return NoAnswer

    with ThreadPoolExecutor(ASKED_AT_ONCE) as at_once:
        answers = dict(zip(asked, at_once.map(answer_for, asked), strict=True))
    found = []
    for (registry, name), day in answers.items():
        paths = asked_in[registry, name]
        if day is NoAnswer:
            not_read += paths
        elif day is None and not name.startswith("@"):  # Only its owner can publish under a scope.
            found += [_unknown_name(registry, name, path) for path in paths]
        elif day is not None and (today - day).days < NEW_FOR_DAYS:
            found += [_new_package(registry, name, path, day) for path in paths]
    read = [path for path in read if path not in not_read]
    # An invented name that somebody has published since is known now, and not repaired.
    with_a_new_name = {each["path"] for each in found if each["check"] == NEW_PACKAGE}
    note = "These lists use another registry, cannot be read, or a registry did not answer" if not_read else ""
    return Checked(found, {UNKNOWN_NAME: [path for path in read if path not in with_a_new_name], NEW_PACKAGE: read}, sorted(set(not_read)), note=note)


def _unknown_name(registry, name, path):
    return finding(
        "code", UNKNOWN_NAME, name, path, 0, "high", f"{registry} knows no package called {name}",
        why="A coding agent may have invented the name. Whoever publishes a package under it decides what runs in your app. "
            "A private package of your own would look the same.",
        what_to_do="If it is no private package of yours, ask your coding agent what it was meant to do, and to take it out or use "
                   "a package that exists. Do not install it.",
    )


def _new_package(registry, name, path, day):
    return finding(
        "code", NEW_PACKAGE, name, path, 0, "medium", f"The package {name} was first published on {day}",
        why=f"That is less than {NEW_FOR_DAYS} days ago, so few people have looked at it. Harmful packages are often found and taken "
            "down in their first weeks.",
        what_to_do=f"Look at its page on {registry}: who made it, and is it what you meant? If you are not sure, ask your coding agent "
                   "to use a package that has been around longer.",
    )
