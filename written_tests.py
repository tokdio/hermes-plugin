"""Do the tests check anything? The test files are only read: no test is ever run.

oxlint reads the JavaScript and TypeScript ones, Python's own parser the Python ones. In Ruby only
what a line says by itself is found."""

import ast
import json
import re
import shutil
import tempfile
from collections import defaultdict
from pathlib import Path

from . import codetext, scanners
from .checked import Checked
from .findings import finding
from .process import AuditFailed, run

NO_ASSERTION, SWITCHED_OFF, ALWAYS_PASSES = "tests/no-assertion", "tests/switched-off", "tests/always-passes"
PROVE_IT = ("Ask your coding agent to make each test compare a real result with what you expect, then to break "
            "that part of the app on purpose, show you the test failing, and put it back.")
# severity, title for one, title for more, why, what_to_do
WORDS = {
    NO_ASSERTION: (
        "medium", "A test in this file checks nothing", "{count} tests in this file check nothing",
        "A test like this runs a part of the app and never compares a result with what it should be. It passes as long "
        "as nothing crashes, so a wrong price or a missing record goes through.", PROVE_IT,
    ),
    SWITCHED_OFF: (
        "low", "A test in this file is switched off", "{count} tests or groups of tests in this file are switched off",
        "A test that is switched off never runs. The list of tests looks fine whatever the app does, and the part it was "
        "written for is not checked.",
        "Ask your coding agent to switch it on again and repair it until it passes for the right reason. If you no longer "
        "want the test, delete it yourself, or leave this finding with that reason.",
    ),
    ALWAYS_PASSES: (
        "medium", "A check in this file can never fail", "{count} checks in this file can never fail",
        "It compares something with itself, such as true with true. It stays green whatever the app does.", PROVE_IT,
    ),
}

_JAVASCRIPT = re.compile(r"\.(test|spec)\.[cm]?[jt]sx?$")
_PYTHON = re.compile(r"(^|/)(test_[^/]*|[^/]*_test)\.py$")
_RUBY = re.compile(r"_(test|spec)\.rb$")
# In a browser each step waits and fails by itself, so a test there may check without comparing.
_DRIVES_A_BROWSER = re.compile(r"@playwright/test|\bcy\.\w+\(")
BROWSER_TESTS_NOTE = "Tests that drive a browser (Playwright, Cypress) are not looked at"

# A helper called check_total compares something. The app's own checkout() does not.
_ASSERTS = re.compile(r"_*([Ee]xpect|[Aa]ssert|[Vv]erify|[Ss]hould|raises|warns|check(_|[A-Z]|$)|fail$)")
_ASSERTS_IN_JAVASCRIPT = ("expect*", "assert*", "verify*", "should*", "fail")
_CHECKING_HELPER = re.compile(r"\bcheck(?:[A-Z_]\w*)?(?=\()")
_CHECK_OF_RULE = {"jest(expect-expect)": NO_ASSERTION, "jest(no-disabled-tests)": SWITCHED_OFF}
# A remark in the audited code that switches the linter off.
_SWITCHES_IT_OFF = re.compile(r"(eslint|oxlint)-(?=disable)")
# A title right after the bracket: `test.skip(isWindows, "...")` is switched off only sometimes.
_HAS_A_TITLE = re.compile(rb"[\w.]+\(\s*['\"`]")
_JAVASCRIPT_ALWAYS = re.compile(
    r"\bexpect\(\s*(true|false|null|\d+|'[^'\n]*'|\"[^\"\n]*\")\s*\)\s*\.(?:toBe|toEqual|toStrictEqual)\(\s*\1\s*\)"
    r"|\bexpect\(\s*true\s*\)\s*\.toBeTruthy\(\s*\)|\bassert(?:\.ok)?\(\s*true\s*\)"
)
_RUBY_ALWAYS = re.compile(
    r"^[ \t]*(?:assert[ (]\s*true\s*\)?|assert_equal[ (]\s*(true|\d+)\s*,\s*\1\s*\)?|expect\(\s*true\s*\)\.to (?:be true|be_truthy|eq\(?\s*true\s*\)?))[ \t]*$",
    re.MULTILINE,
)
_RUBY_SWITCHED_OFF = re.compile(
    r"^[ \t]*(?:x(?:it|specify|describe|context)\b.*|(?:it|specify|test|def test_\w+)\b[^\n]*\n[ \t]*skip\b(?!.*\b(?:if|unless)\b).*)$",
    re.MULTILINE,
)


def look(code, deadline):
    not_read, notes = [], []
    texts = {
        path: text for path, text in codetext.texts(codetext.own_files(code.folder, _is_wanted), not_read, deadline)
        if not codetext.is_generated(path, text)
    }
    browser_tests = {path for path, text in texts.items() if _JAVASCRIPT.search(path) and _DRIVES_A_BROWSER.search(text)}
    if browser_tests:
        notes.append(BROWSER_TESTS_NOTE)
    texts = {path: text for path, text in texts.items() if path not in browser_tests}
    if not texts:
        return Checked(result="nothing-to-scan", note=". ".join(["no test files to read", *notes]), not_read=not_read)

    lines = {check: defaultdict(list) for check in WORDS}  # check -> path -> lines
    read = {check: [] for check in WORDS}
    for path, text in texts.items():
        deadline.limit(1)
        if _PYTHON.search(path):
            if not _read_python(path, text, lines):
                not_read.append(path)
                continue
            read[NO_ASSERTION].append(path)
        elif _RUBY.search(path):
            _note(lines[SWITCHED_OFF], path, text, _RUBY_SWITCHED_OFF.finditer(text))
            _note(lines[ALWAYS_PASSES], path, text, _RUBY_ALWAYS.finditer(text))
        else:
            continue
        read[SWITCHED_OFF].append(path)
        read[ALWAYS_PASSES].append(path)

    version, isolated_by = "", "read-only"
    javascript = {path: _SWITCHES_IT_OFF.sub(r"\1_", text) for path, text in texts.items() if _JAVASCRIPT.search(path)}
    if javascript and shutil.which("oxlint") is None:
        notes.append(f"oxlint is not installed, so JavaScript tests were not read. Install it: {scanners.INSTALL_HINTS['oxlint']}")
        not_read += javascript
    elif javascript:
        unparsed, version, isolated_by = _read_javascript(javascript, lines, deadline)
        not_read += unparsed
        for paths in read.values():
            paths += [path for path in javascript if path not in unparsed]
    return Checked(
        [_told(check, path, places) for check, found in lines.items() for path, places in found.items()],
        read, not_read, result="ran" if any(read.values()) else "not-run", note=". ".join(notes), version=version, isolation=isolated_by,
    )


def _is_wanted(path):
    return any(name.search(path) for name in (_JAVASCRIPT, _PYTHON, _RUBY))


def _note(places, path, text, matches):
    for found in matches:
        places[path].append(codetext.line_at(text, found.start()))


def _told(check, path, places):
    severity, title_for_one, title_for_more, why, what_to_do = WORDS[check]
    title = title_for_one if len(places) == 1 else title_for_more.format(count=len(places))
    return finding("code", check, path, path, min(places), severity, title, why=why, what_to_do=what_to_do, audit="checks")


def _settings_of_oxlint(texts):
    # By their whole names: its patterns cannot tell checkTotal from checkout.
    helpers = sorted({name for text in texts for name in _CHECKING_HELPER.findall(text)})
    asserting = (*_ASSERTS_IN_JAVASCRIPT, *helpers)
    return {
        "plugins": ["jest", "vitest"], "categories": {"correctness": "off"},
        "rules": {
            "jest/no-disabled-tests": "warn",
            "jest/expect-expect": ["warn", {"assertFunctionNames": [
                *asserting, *(f"**.{name}" for name in asserting), "**.should.**",
                "request.**.expect", "t.*", "screen.getBy*", "screen.getAllBy*", "screen.findBy*", "screen.findAllBy*",
            ]}],
        },
    }


def _read_javascript(texts, lines, deadline):
    """(files it could not parse, oxlint's version, isolation). It gets only the test files, so it meets no settings of the audited code."""
    wrapper, isolated_by = scanners.isolation()
    with tempfile.TemporaryDirectory(prefix="tokdio-oxlint-") as scratch:
        for path, text in texts.items():
            copy = Path(scratch, "code", path)
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_text(text, encoding="utf-8")
        Path(scratch, "settings.json").write_text(json.dumps(_settings_of_oxlint(texts.values())))
        output = run("oxlint", [
            *wrapper, "oxlint", "--config", "settings.json", "--no-ignore", "--disable-nested-config", "--format", "json", "code",
        ], deadline=deadline, time_limit=scanners.SCAN_TIME_LIMIT_SECONDS, cwd=scratch, ends_well=(0, 1))  # 1 when it could not parse a file.
    report, unparsed = scanners.report_of("oxlint", output), set()
    try:
        if report["number_of_files"] != len(texts):
            raise AuditFailed("oxlint did not read every test file")
        for each in report["diagnostics"]:
            path = Path(each["filename"]).relative_to("code").as_posix()
            if each["severity"] == "error":
                unparsed.add(path)
                continue
            check, place = _CHECK_OF_RULE[each["code"]], each["labels"][0]["span"]
            if check == NO_ASSERTION or _HAS_A_TITLE.match(texts[path].encode()[place["offset"]:]):
                lines[check][path].append(place["line"])
    except (KeyError, IndexError, TypeError, ValueError):
        raise AuditFailed("oxlint gave output that cannot be read") from None
    for path, text in texts.items():
        if path not in unparsed:
            code = codetext.without_comments(text)
            _note(lines[ALWAYS_PASSES], path, code, codetext.outside_strings(_JAVASCRIPT_ALWAYS, code))
    return sorted(unparsed), scanners.version_of("oxlint", ["--version"], deadline), isolated_by


def _read_python(path, text, lines):
    """False when Python cannot parse the file."""
    try:
        tree = ast.parse(text)
        functions = {each.name: each for each in ast.walk(tree) if isinstance(each, ast.FunctionDef | ast.AsyncFunctionDef)}
        checking = _functions_that_check(functions)
        for each in ast.walk(tree):
            if isinstance(each, ast.ClassDef) and _is_switched_off(each):
                lines[SWITCHED_OFF][path].append(each.lineno)
            elif isinstance(each, ast.Assert) and _is_always_true(each.test):
                lines[ALWAYS_PASSES][path].append(each.lineno)
        for test in _tests_in(tree):
            if _is_switched_off(test):
                lines[SWITCHED_OFF][path].append(test.lineno)
            elif test.name not in checking and not _checks_by_itself(test):
                lines[NO_ASSERTION][path].append(test.lineno)
    except codetext.UNREADABLE + (SyntaxError,):
        return False
    return True


def _tests_in(tree):
    """What pytest and unittest would run: functions of the file, and of its classes."""
    for each in tree.body:
        for one in each.body if isinstance(each, ast.ClassDef) else [each]:
            if isinstance(one, ast.FunctionDef | ast.AsyncFunctionDef) and one.name.startswith("test"):
                yield one


def _called(node):
    """The last part of a name, or of the name a call goes to."""
    target = node.func if isinstance(node, ast.Call) else node
    return getattr(target, "attr", getattr(target, "id", ""))


def _checks_by_itself(function):
    for node in ast.walk(function):
        if isinstance(node, ast.Assert | ast.Raise):
            return True
        if isinstance(node, ast.Call) and _ASSERTS.match(_called(node)):
            return True
    return False


def _functions_that_check(functions):
    """Also the ones that only call one that does, or hand it on."""
    named = {name: {_called(node) for node in ast.walk(function) if isinstance(node, ast.Name | ast.Attribute)} for name, function in functions.items()}
    checking = {name for name, function in functions.items() if _checks_by_itself(function)}
    while more := {name for name in named if name not in checking and named[name] & checking}:
        checking |= more
    return checking


def _is_switched_off(node):
    """By a mark without a condition, or by a first line that skips."""
    if any(_called(mark) == "skip" for mark in node.decorator_list):
        return True
    first = next((each for each in node.body if not (isinstance(each, ast.Expr) and isinstance(each.value, ast.Constant))), None)
    return isinstance(first, ast.Expr) and isinstance(first.value, ast.Call) and _called(first.value) in ("skip", "skipTest")


def _is_always_true(test):
    if isinstance(test, ast.Constant):
        return bool(test.value)
    return (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq | ast.Is)
            and isinstance(test.left, ast.Constant) and ast.dump(test.left) == ast.dump(test.comparators[0]))
