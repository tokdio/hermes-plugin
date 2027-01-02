"""Can strangers see my customers' data? What the committed files say about it."""

import datetime
import re
from pathlib import Path

from . import build_settings, codetext, firebase_rules, lockfiles, row_security
from .checked import Checked
from .findings import finding

SECRET_IN_A_BROWSER = "data/secret-in-a-browser"
_NAME_FOR_THE_BROWSER = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|GATSBY|NUXT_PUBLIC|VUE_APP|PUBLIC)_[A-Z0-9_]+\b"
)
# The end decides: ..._PASSWORD_MIN_LENGTH holds no password.
_HOLDS_A_SECRET = re.compile(
    r"_(SERVICE_ROLE(_KEY)?|SERVICE_KEY|SECRET(_ACCESS)?(_KEY|_TOKEN)?|PRIVATE_KEY|ADMIN_KEY|PASSWORD|DATABASE_URL|"
    r"(OPENAI|ANTHROPIC|CLAUDE|GEMINI|GROQ|MISTRAL|REPLICATE|ELEVENLABS|OPENROUTER|RESEND|SENDGRID|MAILGUN|TWILIO|GITHUB|STRIPE_SECRET)"
    r"(_API)?_(KEY|TOKEN|AUTH_TOKEN))$"
)
# What is only on or off is a switch, such as "sign in with a password", and no secret.
_IS_A_SWITCH = re.compile(r"""\s*(?:=+|!==?|:|\?\?|\|\|)\s*["']?(?:true|false|on|off|yes|no|0|1)["']?(?![\w-])""", re.IGNORECASE)
_COMMENT_LINE = re.compile(r"^\s*(//|#|\*|/\*|<!--)")
PACKAGE_LISTS = {
    *lockfiles.LOCKFILES_OF, *lockfiles.ALWAYS_READ, "build.gradle", "build.gradle.kts", "libs.versions.toml",
}
_THEIR_NAME = re.compile(r"supabase|firebase|firestore", re.IGNORECASE)
_SETTINGS_ENDINGS = (".yml", ".yaml", ".toml")


def _supabase(folder, checked, deadline):
    """Findings from the migrations of each `supabase` folder."""
    found = []
    root = Path(folder)
    for supabase in codetext.own_folders_named(root, "supabase"):
        config, config_file = {}, supabase / "config.toml"
        if config_file.is_file():
            try:
                name = config_file.relative_to(root).as_posix()
                for _, text in codetext.texts([(name, config_file)], checked.not_read, deadline):
                    config = codetext.toml(text)
            except codetext.UNREADABLE:
                checked.not_read.append(name)
        # Supabase itself reads only the files that start with a number, in the order of their names.
        migrations = [each for each in sorted((supabase / "migrations").glob("*.sql")) if each.name[0].isdigit()]
        replay, read, not_followed = row_security.Replay(deadline), [], []
        files = [(each.relative_to(root).as_posix(), each) for each in migrations]
        for path, text in codetext.texts(files, not_followed, deadline):
            try:
                replay.read(path, text)
                read.append(path)
            except ValueError:
                not_followed.append(path)
        api = config.get("api") if isinstance(config.get("api"), dict) else {}
        schemas = api.get("schemas") if isinstance(api.get("schemas"), list) else ["public"]
        checked.not_read += not_followed
        if not_followed:  # The other files build on it, so nothing can be said for sure.
            continue
        found += row_security.findings_of(replay, schemas)
        checked.not_read += {*replay.programs, *replay.undecided, *replay.buckets_not_followed}
        checked.read.setdefault(row_security.NO_ROW_SECURITY, []).extend([] if replay.programs else read)
        checked.read.setdefault(row_security.OPEN_ROW_RULE, []).extend(each for each in read if each not in replay.undecided)
        checked.read.setdefault(row_security.TRUSTS_USER_METADATA, []).extend(read)
        checked.read.setdefault(row_security.PUBLIC_STORAGE, []).extend([] if replay.buckets_not_followed else read)
    return found


def _firebase(folder, checked, deadline, today):
    found, read = [], []
    for path, text in codetext.texts(codetext.own_files(folder, _is_rules_file), checked.not_read, deadline):
        try:
            if path.endswith(".json"):
                found += firebase_rules.database_findings(path, text, today)
            else:
                found += firebase_rules.rules_findings(path, text, today, deadline)
        except codetext.UNREADABLE:
            checked.not_read.append(path)
            continue
        read.append(path)
    if read:
        checked.read[firebase_rules.OPEN_FIREBASE_RULE] = read
    return found


def _is_rules_file(path):
    name = path.rsplit("/", 1)[-1]
    return not codetext.is_test(path) and (
        name in ("firestore.rules", "storage.rules") or re.fullmatch(r"database\.rules(\.\w+)?\.json", name) is not None
    )


def _may_name_settings(path):
    name = path.rsplit("/", 1)[-1]
    return not codetext.is_test(path) and (
        Path(name).suffix in codetext.SOURCE_ENDINGS or name.startswith((".env", "Dockerfile"))
        or name.endswith(_SETTINGS_ENDINGS)
    )


def look_at_browser_names(code, deadline):
    """One finding for each name, at the first place that uses it. The value is never kept or told."""
    found, switches, read, not_read = {}, set(), [], []
    for path, text in codetext.texts(codetext.own_files(code.folder, _may_name_settings), not_read, deadline):
        read.append(path)
        for number, line in enumerate(text.splitlines(), 1):
            if _COMMENT_LINE.match(line):
                continue
            for used in _NAME_FOR_THE_BROWSER.finditer(line):
                name = used.group()
                if _IS_A_SWITCH.match(line, used.end()):
                    switches.add(name)
                if _HOLDS_A_SECRET.search(name) and name not in found:
                    found[name] = _secret_in_a_browser(name, path, number)
    by_the_build, settings_files = build_settings.keys_put_into_the_page(code.folder, SECRET_IN_A_BROWSER, not_read, deadline)
    findings = [each for name, each in found.items() if name not in switches] + by_the_build
    return Checked(findings, {SECRET_IN_A_BROWSER: sorted({*read, *settings_files})}, sorted(set(not_read)))


def _secret_in_a_browser(name, path, line):
    return finding(
        "code", SECRET_IN_A_BROWSER, name, path, line, "high", f"A secret has a name that is sent to the browser: {name}",
        why="The start of this name tells the build to put the value into the page, where every visitor can read it.",
        what_to_do="Make a new key and switch the old one off, because the old one may have been seen. Give the new one a name "
                   "without that start, and use it only in code that runs on your server.",
    )


def _uses_such_a_database(folder, not_read, deadline):
    """Whether a package list names one of the two, or their settings file is here."""
    files = codetext.own_files(folder, lambda path: path.rsplit("/", 1)[-1] in PACKAGE_LISTS or _is_their_settings(path))
    return any(_is_their_settings(path) or _THEIR_NAME.search(text) for path, text in codetext.texts(files, not_read, deadline))


def _is_their_settings(path):
    return re.search(r"(^|/)(supabase/config\.toml|firebase\.json|\.firebaserc)$", path) is not None


def look(code, deadline, today=None):
    today = today or datetime.datetime.now(datetime.UTC).date()
    checked = Checked()
    checked.findings = _supabase(code.folder, checked, deadline) + _firebase(code.folder, checked, deadline, today)
    if checked.not_read:
        checked.note = "Some of these files cannot be read, or hold rules that only a person can judge"
    elif not any(checked.read.values()):
        is_used = _uses_such_a_database(code.folder, checked.not_read, deadline)
        if is_used:
            checked.result, checked.note = "not-run", "Supabase or Firebase is used, but no migration and no rules file is here"
        elif checked.not_read:
            checked.result, checked.note = "not-run", "a package list is too long to see whether Supabase or Firebase is used"
        else:
            checked.result, checked.note = "nothing-to-scan", "no sign of Supabase or Firebase"
    return checked
