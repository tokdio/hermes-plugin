"""Who merges each repository: read from the factory's policy file, and a change of it
asked for as a pull request a person merges. Nothing here changes the file itself."""

import contextlib
import copy
import json
import re
import tempfile
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

from .kata import TIME_LIMIT_SECONDS, KataFailed, checked_opener
from .process import AuditFailed
from .source import _git

LEVELS = ("L0", "L1", "L2", "L3")
FACTORY_MERGES = "L3"
POLICY_FILE = "autonomy.toml"
GITHUB_KEY = "github:"
MOST_CHANGES_AT_ONCE = 5


class LevelsFailed(Exception):
    pass


class _NotAsked(Exception):
    """No pull request for this wish. The first word is the code Kata shows."""

    def __init__(self, code, detail):
        super().__init__(detail)
        self.code = code


def exchange(kata, settings, deadline):
    """Tell Kata what the file says, and open a pull request for each level it is asked for."""
    if not settings.policy_repository:
        return
    if not (settings.forgejo_url and settings.forgejo_token):
        raise LevelsFailed("levels: policy_repository is set, but the Forgejo address or token is not")
    try:
        with _policy(settings, deadline) as clone:
            text = _policy_text(clone)
            report = levels_in(text)
            answers, problems = [], []
            for name, level in kata.send_levels(report)[:MOST_CHANGES_AT_ONCE]:
                answer = {"repo": name, "level": level, "pull_request_url": "", "failure": ""}
                try:
                    answer["pull_request_url"] = _ask(settings, clone, deadline, name, level)
                except _NotAsked as refused:
                    answer["failure"] = refused.code
                    problems.append(f"{name} {level}: {refused}")
                answers.append(answer)
            if answers:
                kata.send_levels({**report, "answers": answers})
    except (AuditFailed, KataFailed) as failure:
        raise LevelsFailed(f"levels: {failure}") from None
    if problems:
        raise LevelsFailed("no pull request for " + "; ".join(problems))


def _parsed(text):
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as failure:
        raise LevelsFailed(f"{POLICY_FILE} cannot be read: {failure}") from None


def _level_of(data, key):
    """As Sindri reads it: the lower of ceiling and start, each the repository's own or the default."""
    own, default = data.get("repo", {}).get(key, {}), data.get("default", {})
    ceiling = own.get("ceiling", default.get("ceiling"))
    if ceiling is None:
        return LEVELS[0]
    start = own.get("start", default.get("start", ceiling))
    if ceiling not in LEVELS or start not in LEVELS:
        raise LevelsFailed(f"{POLICY_FILE} holds a level that is not L0 to L3 for {key or 'the default'}")
    return min(ceiling, start)


def levels_in(text):
    """What Kata is told: GitHub repositories only, so no other name leaves this machine."""
    data = _parsed(text)
    return {
        "default": _level_of(data, ""),
        "repositories": {
            key.removeprefix(GITHUB_KEY): _level_of(data, key)
            for key in data.get("repo", {}) if key.startswith(GITHUB_KEY)
        },
    }


def with_level(text, key, level):
    """The file with ceiling and start of one repository set, and everything else as it was."""
    lines = text.splitlines(keepends=True)
    header = re.compile(rf'\s*\[\s*repo\s*\.\s*"{re.escape(key)}"\s*\]\s*(#.*)?')
    at = next((number for number, line in enumerate(lines) if header.fullmatch(line.rstrip("\r\n"))), None)
    missing = []
    if at is None:
        lines += ["" if text.endswith("\n") else "\n", f'\n[repo."{key}"]\n']
        at = len(lines) - 1
        end = len(lines)
    else:
        end = next((n for n in range(at + 1, len(lines)) if lines[n].lstrip().startswith("[")), len(lines))
    for setting in ("ceiling", "start"):
        value = re.compile(rf"""^(\s*{setting}\s*=\s*)(["'])L[0-3]\2""")
        for number in range(at + 1, end):
            if value.match(lines[number]):
                lines[number] = value.sub(rf'\g<1>"{level}"', lines[number])
                break
        else:
            missing.append(f'{setting} = "{level}"\n')
    lines[at + 1:at + 1] = missing
    changed = "".join(lines)
    expected = copy.deepcopy(_parsed(text))
    expected.setdefault("repo", {}).setdefault(key, {}).update(ceiling=level, start=level)
    try:
        only_that = tomllib.loads(changed) == expected
    except tomllib.TOMLDecodeError:
        only_that = False
    if not only_that:
        raise _NotAsked("cannot_change", "the file is written in a way that one level cannot be changed alone")
    return changed


def _git_as_bot(settings, deadline, *arguments):
    """git that shows the token to the Forgejo address alone, never on a command line."""
    environment = {
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": f"http.{settings.forgejo_url}/.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: token {settings.forgejo_token}",
        "GIT_CONFIG_KEY_1": "http.followRedirects",
        "GIT_CONFIG_VALUE_1": "false",
        "GIT_AUTHOR_NAME": "Kata", "GIT_AUTHOR_EMAIL": "kata@localhost.invalid",
        "GIT_COMMITTER_NAME": "Kata", "GIT_COMMITTER_EMAIL": "kata@localhost.invalid",
    }
    if settings.forgejo_ca_file:
        environment["GIT_SSL_CAINFO"] = settings.forgejo_ca_file
    return _git(deadline, *arguments, env_extra=environment)


@contextlib.contextmanager
def _policy(settings, deadline):
    checked_opener(settings.forgejo_url, settings.forgejo_ca_file, "Forgejo")
    with tempfile.TemporaryDirectory(prefix="tokdio-policy-") as scratch:
        clone = Path(scratch) / "policy"
        address = f"{settings.forgejo_url}/{settings.policy_repository}.git"
        _git_as_bot(settings, deadline, "clone", "--quiet", "--", address, str(clone))
        yield clone


def _policy_text(clone):
    file = clone / POLICY_FILE
    if file.is_symlink() or not file.is_file():
        raise LevelsFailed(f"the policy repository has no file {POLICY_FILE}")
    try:
        return file.read_bytes().decode()
    except UnicodeDecodeError:
        raise LevelsFailed(f"{POLICY_FILE} is not UTF-8 text") from None


def _ask(settings, clone, deadline, name, level):
    """The address of the pull request. Kata is not trusted: it names a repository and a level."""
    if level not in LEVELS or level == FACTORY_MERGES:
        raise _NotAsked("refused", "L3 is not accepted for a repository on GitHub")
    if not re.fullmatch(r"[\w-][\w.-]*/[\w-][\w.-]*", name):
        raise _NotAsked("refused", "that is not the name of a repository")
    if not settings.policy_copy:
        raise _NotAsked("not_set_up", "policy_copy is not set")
    if settings.policy_copy.lower() == settings.policy_repository.lower():
        raise _NotAsked("not_set_up", "policy_copy is the policy repository itself; it must be a copy")
    key, branch = GITHUB_KEY + name, "kata-level-" + name.replace("/", "--")
    title = f"Level of {key}: {level}"
    body = (
        f"A person asked in Kata for level {level} of `{key}`. Only `ceiling` and `start` of that "
        "repository differ. Nothing changes until this is merged."
    )
    in_clone = ("-C", str(clone))
    try:
        base = _git_as_bot(settings, deadline, *in_clone, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
        base = base.strip().removeprefix("origin/")
        _git_as_bot(settings, deadline, *in_clone, "checkout", "--quiet", "--force", "-B", branch, f"origin/{base}")
        changed = with_level(_policy_text(clone), key, level)
        (clone / POLICY_FILE).write_bytes(changed.encode())
        _git_as_bot(settings, deadline, *in_clone, "commit", "--quiet", "-m", title, "--", POLICY_FILE)
        copy_address = f"{settings.forgejo_url}/{settings.policy_copy}.git"
        _git_as_bot(settings, deadline, *in_clone, "push", "--quiet", "--force", "--", copy_address, branch)
        return _pull_request(settings, branch, base, title, body)
    except AuditFailed as failure:
        raise _NotAsked("forge_failed", str(failure)) from None


def _pull_request(settings, branch, base, title, body):
    """Forgejo's API: open it, or give the open one of this branch the new words."""
    opener = checked_opener(settings.forgejo_url, settings.forgejo_ca_file, "Forgejo")
    pulls = f"{settings.forgejo_url}/api/v1/repos/{settings.policy_repository}/pulls"

    def call(method, url, content=None):
        request = urllib.request.Request(
            url, method=method, data=None if content is None else json.dumps(content).encode(),
            headers={"Authorization": f"token {settings.forgejo_token}", "Content-Type": "application/json"},
        )
        with opener.open(request, timeout=TIME_LIMIT_SECONDS) as response:
            return json.loads(response.read())

    owner = settings.policy_copy.split("/")[0]
    words = {"title": title, "body": body}
    try:
        try:
            opened = call("POST", pulls, {**words, "head": f"{owner}:{branch}", "base": base})
        except urllib.error.HTTPError as error:
            error.close()
            if error.code != 409:
                raise
            waiting = next(
                each for each in call("GET", f"{pulls}?state=open&limit=50")
                if each["head"]["ref"] == branch
                and each["head"]["repo"]["full_name"].lower() == settings.policy_copy.lower()
            )
            opened = call("PATCH", f"{pulls}/{int(waiting['number'])}", words)
        address = str(opened["html_url"])
    except urllib.error.HTTPError as error:
        error.close()
        raise _NotAsked("forge_failed", f"Forgejo answered {error.code}") from None
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError, StopIteration):
        raise _NotAsked("forge_failed", "Forgejo gave no usable answer") from None
    if not address.startswith("https://"):
        raise _NotAsked("forge_failed", "Forgejo gave an address that is not https")
    return address
