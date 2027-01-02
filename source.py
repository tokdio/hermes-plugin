"""Get the code to audit into a temporary folder, without running any of it."""

import base64
import contextlib
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .process import (
    CANNOT_CLONE,
    OTHER_FAILURE,
    TOO_BIG,
    TOOK_TOO_LONG,
    AuditFailed,
    ProgramFailed,
    bare_environment,
    proxy_environment,
    run,
)
from .settings import GITHUB

# The audited code must not decide what its own audit reports.
SCANNER_SETTINGS_FILES = frozenset(
    {".gitleaks.toml", ".gitleaksignore", ".trivyignore", ".trivyignore.yaml", "trivy.yaml"}
)
GITHUB_OVER_SSH = "ssh://git@github.com"
GIT_TIME_LIMIT_SECONDS = 600
FETCH_SIZE_POLL_SECONDS = 0.05
METADATA_GIT_FOLDER = Path("metadata", ".git")
SUBMODULE_TREE_MODE = "160000"
ABSENT_TREE_MODE, FILE_TREE_MODES = "000000", {"100644", "100755"}
# A .gitattributes in the code can have git write a file in another encoding, or leave it out
# of the history as binary, and a scanner then finds nothing in it. git obeys this file first.
NO_ATTRIBUTES = "* -text !eol !working-tree-encoding -ident -filter !diff\n"


@dataclass
class History:
    """A git folder of our own making, with no work tree and no setting of the code."""

    git_folder: Path
    is_partial: bool


def _history(git_folder):
    return History(git_folder, is_partial=(git_folder / "shallow").exists())


@dataclass
class Code:
    """A private copy of the code, safe to hand to a scanner."""

    folder: Path
    repository: str
    commit: str
    dirty: bool
    links: int = 0
    submodules: int = 0
    settings_not_followed: list = field(default_factory=list)
    history: History | None = None


def _git_environment(extra):
    return bare_environment(
        GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_LFS_SKIP_SMUDGE="1",
        GIT_TERMINAL_PROMPT="0", **proxy_environment(), **extra,
    )


def _git(deadline, *arguments, env_extra=None):
    """git with no settings of the user, the system or the code, so no hook or filter exists."""
    environment = _git_environment(env_extra or {})
    command = ["git", "-c", f"core.hooksPath={os.devnull}", "-c", "core.fsmonitor=false", *arguments]
    try:
        output = run("git", command, deadline=deadline, time_limit=GIT_TIME_LIMIT_SECONDS, env=environment)
    except ProgramFailed as failure:
        last_line = (failure.error_output.strip().splitlines() or ["no message"])[-1]
        without_credentials = re.sub(r"(\w+://)[^/@\s]+@", r"\1", last_line)
        lower = without_credentials.lower()
        reason = TOO_BIG if any(words in lower for words in ("no space left on device", "out of diskspace", "disk full")) else OTHER_FAILURE
        raise AuditFailed(f"git failed: {without_credentials[:300]}", reason) from None
    return output.decode("utf-8", "surrogateescape")


def changes_of_files(history, deadline):
    """How many commits changed each path. A renamed file starts again at its new name."""
    log = _git(deadline, "--git-dir", str(history.git_folder), "log", "--no-merges", "--no-renames", "--format=", "--name-only", "-z")
    return Counter(filter(None, log.split("\0")))


def _own_sign_in(deadline, clone_address):
    """The person's own way to sign in to GitHub, for that address only. It is the one setting
    of theirs that git gets, and it is read from a place where no code of others lies."""
    if clone_address.startswith(GITHUB_OVER_SSH + "/"):
        # Nobody is there to type a passphrase or accept a server's key, so ssh must not ask.
        return {"GIT_SSH_COMMAND": "ssh -o BatchMode=yes -o ConnectTimeout=15",
                "SSH_AUTH_SOCK": os.environ.get("SSH_AUTH_SOCK", "")}
    if not clone_address.startswith(GITHUB + "/"):
        return {}
    question = ["git", "-C", "/", "config", "--get-urlmatch", "credential.helper", GITHUB]
    try:
        helper = run("git", question, deadline=deadline, time_limit=GIT_TIME_LIMIT_SECONDS).decode().strip()
    except ProgramFailed:
        return {}  # none is set: a public repository needs none
    # Not an argument of git: every program on the machine can read those, and a helper may hold a token.
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"credential.{GITHUB}.helper", "GIT_CONFIG_VALUE_0": helper}


def _clone(deadline, clone_address, *arguments):
    try:
        _git(deadline, "clone", "--quiet", *arguments, env_extra=_own_sign_in(deadline, clone_address))
    except AuditFailed as failure:
        if failure.reason == OTHER_FAILURE:
            failure.reason = CANNOT_CLONE
        raise


def _answers(deadline, clone_address):
    """Whether git here reads this address; None when there was no time to learn it."""
    try:
        _git(deadline, "ls-remote", "--quiet", clone_address, "HEAD", env_extra=_own_sign_in(deadline, clone_address))
    except AuditFailed as failure:
        return None if failure.reason == TOOK_TOO_LONG else False
    return True


def _addresses(clone_address):
    """Many people sign in to GitHub with an SSH key only, so a repository there that HTTPS
    does not give is asked for over SSH."""
    if clone_address.startswith(GITHUB + "/"):
        return [clone_address, GITHUB_OVER_SSH + clone_address.removeprefix(GITHUB)]
    return [clone_address]


def _readable_address(deadline, clone_address):
    """The address git here can read, or None."""
    return next((address for address in _addresses(clone_address) if _answers(deadline, address)), None)


def can_read(deadline, clone_address):
    """Whether git here reaches this repository, signed in as a fetch for an audit is.
    None when an address did not answer in time and no other one did."""
    not_in_time = False
    for address in _addresses(clone_address):
        answer = _answers(deadline, address)
        if answer:
            return True
        not_in_time = not_in_time or answer is None
    return None if not_in_time else False


def folder_size(folder):
    return sum(path.stat().st_size for path in Path(folder).rglob("*") if path.is_file() and not path.is_symlink())


def _stop_with_its_children(process):
    """git starts further programs, which would go on writing into a folder that is about to be deleted."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass  # they all ended by themselves
    process.wait()


def _fetch_with_limit(deadline, git_folder, clone_address, commit, env_extra, size_limit):
    """git fetch, killed if the folder grows past the limit before it ends."""
    environment = _git_environment(env_extra)
    command = ["git", "-c", f"core.hooksPath={os.devnull}", "-c", "core.fsmonitor=false",
               "--git-dir", str(git_folder), "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
               "--", clone_address, commit]
    seconds = deadline.limit(GIT_TIME_LIMIT_SECONDS)
    with tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(command, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors,
                                   start_new_session=True)
        started = time.monotonic()
        try:
            while process.poll() is None:
                if size_limit is not None and folder_size(git_folder) > size_limit:
                    _stop_with_its_children(process)
                    raise AuditFailed("the repository is larger than the scanner allows", TOO_BIG)
                if time.monotonic() - started > seconds:
                    _stop_with_its_children(process)
                    raise AuditFailed(f"git did not finish within {int(seconds)} seconds", TOOK_TOO_LONG)
                try:
                    process.wait(timeout=FETCH_SIZE_POLL_SECONDS)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            if process.poll() is None:
                _stop_with_its_children(process)
        if size_limit is not None and folder_size(git_folder) > size_limit:
            raise AuditFailed("the repository is larger than the scanner allows", TOO_BIG)
        errors.seek(0)
        error_output = errors.read().decode("utf-8", "replace")
    if process.returncode != 0:
        last_line = (error_output.strip().splitlines() or ["no message"])[-1]
        without_credentials = re.sub(r"(\w+://)[^/@\s]+@", r"\1", last_line)
        raise AuditFailed(f"git failed: {without_credentials[:300]}")


def fetch_commit(clone_address, git_folder, commit, deadline, token="", size_limit=None):
    """A bare git folder holding one commit and its history, with no checkout.
    Says which commit: the one asked for, or else the tip of the default branch.

    The code is read with git fetch, never an archive: a line `export-ignore` in
    .gitattributes hides a file from an archive, and a later scan would call its
    finding gone. No hook, filter or setting of the repository runs. A folder
    growing past size_limit is stopped at once."""
    if commit and not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise AuditFailed("the commit to read is not a full commit id")
    _git(deadline, "init", "--bare", "--quiet", str(git_folder))
    extra = {}
    if token:
        encoded = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        extra = {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"http.{GITHUB}/.extraHeader",
            "GIT_CONFIG_VALUE_0": f"Authorization: basic {encoded}",
        }
    try:
        wanted = commit or "+HEAD:refs/heads/scanned"
        _fetch_with_limit(deadline, git_folder, clone_address, wanted, extra, size_limit)
    except AuditFailed as failure:
        if failure.reason == OTHER_FAILURE:
            failure.reason = CANNOT_CLONE
        raise
    # A clone of this folder can only take what a ref reaches.
    if commit:
        _git(deadline, "--git-dir", str(git_folder), "update-ref", "refs/heads/scanned", commit)
        return commit
    return _git(deadline, "--git-dir", str(git_folder), "rev-parse", "refs/heads/scanned").strip()


def _take_files_as_they_are(git_folder):
    information = Path(git_folder) / "info"
    information.mkdir(exist_ok=True)
    (information / "attributes").write_text(NO_ATTRIBUTES)


def _tree(deadline, git_folder, commit):
    """(paths of files and links, paths of submodules) of a commit."""
    listing = _git(deadline, "--git-dir", git_folder, "ls-tree", "-r", "-z", commit)
    files, submodules = set(), set()
    for entry in filter(None, listing.split("\0")):
        mode, path = entry.split("\t", 1)
        (submodules if mode.startswith(SUBMODULE_TREE_MODE) else files).add(path)
    return files, submodules


def _require_all(files, folder):
    """On a disk that does not tell A from a, one file takes the place of the other."""
    written = sum(path.is_symlink() or not path.is_dir() for path in Path(folder).rglob("*"))
    if written != len(files):
        raise AuditFailed(f"{written} of {len(files)} files could be written, so not all would be read. "
                          "Names that differ only in capital letters are one file on this computer")


def _fetch(deadline, clone_address, git_folder, commit):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise AuditFailed("the commit to read is not a full commit id")
    with contextlib.suppress(AuditFailed):
        # A commit on no branch (a pull request) is only there when asked for.
        sign_in = _own_sign_in(deadline, clone_address)
        _git(deadline, "--git-dir", git_folder, "fetch", "--quiet", "origin", commit, env_extra=sign_in)


def _changed_paths(deadline, git_folder, before, after):
    """{path: whether only the content of a plain file changed}. git's own list: it also holds
    links, submodules, file modes and the files taken away from a scanner."""
    raw = _git(deadline, "--git-dir", git_folder, "diff-tree", "-r", "-z", "--raw", "--no-renames", before, after)
    fields = raw.split("\0")
    changed = {}
    # The last text is empty: git ends each one with the separator.
    for entry, path in zip(fields[::2], fields[1::2], strict=False):
        old_mode, new_mode = entry.lstrip(":").split()[:2]
        kept_its_mode = old_mode == new_mode or ABSENT_TREE_MODE in (old_mode, new_mode)
        changed[path] = kept_its_mode and {old_mode, new_mode} - {ABSENT_TREE_MODE} <= FILE_TREE_MODES
    return changed


@contextlib.contextmanager
def before_and_after(clone_address, repository, deadline, commit):
    """The code a pull request started from, the code at its commit, and the changed paths."""
    clone_address = _readable_address(deadline, clone_address) or clone_address
    with tempfile.TemporaryDirectory(prefix="tokdio-") as scratch:
        git_folder = str(Path(scratch) / "git")
        _clone(deadline, clone_address, "--bare", "--", clone_address, git_folder)
        _take_files_as_they_are(git_folder)
        _fetch(deadline, clone_address, git_folder, commit)
        try:
            started_from = _git(deadline, "--git-dir", git_folder, "merge-base", "HEAD", commit).strip()
        except AuditFailed:
            raise AuditFailed(f"commit {commit} has no common past with the default branch") from None
        if started_from == commit:
            raise AuditFailed(f"commit {commit} is already in the default branch, so there is nothing to compare")
        codes = []
        for name, wanted in (("before", started_from), ("after", commit)):
            folder = Path(scratch) / name
            folder.mkdir()
            in_folder = ("--git-dir", git_folder, "--work-tree", str(folder))
            _git(deadline, *in_folder, "read-tree", wanted)
            _git(deadline, *in_folder, "checkout-index", "--all", "--force", f"--prefix={folder}/")
            _require_all(_tree(deadline, git_folder, wanted)[0], folder)
            code = Code(folder, repository, wanted, dirty=False)
            _clean(code)
            codes.append(code)
        yield *codes, _changed_paths(deadline, git_folder, started_from, commit)


@contextlib.contextmanager
def cloned(clone_address, repository, deadline, commit=None):
    """The code of one exact commit; without a commit, the tip of the default branch."""
    clone_address = _readable_address(deadline, clone_address) or clone_address
    with tempfile.TemporaryDirectory(prefix="tokdio-") as scratch:
        folder = Path(scratch) / "code"
        _clone(deadline, clone_address, "--no-checkout", "--", clone_address, str(folder))
        git_folder = str(folder / ".git")
        _take_files_as_they_are(git_folder)
        if commit:
            _fetch(deadline, clone_address, git_folder, commit)
        else:
            commit = _git(deadline, "--git-dir", git_folder, "rev-parse", "HEAD").strip()
        try:
            _git(deadline, "-C", str(folder), "checkout", "--quiet", "--detach", commit, "--")
        except AuditFailed as failure:
            if failure.reason != OTHER_FAILURE:
                raise
            raise AuditFailed(f"commit {commit} is not in the repository") from None
        files, submodules = _tree(deadline, git_folder, commit)
        history = _history(Path(git_folder).rename(Path(scratch) / "history.git"))
        _require_all(files, folder)
        code = Code(folder, repository, commit, dirty=False, submodules=len(submodules), history=history)
        _clean(code)
        yield code


@contextlib.contextmanager
def copied(folder, deadline):
    """The code as it is on disk. A plain folder has no commit."""
    original = Path(folder).resolve()
    with tempfile.TemporaryDirectory(prefix="tokdio-") as scratch:
        commit, dirty, submodules = _state_of(original, Path(scratch), deadline)
        code = Code(
            Path(scratch) / "code", original.name or "folder", commit, dirty, submodules=len(submodules),
            history=_history(Path(scratch) / METADATA_GIT_FOLDER) if commit else None,
        )
        _copy(original, code, submodules)
        _clean(code)
        yield code


def _state_of(original, scratch, deadline):
    """Commit, whether the files differ from it, and submodule paths.

    `git status` inside the folder would run the filters its settings name. So ask a fresh
    clone of ours, which has none of those settings, to look at the files."""
    if not (original / ".git").exists():
        return "", False, set()
    metadata = (scratch / METADATA_GIT_FOLDER).parent
    _git(deadline, "clone", "--quiet", "--no-checkout", "--no-hardlinks", "--", str(original), str(metadata))
    git_folder = str(scratch / METADATA_GIT_FOLDER)
    _take_files_as_they_are(git_folder)
    try:
        commit = _git(deadline, "--git-dir", git_folder, "rev-parse", "--verify", "HEAD").strip()
    except AuditFailed:
        return "", False, set()
    in_folder = ("--git-dir", git_folder, "--work-tree", str(original))
    _git(deadline, *in_folder, "read-tree", commit)
    changes = _git(deadline, *in_folder, "status", "--porcelain", "--ignore-submodules=all")
    return commit, bool(changes.strip()), _tree(deadline, git_folder, commit)[1]


def _copy(original, code, submodules):
    """Copy regular files only; a link could point anywhere on this machine."""
    for current, folder_names, file_names in os.walk(original, followlinks=False):
        relative = Path(current).relative_to(original)
        kept = []
        for name in folder_names:
            if (Path(current) / name).is_symlink():
                code.links += 1
            elif name != ".git" and (relative / name).as_posix() not in submodules:
                kept.append(name)
        folder_names[:] = kept
        (code.folder / relative).mkdir(parents=True, exist_ok=True)
        for name in file_names:
            source = Path(current) / name
            if source.is_symlink() or not source.is_file():
                code.links += 1
            elif name != ".git":
                shutil.copyfile(source, code.folder / relative / name)


def _clean(code):
    """Remove links, then the files that would configure a scanner, and name those."""
    for current, folder_names, file_names in os.walk(code.folder, followlinks=False):
        for name in folder_names + file_names:
            path = Path(current) / name
            if path.is_symlink():
                path.unlink()
                code.links += 1
            elif name.lower() in SCANNER_SETTINGS_FILES and path.is_file():
                path.unlink()
                code.settings_not_followed.append(path.relative_to(code.folder).as_posix())
    code.settings_not_followed.sort()
