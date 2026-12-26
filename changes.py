"""What a pull request changes, found by code and not by a model."""

import difflib
from dataclasses import dataclass, field
from pathlib import Path

from . import manifests, registry, scanners
from .findings import dependency_findings, version_key
from .process import AuditFailed
from .reading import NEVER_SENT

LOCKFILES = {
    "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "npm-shrinkwrap.json", "bun.lock", "Gemfile.lock",
    "poetry.lock", "uv.lock", "Pipfile.lock", "go.sum", "Cargo.lock", "composer.lock", "gradle.lockfile",
}
MANIFESTS = {
    "package.json", "pnpm-workspace.yaml", "Gemfile", "pyproject.toml", "Pipfile", "requirements.txt",
    "go.mod", "Cargo.toml", "composer.json",
}
NODE_LOCKFILES = {"pnpm-lock.yaml", "package-lock.json", "yarn.lock"}
# In all, however many packages change: each one read is a download.
MOST_USERS_READ = 3
MOST_HOLES_DESCRIBED, MOST_LETTERS_PER_HOLE = 10, 1_500
# Shared by the packages, so that a group's facts still reach the model whole.
MOST_LETTERS_OF_ALL_HOLES = 60_000


@dataclass
class PackageUser:
    """A package that asks for the changed one."""

    name: str
    version: str
    asks_for: str = ""
    code: dict = field(default_factory=dict)
    was_read: bool = False


@dataclass
class Update:
    """One package that the change is to update."""

    package: str
    installed_before: list
    installed_after: list
    holes: list
    still_vulnerable: bool
    users: list


@dataclass
class Changes:
    updates: list
    new_holes: list
    other_packages: list
    other_files: list
    diff: str


def _text(folder, path):
    file = Path(folder) / path
    return file.read_bytes().decode("utf-8", "replace") if file.is_file() else ""


def _other_files(before, after, changed):
    """What an update of a package does not need to change."""
    other = []
    for path, is_plain_file in changed.items():
        name = path.rsplit("/", 1)[-1]
        if not is_plain_file or name not in LOCKFILES | MANIFESTS:
            other.append(path)
        elif name in MANIFESTS and not manifests.changes_only_versions(
            name, _text(before.folder, path), _text(after.folder, path)
        ):
            other.append(f"{path} (more than versions)")
    return sorted(other)


def _diff(before, after, changed):
    lines = []
    for path in sorted(changed):
        if NEVER_SENT.search(path.rsplit("/", 1)[-1]):
            lines.append(f"{path} changed; its content is not shown because such files hold secrets")
            continue
        lines += difflib.unified_diff(
            _text(before.folder, path).splitlines(), _text(after.folder, path).splitlines(),
            f"before/{path}", f"after/{path}", lineterm="",
        )
    return "\n".join(lines)


def _versions(packages, path):
    versions = {}
    for each in packages:
        if each["path"] == path:
            versions.setdefault(each["name"], set()).add(each["version"])
    return {name: sorted(found, key=version_key) for name, found in versions.items()}


def _holes(findings):
    return {(each["subject"], each["path"], advisory) for each in findings for advisory in each["evidence"]["advisories"]}


def _described_holes(trivy_report, package, path, most_letters):
    """What the published advisories say about the installed version."""
    return [
        {
            "advisory": each["VulnerabilityID"], "label": each.get("Severity", "").lower(),
            "title": each.get("Title", ""), "description": each.get("Description", "")[:most_letters],
        }
        for result in trivy_report.get("Results") or [] if result.get("Target") == path
        for each in result.get("Vulnerabilities") or [] if each["PkgName"] == package
    ][:MOST_HOLES_DESCRIBED]


def _users(trivy_report, package, path):
    if path.rsplit("/", 1)[-1] not in NODE_LOCKFILES:
        return []
    packages = [
        each for result in trivy_report.get("Results") or [] if result.get("Target") == path
        for each in result.get("Packages") or []
    ]
    changed = {each.get("ID") for each in packages if each.get("Name") == package}
    found = {
        (each["Name"], each["Version"]) for each in packages
        if each.get("Version") and changed & set(each.get("DependsOn") or [])
    }
    return [PackageUser(name, version) for name, version in sorted(found)]


def _read_users(updates):
    """The first of every package comes before the second of any."""
    in_turn = sorted(
        ((turn, position) for position, update in enumerate(updates) for turn in range(len(update.users)))
    )
    for turn, position in in_turn[:MOST_USERS_READ]:
        user = updates[position].users[turn]
        use = registry.use_of(user.name, user.version, updates[position].package)
        if use is not None:
            user.asks_for, user.code = use
            user.was_read = True


def between(before, after, changed, packages, path, cache, deadline):
    """`before` and `after` are source.Code; `packages` in lockfile `path` are the ones to be fixed."""
    old_report, _ = scanners.scan_packages(before.folder, cache, deadline)
    new_report, coverage = scanners.scan_packages(after.folder, cache, deadline)
    if coverage["note"]:
        raise AuditFailed(f"no advice from an old list of holes: {coverage['note']}")
    old_findings, old_packages = dependency_findings(old_report)
    new_findings, new_packages = dependency_findings(new_report)
    old_versions, new_versions = _versions(old_packages, path), _versions(new_packages, path)
    letters_per_hole = min(MOST_LETTERS_PER_HOLE, MOST_LETTERS_OF_ALL_HOLES // (MOST_HOLES_DESCRIBED * len(packages)))
    updates = [
        Update(
            package=package,
            installed_before=old_versions.get(package, []),
            installed_after=new_versions.get(package, []),
            holes=_described_holes(old_report, package, path, letters_per_hole),
            still_vulnerable=any(each["subject"] == package and each["path"] == path for each in new_findings),
            users=_users(new_report, package, path) or _users(old_report, package, path),
        )
        for package in packages
    ]
    _read_users(updates)
    return Changes(
        updates=updates,
        new_holes=sorted({f"{name}: {advisory}" for name, _, advisory in _holes(new_findings) - _holes(old_findings)}),
        other_packages=[
            f"{name}: {', '.join(old_versions.get(name, ['not there']))} to {', '.join(new_versions.get(name, ['removed']))}"
            for name in sorted({*old_versions, *new_versions} - set(packages))
            if old_versions.get(name) != new_versions.get(name)
        ],
        other_files=_other_files(before, after, changed),
        diff=_diff(before, after, changed),
    )
