"""Does a package forbid closed use? Read from the names of the licences in the report that Trivy already made.

Trivy 0.77.0 takes them from `package-lock.json` and `composer.lock`, tried on 28 December 2026. The lockfiles of
pnpm, yarn, bun, Ruby, Python and Rust hold none, so they are named as not read."""

import json
import re
from pathlib import Path

from . import codetext, lockfiles
from .checked import Checked
from .findings import finding

CLOSED_USE_LICENCE = "packages/closed-use-licence"
_FORBIDS_CLOSED_USE = re.compile(r"(?<![a-z])(A?GPL|SSPL|CC-BY-NC|PolyForm-Noncommercial)(?!.*exception)", re.IGNORECASE)
_CHOICE = re.compile(r"\s+OR\s+|[/,]", re.IGNORECASE)
_OPEN_ITSELF = re.compile(r"\s*GNU\s+(AFFERO\s+)?GENERAL\s+PUBLIC\s+LICENSE", re.IGNORECASE)
_LICENCE_FILE = re.compile(r"(LICEN[CS]E|COPYING)(\.(md|txt))?", re.IGNORECASE)
_PACKAGE_LISTS = ("package.json", "composer.json")


def look(trivy_report, code, deadline):
    not_read = [*lockfiles.without_versions(code.folder, deadline), *lockfiles.of_a_kind_not_read(code.folder, deadline)]
    own_names, open_folders = _own_packages(code.folder, not_read, deadline)
    found, read, without_licence = [], [], 0
    for lockfile in trivy_report.get("Results") or []:
        path, packages = lockfile["Target"], lockfile.get("Packages") or []
        silent = sum(not package.get("Licenses") for package in packages)
        if silent == len(packages):
            not_read += [path] if packages else []
            continue
        read.append(path)
        without_licence += silent
        if not open_folders.isdisjoint(Path(path).parents):
            continue
        closed = {}
        for package in packages:
            if not package.get("Dev") and package["Name"] not in own_names and _forbids_closed_use(package.get("Licenses")):
                closed.setdefault(package["Name"], package)
        found += [_closed_use_licence(path, package) for package in closed.values()]
    checked = Checked(found, {CLOSED_USE_LICENCE: read}, sorted(set(not_read)), version=trivy_report.get("Trivy", {}).get("Version", ""))
    notes = []
    if without_licence:
        notes.append(f"{without_licence} packages name no licence")
    if not_read:
        notes.append("Nobody could read the licences of the packages in these lists")
    checked.note = ". ".join(notes)
    if not read:
        checked.result = "not-run" if not_read else "nothing-to-scan"
        checked.note = checked.note or "no list of packages was found"
    return checked


def _forbids_closed_use(licences):
    """Each entry is one choice, and an entry can hold choices of its own: `MIT OR GPL-3.0`."""
    choices = [choice for licence in licences or [] for choice in _CHOICE.split(licence)]
    return bool(choices) and all(map(_FORBIDS_CLOSED_USE.search, choices))


def _own_packages(folder, not_read, deadline):
    """The names of the repository's own packages, and the folders whose code is under the GPL or AGPL itself."""
    names, open_folders = set(), set()

    def is_wanted(path):
        name = path.rsplit("/", 1)[-1]
        return name in _PACKAGE_LISTS or _LICENCE_FILE.fullmatch(name) is not None

    for path, text in codetext.texts(codetext.own_files(folder, is_wanted), not_read, deadline):
        if Path(path).name not in _PACKAGE_LISTS:
            is_open = _OPEN_ITSELF.match(text) is not None
        else:
            try:
                content = json.loads(text)
            except codetext.UNREADABLE:
                continue
            if not isinstance(content, dict):
                continue
            names.add(str(content.get("name")))
            own = content.get("license")
            is_open = _forbids_closed_use([each for each in (own if isinstance(own, list) else [own]) if isinstance(each, str)])
        if is_open:
            open_folders.add(Path(path).parent)
    return names, open_folders


def _closed_use_licence(path, package):
    line = (package.get("Locations") or [{}])[0].get("StartLine", 0)
    licence = " or ".join(package["Licenses"])[:100]
    return finding(
        "code", CLOSED_USE_LICENCE, package["Name"], path, line, "medium",
        f"A package may forbid you to keep your code closed: {package['Name']}",
        why=f"Its licence is {licence}. Licences of this kind can ask you to publish your own code, or do not allow business use. A "
            "buyer will ask about it. Kata read the name of the licence and gives no legal advice.",
        what_to_do="Ask your coding agent whether another package does the same under a free licence such as MIT, and use that. If your "
                   "code is open anyway, or you bought a licence, leave this finding with that reason.",
    )
