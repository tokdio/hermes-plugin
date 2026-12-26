"""Which package lists have no lockfile. Trivy says nothing about those."""

import json
import re
from pathlib import Path

from . import codetext

# Without one of these beside it or above it, nothing records what a package list installs.
# go.mod and requirements.txt are not here: Trivy reads them themselves.
LOCKFILES_OF = {
    "package.json": ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"),
    "Gemfile": ("Gemfile.lock",),
    "Pipfile": ("Pipfile.lock",),
    "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock", "requirements.txt"),
    "Cargo.toml": ("Cargo.lock",),
    "composer.json": ("composer.lock",),
}
ASKS_FOR_A_PACKAGE = {
    "Gemfile": re.compile(r"^[ \t]*gem\s", re.MULTILINE),
    "Pipfile": re.compile(r"^\[(dev-)?packages\][ \t\r]*\n\s*+[\w\"']", re.MULTILINE),
    "pyproject.toml": re.compile(
        r"^dependencies\s*=\s*\[\s*[^\]\s]|^\[tool\.poetry\.dependencies\][ \t\r]*\n\s*+(?!python\b.*\n\s*+(\[|\Z))\w", re.MULTILINE
    ),
    "Cargo.toml": re.compile(r"^\[(.+\.)?dependencies\][ \t\r]*\n\s*+[\w\"]", re.MULTILINE),
}
NOTE = "No lockfile stands beside these package lists, so nobody looked for holes in what they install"


def _asks_for_packages(name, text):
    if not name.endswith(".json"):
        return ASKS_FOR_A_PACKAGE[name].search(text) is not None
    try:
        content = json.loads(text)
    except codetext.UNREADABLE:
        return True
    wanted = ("dependencies", "devDependencies", "optionalDependencies", "require", "require-dev")
    return isinstance(content, dict) and any(content.get(key) for key in wanted)


def package_lists_without_one(folder, deadline):
    root, without = Path(folder), []

    def has_none(path, file):
        here_and_above = [root / parent for parent in Path(path).parents]
        return not any((place / name).is_file() for place in here_and_above for name in LOCKFILES_OF[file.name])

    lists = codetext.own_files(root, lambda path: path.rsplit("/", 1)[-1] in LOCKFILES_OF)
    for path, text in codetext.texts((each for each in lists if has_none(*each)), without, deadline):
        if _asks_for_packages(Path(path).name, text):
            without.append(path)
    return without
