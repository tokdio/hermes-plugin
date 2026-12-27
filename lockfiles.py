"""Which lists of packages nobody could look into. Trivy says nothing about those.

What Trivy 0.77.0 reads was tried with a sample of each kind on 27 December 2026."""

import json
import re
from fnmatch import fnmatchcase
from pathlib import Path

from . import codetext

_PYTHON = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "requirements.txt")
_GRADLE = ("gradle.lockfile",)
_DOTNET = ("packages.lock.json", "packages.config", "Directory.Packages.props")
# Without one of these beside it or above it, nothing records what a package list installs.
LOCKFILES_OF = {
    "package.json": ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"),
    "Gemfile": ("Gemfile.lock",),
    "Pipfile": ("Pipfile.lock",),
    "pyproject.toml": _PYTHON,
    "requirements.txt": (),
    "Cargo.toml": ("Cargo.lock",),
    "composer.json": ("composer.lock",),
    "pubspec.yaml": ("pubspec.lock",),
    "Podfile": ("Podfile.lock",),
    "Package.swift": ("Package.resolved",),
    "mix.exs": ("mix.lock",),
}
# Trivy reads none of these, only what stands behind them, when that is there.
KINDS_NOT_READ = {
    "build.gradle": _GRADLE, "build.gradle.kts": _GRADLE, "libs.versions.toml": _GRADLE,
    "*.csproj": _DOTNET, "*.fsproj": _DOTNET, "*.vbproj": _DOTNET,
    "setup.py": _PYTHON, "setup.cfg": _PYTHON, "requirements[-_.]*.txt": (),
    "*.gemspec": ("Gemfile.lock",),
    "bun.lockb": (), "deno.json": (), "deno.jsonc": (), "build.sbt": (), "deps.edn": (), "project.clj": (),
    "conanfile.txt": ("conan.lock",), "conanfile.py": ("conan.lock",), "vcpkg.json": (),
    "*.cabal": (), "*.rockspec": (), "cpanfile": (),
}
# Read by Trivy as they are.
ALWAYS_READ = ("go.mod", "pom.xml", "Package.resolved")
_GRADLE_ASKS = re.compile(r"^[ \t]*(\w*[iI]mplementation|api|\w*[cC]ompileOnly|\w*[rR]untimeOnly|compile|classpath|kapt|ksp)\b[ \t]*[(\"']", re.MULTILINE)
_DOTNET_ASKS = re.compile(r"<PackageReference\b")
_SETUP_ASKS = re.compile(r"\binstall_requires\s*=")
_DENO_ASKS = re.compile(r"[\"'](npm|jsr|https):")
ASKS_FOR_A_PACKAGE = {
    "Gemfile": re.compile(r"^[ \t]*gem\s", re.MULTILINE),
    "Pipfile": re.compile(r"^\[(dev-)?packages\][ \t\r]*\n\s*+[\w\"']", re.MULTILINE),
    "pyproject.toml": re.compile(
        r"^dependencies\s*=\s*\[\s*[^\]\s]|^\[tool\.poetry\.dependencies\][ \t\r]*\n\s*+(?!python\b.*\n\s*+(\[|\Z))\w", re.MULTILINE
    ),
    # Trivy lists only the lines that name one exact version, and leaves the others out in silence.
    "requirements.txt": re.compile(r"^[ \t]*+[A-Za-z0-9](?![^#\n=]*+===?[ \t]*+[^*\s;#=,]++[ \t]*+(;|#|\\|--|\r|$))", re.MULTILINE),
    "Cargo.toml": re.compile(r"^\[(.+\.)?dependencies\][ \t\r]*\n\s*+[\w\"]", re.MULTILINE),
    "pubspec.yaml": re.compile(r"^(dev_)?dependencies:[ \t\r]*\n[ \t]+\w", re.MULTILINE),
    "Podfile": re.compile(r"^[ \t]*pod\s", re.MULTILINE),
    "Package.swift": re.compile(r"\.package\s*\("),
    "mix.exs": re.compile(r"\{\s*:\w+\s*,"),
    "build.gradle": _GRADLE_ASKS, "build.gradle.kts": _GRADLE_ASKS,
    "*.csproj": _DOTNET_ASKS, "*.fsproj": _DOTNET_ASKS, "*.vbproj": _DOTNET_ASKS,
    "setup.py": _SETUP_ASKS, "setup.cfg": _SETUP_ASKS,
    "deno.json": _DENO_ASKS, "deno.jsonc": _DENO_ASKS,
}
# Languages whose packages can stand in a list that is not named above, or in none.
_OTHER_LANGUAGES = (
    ".c", ".cc", ".cpp", ".cxx", ".m", ".mm", ".pl", ".pm", ".r", ".jl", ".zig", ".erl", ".hs", ".lua", ".clj", ".nim", ".ml", ".sol", ".f90",
)
NO_VERSIONS = "No file records the exact versions that these package lists install, so nobody looked for holes in them"
KIND_NOT_READ = "Trivy cannot read every kind of package list named here"
NO_LIST_KNOWN = "no package list was found, but there is code in a language whose lists this audit does not know"


def _kind_of(name, kinds):
    return next((kind for kind in kinds if fnmatchcase(name, kind)), None)


def _asks_for_packages(kind, text):
    if kind in ASKS_FOR_A_PACKAGE:
        return ASKS_FOR_A_PACKAGE[kind].search(text) is not None
    if kind not in ("package.json", "composer.json"):
        return True
    try:
        content = json.loads(text)
    except codetext.UNREADABLE:
        return True
    wanted = ("dependencies", "devDependencies", "optionalDependencies", "require", "require-dev")
    return isinstance(content, dict) and any(content.get(key) for key in wanted)


def _nobody_read(folder, kinds, deadline):
    root, not_read = Path(folder), []

    def is_not_covered(path, file):
        here_and_above = [root / parent for parent in Path(path).parents]
        return not any((place / name).is_file() for place in here_and_above for name in kinds[_kind_of(file.name, kinds)])

    lists = codetext.own_files(root, lambda path: _kind_of(path.rsplit("/", 1)[-1], kinds) is not None)
    for path, text in codetext.texts((each for each in lists if is_not_covered(*each)), not_read, deadline):
        if _asks_for_packages(_kind_of(Path(path).name, kinds), text):
            not_read.append(path)
    return not_read


def without_versions(folder, deadline):
    return _nobody_read(folder, LOCKFILES_OF, deadline)


def of_a_kind_not_read(folder, deadline):
    return _nobody_read(folder, KINDS_NOT_READ, deadline)


def has_a_language_with_other_lists(folder):
    return next(iter(codetext.own_files(Path(folder), lambda path: path.lower().endswith(_OTHER_LANGUAGES))), None) is not None
