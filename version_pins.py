"""Which release line of a runtime, a database or an image each file names. Nothing here asks the network."""

import re
from dataclasses import dataclass

from . import codetext
from .server_settings import CONTAINER_FILE, FROM_LINE


@dataclass(frozen=True)
class Product:
    name: str  # at endoflife.date, and in the findings file
    label: str
    parts: int  # so many numbers of a version make a release line: 2 in Ruby 3.4.9
    holds_data: bool = False
    only_long_term: bool = False  # people move from one long-term line to the next
    may_skip_lines: bool = False  # what ran on an older line is meant to run on every newer one


@dataclass(frozen=True)
class Pin:
    product: Product
    line: str  # the release line, or empty when the file does not say it
    path: str
    place: int
    floats: bool = False  # an image without a version: each new start may bring another one
    package: str = ""


NODE = Product("nodejs", "Node.js", 1, only_long_term=True)
PYTHON, RUBY = Product("python", "Python", 2), Product("ruby", "Ruby", 2)
GO, PHP = Product("go", "Go", 2, may_skip_lines=True), Product("php", "PHP", 2)
POSTGRES = Product("postgresql", "PostgreSQL", 1, holds_data=True)
IMAGES = {
    "node": NODE, "python": PYTHON, "ruby": RUBY, "golang": GO, "php": PHP, "postgres": POSTGRES,
    "eclipse-temurin": Product("eclipse-temurin", "Java (Temurin)", 1, only_long_term=True),
    "mysql": Product("mysql", "MySQL", 2, holds_data=True),
    "mariadb": Product("mariadb", "MariaDB", 2, holds_data=True),
    "mongo": Product("mongodb", "MongoDB", 2, holds_data=True),
    "redis": Product("redis", "Redis", 2, holds_data=True),
    "valkey": Product("valkey", "Valkey", 2, holds_data=True),
    "nginx": Product("nginx", "nginx", 2, may_skip_lines=True),
    "ubuntu": Product("ubuntu", "Ubuntu", 2, only_long_term=True),
    "debian": Product("debian", "Debian", 1),
    "alpine": Product("alpine-linux", "Alpine Linux", 2),
}
TOOLS = {"node": NODE, "nodejs": NODE, "python": PYTHON, "ruby": RUBY, "go": GO, "golang": GO, "php": PHP, "postgres": POSTGRES}
VERSION_FILES = {".nvmrc": NODE, ".node-version": NODE, ".python-version": PYTHON, ".ruby-version": RUBY, ".go-version": GO}
_OF_NPM = {
    "next": Product("nextjs", "Next.js", 1), "nuxt": Product("nuxt", "Nuxt", 1), "@angular/core": Product("angular", "Angular", 1),
}
_OF_PYTHON = {"django": Product("django", "Django", 2)}
# By the kind of list, as Trivy names it: npm has packages called "rails" and "django" too.
FRAMEWORKS = {
    "npm": _OF_NPM, "yarn": _OF_NPM, "pnpm": _OF_NPM, "bun": _OF_NPM,
    "pip": _OF_PYTHON, "pipenv": _OF_PYTHON, "poetry": _OF_PYTHON, "uv": _OF_PYTHON,
    "bundler": {"rails": Product("rails", "Rails", 2)},
    "composer": {"laravel/framework": Product("laravel", "Laravel", 1)},
}
CODE_NAMES = {
    "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13",
    "focal": "20.04", "jammy": "22.04", "noble": "24.04", "resolute": "26.04",
}
WORKFLOW = re.compile(r"(^|/)\.(github|forgejo|gitea)/workflows/[^/]+\.ya?ml$")
_COMPOSE_OR_DEPLOY = re.compile(r"(^|/)((docker-)?compose[\w.-]*|deploy[\w.-]*|\.gitlab-ci)\.ya?ml$")
_MISE = ("mise.toml", ".mise.toml")
_VERSION = re.compile(r"(?:ruby-|python-|go|v)?(\d{1,9}(?:\.\d{1,9})*)")
# Docker's own images, under each name they have. Another maker's "node" may be anything.
_IMAGE = re.compile(r"(?:(?:docker\.io|public\.ecr\.aws/docker|mirror\.gcr\.io)/)?(?:library/)?([a-z0-9-]+)(?::([^/@\s]+))?(@sha256:\w+)?")
_IMAGE_SETTING = re.compile(r"\s*(?:-\s+)?(?:image|container):\s*[\"']?([^\s\"'#]+)")
_SETUP = re.compile(r"\s*(?:-\s+)?(node|python|ruby|go|php)-version:\s*([^\s#].*)")
_ARGUMENT = re.compile(r"\s*ARG\s+(\w+)=[\"']?([^\s\"']+)", re.IGNORECASE)
_VARIABLE = re.compile(r"\$(?:(\w+)|\{(\w+)(?::?-([^}]*))?\})")
_FILLED_IN_ELSEWHERE = re.compile(r"\$|<%|\{\{")


def line_of(product, version):
    version = CODE_NAMES.get(re.split(r"[-.]", version, maxsplit=1)[0], version)
    found = _VERSION.match(version)
    return ".".join(found[1].split(".")[:product.parts]) if found else ""


def _of_image(image, path, place):
    found = _IMAGE.fullmatch(image)
    product = found and IMAGES.get(found[1])
    if not product:
        return []
    tag, digest = found[2] or "", found[3]
    line = line_of(product, tag)
    floats = not line and not digest and not _FILLED_IN_ELSEWHERE.search(tag)
    return [Pin(product, line, path, place, floats)]


def _filled_in(text, values):
    return _VARIABLE.sub(lambda found: values.get(found[1] or found[2]) or found[3] or found[0], text)


def _in_a_container_file(path, text):
    pins, values, stages = [], {}, set()
    for place, line in enumerate(text.splitlines(), 1):
        if argument := _ARGUMENT.match(line):
            values.setdefault(*argument.groups())
        elif start := FROM_LINE.match(line):
            image, stage = _filled_in(start[1], values), start[2]
            if image.lower() not in stages:
                if "$" in image.split(":")[0]:
                    raise ValueError("the image is named elsewhere")
                pins += _of_image(image, path, place)
            if stage:
                stages.add(stage.lower())
    return pins


def _in_settings(path, text):
    pins = []
    for place, line in enumerate(text.splitlines(), 1):
        if image := _IMAGE_SETTING.match(line):
            pins += _of_image(_filled_in(image[1], {}), path, place)
        elif WORKFLOW.search(path) and (setup := _SETUP.match(line)):
            version = setup[2].strip().strip("\"'")
            if not version.startswith("."):  # The name of a file that is read by itself.
                pins.append(Pin(TOOLS[setup[1]], line_of(TOOLS[setup[1]], version), path, place))
    return pins


def _in_mise(path, text):
    pins = []
    for name, wanted in (codetext.toml(text).get("tools") or {}).items():
        if name in TOOLS:
            version = wanted.get("version") if isinstance(wanted, dict) else wanted
            # Several versions stand there on purpose.
            pins.append(Pin(TOOLS[name], line_of(TOOLS[name], version) if isinstance(version, str) else "", path, 0))
    return pins


def _in_tool_versions(path, text):
    pins = []
    for place, line in enumerate(text.splitlines(), 1):
        name, *versions = line.split("#")[0].split() or [""]
        if name in TOOLS:
            pins.append(Pin(TOOLS[name], line_of(TOOLS[name], versions[0]) if len(versions) == 1 else "", path, place))
    return pins


def _in_version_file(path, text):
    product, versions = VERSION_FILES[path.rsplit("/", 1)[-1]], text.split()
    return [Pin(product, line_of(product, versions[0]) if len(versions) == 1 else "", path, 1)]


def _reader_of(path):
    name = path.rsplit("/", 1)[-1]
    if name in VERSION_FILES:
        return _in_version_file
    if name in _MISE:
        return _in_mise
    if name == ".tool-versions":
        return _in_tool_versions
    if CONTAINER_FILE.search(path):
        return _in_a_container_file
    return _in_settings if WORKFLOW.search(path) or _COMPOSE_OR_DEPLOY.search(path) else None


def in_files(folder, not_read, deadline):
    """(pins, the paths that were read)."""
    pins, read = [], []
    files = codetext.own_files(folder, lambda path: _reader_of(path) is not None and not codetext.is_test(path))
    for path, text in codetext.texts(files, not_read, deadline):
        try:
            pins += _reader_of(path)(path, text)
            read.append(path)
        except (*codetext.UNREADABLE, AttributeError):
            not_read.append(path)
    return pins, read


def of_frameworks(trivy_report):
    """(pins, the lockfiles that were read) of the frameworks the app itself asks for."""
    pins, read = [], []
    for result in trivy_report.get("Results") or []:
        path, known = result.get("Target", "")[:1000], FRAMEWORKS.get(result.get("Type"))
        if not known or codetext.is_test(path):
            continue
        read.append(path)
        for package in result.get("Packages") or []:
            product = known.get(package.get("Name", "").lower())
            if product and package.get("Relationship") != "indirect":
                place = (package.get("Locations") or [{}])[0].get("StartLine", 0)
                pins.append(Pin(product, line_of(product, package.get("Version", "")), path, place, package=package["Name"]))
    return pins, read
