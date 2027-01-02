"""Is a package the app installs known to be malware? The names and versions come from OpenSSF's
public list of malicious packages (https://github.com/ossf/malicious-packages, Apache-2.0), as OSV
hands it out for download. The list is searched on this machine, so no name leaves it."""

import datetime
import email.utils
import json
import os
import re
import tempfile
import time
import urllib.request
import zipfile
from collections import defaultdict
from pathlib import Path

from . import codetext, public_packages
from .checked import Checked
from .findings import finding, version_key

MALICIOUS_PACKAGE = "packages/malicious"
LIST = "malicious-packages.tsv"
ADDRESS = "https://storage.googleapis.com/osv-vulnerabilities/{}/all.zip"
ECOSYSTEMS = ("npm", "PyPI")
# What Trivy calls the list it read a package in.
ECOSYSTEM_OF = {
    "npm": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm", "pip": "PyPI", "poetry": "PyPI", "uv": "PyPI", "pipenv": "PyPI",
}
PUBLIC_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com", "pypi.org", "files.pythonhosted.org"}
# npm puts an empty package of this kind where it took a harmful one away.
PLACEHOLDER_ENDING = "-security"
# Parts of Node.js, whose names npm holds with old empty packages. The list names every version of them.
HELD_NAMES = {"fs", "http"}
# What Trivy calls the repository's own packages.
ITS_OWN = {"root", "workspace"}
A_DAY = 24 * 60 * 60
DOWNLOAD_TIME_LIMIT_SECONDS = 300
MOST_DOWNLOADED_BYTES = 1_000_000_000
MOST_BYTES_PER_RECORD = 1_000_000
MOST_BYTES_OF_A_LOCKFILE = 30_000_000
_KEPT = re.compile(r"[^\s,]+")
NO_LIST = "the list of known malware could not be downloaded, so no package was compared with it"
NOT_UPDATED = "the list of known malware could not be updated; the copy from the data date was used"


def _normal_name(ecosystem, name):
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def refresh(cache, deadline, older_than=A_DAY):
    """Download the list when it is older than this. The one step of this check that has network, and
    it sees no code. Returns a note, empty when all is well."""
    cache = Path(cache)
    file = cache / LIST
    if file.is_file() and (time.time() - file.stat().st_mtime < older_than or not os.access(cache, os.W_OK)):
        return ""
    try:
        cache.mkdir(parents=True, exist_ok=True)
        versions, made = defaultdict(set), []
        with tempfile.TemporaryDirectory(dir=cache, prefix="downloading-") as scratch:
            for ecosystem in ECOSYSTEMS:
                packed = Path(scratch) / f"{ecosystem}.zip"
                made.append(_download(ADDRESS.format(ecosystem), packed, deadline))
                _read_records(packed, ecosystem, versions, deadline)
            if not versions:
                raise ValueError("the list is empty")
            written = Path(scratch) / LIST
            lines = [f"# {min(made)}", *(f"{ecosystem}\t{name}\t{_spec(each)}" for (ecosystem, name), each in sorted(versions.items()))]
            written.write_text("\n".join(lines) + "\n", encoding="utf-8")
            written.chmod(0o644)  # Kata's scanner reads it as another user.
            os.replace(written, file)
    except (OSError, ValueError, zipfile.BadZipFile):
        return NOT_UPDATED if file.is_file() else NO_LIST
    return ""


def _download(address, target, deadline):
    """The moment the file was made."""
    ends_at = time.monotonic() + deadline.limit(DOWNLOAD_TIME_LIMIT_SECONDS)
    request = urllib.request.Request(address, headers={"User-Agent": "package-check"})
    with urllib.request.urlopen(request, timeout=60) as answer, target.open("wb") as file:
        size = 0
        while chunk := answer.read(1 << 20):
            size += len(chunk)
            if size > MOST_DOWNLOADED_BYTES or time.monotonic() > ends_at:
                raise ValueError("the list is too large or too slow")
            file.write(chunk)
        changed = email.utils.parsedate_to_datetime(answer.headers["Last-Modified"])
    return changed.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_records(packed, ecosystem, versions, deadline):
    with zipfile.ZipFile(packed) as archive:
        for entry in archive.infolist():
            if not entry.filename.startswith("MAL-") or entry.file_size > MOST_BYTES_PER_RECORD:
                continue
            deadline.limit(1)
            try:
                record = json.loads(archive.read(entry))
                if record.get("withdrawn"):
                    continue
                for affected in record["affected"]:
                    name = affected["package"]["name"]
                    wanted = {*affected.get("versions", []), *map(_range, _ranges(affected))} - {""}
                    if affected["package"]["ecosystem"] == ecosystem and _KEPT.fullmatch(name):
                        versions[ecosystem, _normal_name(ecosystem, name)].update(each for each in wanted if _KEPT.fullmatch(each))
            except (*codetext.UNREADABLE, KeyError, TypeError, AttributeError):
                continue  # One record of another form does not take the others with it.


def _ranges(affected):
    """(from, to, whether `to` is in it) of each range."""
    for each in affected.get("ranges", []):
        low = None
        for event in each["events"]:
            if "introduced" in event:
                low = event["introduced"]
            elif low is not None:
                yield low, event.get("fixed") or event.get("last_affected", ""), "last_affected" in event
                low = None
        if low is not None:
            yield low, "", False


def _range(bounds):
    low, high, high_is_in = bounds
    if not high:
        return "*" if low == "0" else f"{low}.."
    return f"{low}..{'=' if high_is_in else '<'}{high}"


def _spec(versions):
    return "*" if "*" in versions else ",".join(sorted(versions))


def _is_listed(version, spec):
    if spec == "*":
        return True
    for each in spec.split(","):
        low, is_a_range, high = each.partition("..")
        if not is_a_range:
            if each == version:
                return True
        elif version_key(version) >= version_key(low) and (
            not high or version_key(version) < version_key(high[1:]) or high[0] == "=" and version_key(version) == version_key(high[1:])
        ):
            return True
    return False


def _listed(file, wanted):
    """(the date of the list, {(ecosystem, name): versions}) for these names."""
    found = {}
    with file.open(encoding="utf-8") as lines:
        date = next(lines).removeprefix("#").strip()
        for line in lines:
            ecosystem, name, spec = line.rstrip("\n").split("\t")
            if (ecosystem, name) in wanted:
                found[ecosystem, name] = spec
    return date, found


def _lockfile(folder, path):
    """The text of the list that names the package, and nothing from outside the copy of the code."""
    file = Path(folder) / path
    if file.is_symlink() or not file.is_file() or file.stat().st_size > MOST_BYTES_OF_A_LOCKFILE:
        return ""
    return file.read_bytes().decode("utf-8", "replace")


def _is_public(address):
    return address.split("://", 1)[-1].split("/", 1)[0] in PUBLIC_HOSTS and address.startswith("https://")


def _comes_from_elsewhere(path, text, name, version):
    """Only when the list itself says so: a package of the repository, of git, of a folder or of a
    registry of one's own is not the public one of the same name."""
    file_name = path.rsplit("/", 1)[-1]
    try:
        if file_name in ("package-lock.json", "npm-shrinkwrap.json"):
            entries = [
                entry for place, entry in json.loads(text).get("packages", {}).items()
                if place.rpartition("node_modules/")[2] == name and (entry.get("link") or entry.get("version") == version)
            ]
            return bool(entries) and all(
                entry.get("link") or entry.get("resolved") and not _is_public(entry["resolved"]) for entry in entries
            )
        if file_name in ("uv.lock", "poetry.lock"):
            sources = [
                package.get("source", {}) for package in codetext.toml_of_any_length(text).get("package", [])
                if _normal_name("PyPI", package.get("name", "")) == _normal_name("PyPI", name) and package.get("version") == version
            ]
            return bool(sources) and all(
                source and not _is_public(source.get("registry") or source.get("url") or "") for source in sources
            )
        if file_name == "requirements.txt":
            return public_packages.names_another_registry(text)
    except (*codetext.UNREADABLE, AttributeError, TypeError):
        return False
    if f"{name}@workspace:" in text:
        return True
    tarballs = re.findall(
        rf"""https?://[^\s"'#]*?/{re.escape(name)}/-/{re.escape(name.rpartition('/')[2])}-{re.escape(version)}\.tgz""", text
    )
    return bool(tarballs) and not any(map(_is_public, tarballs))


def look(code, deadline, trivy_report, cache, note=""):
    installed = [
        (ECOSYSTEM_OF[result["Type"]], result.get("Target", "")[:1000], package)
        for result in trivy_report.get("Results") or [] if result.get("Type") in ECOSYSTEM_OF
        for package in result.get("Packages") or []
        if package.get("Name") and package.get("Version") and package.get("Relationship") not in ITS_OWN
    ]
    if not installed:
        return Checked(result="nothing-to-scan", note="no list of npm or Python packages with versions")
    file = Path(cache) / LIST
    if not file.is_file():
        return Checked(result="not-run", note=note or NO_LIST)
    try:
        date, listed = _listed(file, {(ecosystem, _normal_name(ecosystem, each["Name"])) for ecosystem, _, each in installed})
    except (OSError, ValueError, StopIteration):
        return Checked(result="not-run", note="the list of known malware cannot be read, so no package was compared with it")
    found, elsewhere, texts = {}, set(), {}
    for ecosystem, path, package in installed:
        deadline.limit(1)
        name, version = package["Name"][:200], package["Version"][:80]
        spec = listed.get((ecosystem, _normal_name(ecosystem, name)))
        is_placeholder = version.endswith(PLACEHOLDER_ENDING) or ecosystem == "npm" and name in HELD_NAMES
        if spec is None or is_placeholder or not _is_listed(version, spec):
            continue
        if path not in texts:
            texts[path] = _lockfile(code.folder, path)
        if _comes_from_elsewhere(path, texts[path], name, version):
            elsewhere.add((name, version))
            continue
        line = (package.get("Locations") or [{}])[0].get("StartLine", 0)
        found[path, name, version] = _finding(name, version, path, line)
    if elsewhere:
        count = len(elsewhere)
        left = f"{count} package{'' if count == 1 else 's'} that {'does' if count == 1 else 'do'} not come from the public registry"
        note = ". ".join(filter(None, (note, f"{left} {'was' if count == 1 else 'were'} not compared with the list")))
    return Checked(list(found.values()), note=note, data=date)


def _finding(name, version, path, line):
    return finding(
        "code", MALICIOUS_PACKAGE, f"{name} {version}", path, line, "critical", f"{name} {version} is known malware",
        why="This version is on OpenSSF's public list of malicious packages: it did harm, such as stealing keys and "
            "passwords. Installing it can be enough for that to happen.",
        what_to_do="Take it out or move to a safe version, in the package list and the lockfile. Then replace every key, token "
                   "and password on each computer and build server that installed it: treat them as stolen. A new scan cannot "
                   "see that, so say here when both are done.",
        evidence={"installed": version},
    )
