"""Whether a changed package list changes only versions. Anything else in it may run code."""

import json
import re

# Nothing that names an address, a folder, a packed file or another package, and no YAML sign.
PLAIN_VERSION = re.compile(r"(?!.*\.(?:tgz|tar|gz)\s*$)(?:\*|\$[\w-]+|[\^~<>=]*\s*v?\d[\w.^~<>=|*$ +-]*)")
DEPENDENCY_KEYS = {"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}
OVERRIDE_KEYS = {"overrides", "resolutions", "pnpm overrides"}
WORKSPACE_OVERRIDE = re.compile(r"""\s+(?:'[^']+'|"[^"]+"|[\w@./>-]+):\s+(['"]?)([^'"#]*)\1\s*(?:#.*)?""")
# The first group is the package's name.
LINE_WITH_A_VERSION = {
    "requirements.txt": re.compile(
        r"([\w.-]+(?:\[[\w,.-]+\])?)\s*==\s*[\w.+!-]+\s*(?:--hash=sha256:[0-9a-f]+\s*)*"
    ),
    "go.mod": re.compile(r"\s*(?:require\s+)?([\w./~-]+)\s+v[\w.+-]+\s*(?://.*)?"),
}


def _changed_versions_are_plain(old, new):
    if isinstance(new, dict):
        old = old if isinstance(old, dict) else {}
        return all(_changed_versions_are_plain(old.get(key), value) for key, value in new.items())
    return old == new or isinstance(new, str) and PLAIN_VERSION.fullmatch(new) is not None


def _package_json(before, after):
    try:
        old, new = json.loads(before or "{}"), json.loads(after or "{}")
        for manifest in (old, new):
            # pnpm's own settings also allow packages to run code; only its overrides are versions.
            manifest["pnpm overrides"] = (manifest.get("pnpm") or {}).pop("overrides", {})
    except (ValueError, AttributeError, TypeError, RecursionError):
        return False
    version_keys = DEPENDENCY_KEYS | OVERRIDE_KEYS
    return (
        all((old.get(key) or None) == (new.get(key) or None) for key in {*old, *new} - version_keys)
        and not any(set(new.get(key) or {}) - set(old.get(key) or {}) for key in DEPENDENCY_KEYS)
        and all(_changed_versions_are_plain(old.get(key), new.get(key, {})) for key in version_keys)
    )


def _split_overrides(text):
    """(the lines of the `overrides:` block, all other lines) of a pnpm-workspace.yaml."""
    inside, overrides, others = False, [], []
    for line in text.splitlines():
        if line.rstrip() == "overrides:":
            inside = True
        elif inside and (not line.strip() or line[0] in " #"):
            overrides.append(line)
        else:
            inside = False
            others.append(line)
    return overrides, others


def _pnpm_workspace(before, after):
    old_overrides, old_others = _split_overrides(before)
    new_overrides, new_others = _split_overrides(after)

    def is_plain(line):
        override = WORKSPACE_OVERRIDE.fullmatch(line)
        return not line.strip() or line.lstrip().startswith("#") or bool(override and PLAIN_VERSION.fullmatch(override[2]))

    return old_others == new_others and all(is_plain(line) for line in new_overrides if line not in old_overrides)


def _same_packages_line_by_line(line_with_a_version, before, after):
    """No line comes, goes or moves: an option or a block above it could change what it means."""
    old_lines, new_lines = (text.replace("\\\n", " ").splitlines() for text in (before, after))
    if len(old_lines) != len(new_lines):
        return False
    for old, new in zip(old_lines, new_lines, strict=True):
        if old != new:
            old_package, new_package = line_with_a_version.fullmatch(old), line_with_a_version.fullmatch(new)
            if not (old_package and new_package and old_package[1] == new_package[1]):
                return False
    return True


def changes_only_versions(name, before, after):
    if name == "package.json":
        return _package_json(before, after)
    if name == "pnpm-workspace.yaml":
        return _pnpm_workspace(before, after)
    if name in LINE_WITH_A_VERSION:
        return _same_packages_line_by_line(LINE_WITH_A_VERSION[name], before, after)
    return False
