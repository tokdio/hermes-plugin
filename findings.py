"""Turn what the scanners said into findings/1."""

import hashlib
import re

from .codetext import is_sample_place, is_test
from .scanners import AI_TOOL_RULES

SEVERITIES = ("critical", "high", "medium", "low", "unknown")


def finding_id(kind, check, path, subject):
    """Lasting: no line number and no content, so it survives edits elsewhere."""
    digest = hashlib.sha256("\n".join((kind, check, path, subject)).encode("utf-8", "surrogateescape"))
    return "f-" + digest.hexdigest()[:12]


def finding(kind, check, subject, path, line, severity, title, found_by="scanner", evidence=None, why="",
            what_to_do="", audit="security"):
    subject, path = subject[:300], path[:1000]
    made = {
        "id": finding_id(kind, check, path, subject), "audit": audit, "kind": kind,
        "check": check, "subject": subject, "severity": severity, "title": title[:120],
        "why": why[:600], "path": path, "line": line, "evidence": evidence or {},
        "list": None, "list_reason": "", "order": None, "found_by": found_by,
    }
    return {**made, "what_to_do": what_to_do[:600]} if what_to_do else made


def version_key(version):
    """Enough of an ordering for the versions package managers write."""
    parts = re.findall(r"\d+|[A-Za-z]+", version.split("+")[0].removeprefix("v"))
    key = [(1, int(part)) if part.isdigit() else (0, part.lower()) for part in parts]
    while key and key[-1] == (1, 0):
        key.pop()
    # The end of a version counts as 0: above "rc1", below ".1".
    return tuple(key) + ((0.5,),)


def _fix_for(installed, fixed_versions):
    """The version of one advisory to move to from `installed`, as Trivy writes it."""
    candidates = []
    for text in fixed_versions.split(","):
        number = re.search(r"\d[\w.\-+]*", text)
        if number:
            candidates.append((version_key(number.group()), number.group(), text.strip()))
    if not candidates:
        return None
    newer = [each for each in candidates if each[0] > version_key(installed)] or candidates
    # The nearest release line, and in it the highest bound ("~> 5.2.4, >= 5.2.4.3").
    nearest_line = min(newer)[1].split(".")[:2]
    best = max(each for each in newer if each[1].split(".")[:2] == nearest_line)
    return best[0], best[2]


def dependency_findings(trivy_report):
    """(findings, packages): one finding per package and lockfile."""
    findings, packages = [], []
    for result in trivy_report.get("Results") or []:
        path = result.get("Target", "")[:1000]
        lines = {}
        for package in result.get("Packages") or []:
            name, version = package.get("Name", "")[:300], package.get("Version", "")[:200]
            if not name:
                continue
            packages.append({"name": name, "version": version, "path": path})
            locations = package.get("Locations") or [{}]
            lines.setdefault((name, version), locations[0].get("StartLine", 0))
        advisories_of = {}
        for vulnerability in result.get("Vulnerabilities") or []:
            advisories_of.setdefault(vulnerability["PkgName"], []).append(vulnerability)
        for name, advisories in advisories_of.items():
            findings.append(_dependency_finding(name, path, advisories, lines))
    unique = {(each["name"], each["version"], each["path"]): each for each in packages}
    return findings, [unique[key] for key in sorted(unique)]


def _dependency_finding(name, path, advisories, lines):
    installed = sorted({each.get("InstalledVersion", "") for each in advisories}, key=version_key)
    fixes = [
        fix for each in advisories
        if (fix := _fix_for(each.get("InstalledVersion", ""), each.get("FixedVersion", "")))
    ]
    named = [each.get("Severity", "").lower() for each in advisories]
    severity = min((word if word in SEVERITIES else "unknown" for word in named), key=SEVERITIES.index)
    evidence = {
        "installed": ", ".join(installed)[:200],
        "advisories": sorted({each["VulnerabilityID"][:100] for each in advisories})[:200],
    }
    if fixes:
        evidence["fixed"] = max(fixes)[1][:400]
    line = next((lines[name, version] for version in installed if (name, version) in lines), 0)
    return finding(
        "dependency", "trivy/dependency", name, path, line, severity,
        f"{name} {', '.join(installed)} has known holes", evidence=evidence,
    )


# Keys that their maker publishes for anybody to develop with, by the SHA-256 of their exact text.
# Google's two for reCAPTCHA: https://developers.google.com/recaptcha/docs/faq
PUBLISHED_FOR_DEVELOPMENT = frozenset((
    "03b970ed8171d73b58bbc9a5c72e3e4eec28503b56b3bb400a0801857dd45614",
    "f5e95c9954635b65acab57e6d5ea663eb900f06dc8794a90358f5abb1c77d4e0",
))


def _is_published(value):
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest() in PUBLISHED_FOR_DEVELOPMENT


_WORDS_FOR = {"gcp-api-key": {
    "why": "A key of this form is often meant to be public, as for Maps or Firebase. It is dangerous when it also opens a service that "
           "costs money, such as Gemini.",
    "what_to_do": "Open this key in Google's console. Limit it to the services and the addresses it is for, and see that Gemini is not "
                  "among them. If it opens Gemini, make a new key for that, keep the new one on your server, and switch this one off. "
                  "Then say that this is done.",
}}


# gitleaks' rules that guess from what stands beside a value, and our own for AI tools' files, know no maker's
# form of key. Every other rule does, and what it finds is a real key wherever it stands.
GUESSING_RULES = {"generic-api-key", "curl-auth-header", "curl-auth-user", "jwt"}
IN_A_SAMPLE_PLACE = {
    "why": "It stands in a test or example file, so it is probably a sample; check that it was never a real key.",
    "what_to_do": "Check that it was never a real key. If it was, make a new one first, then take this one out of the file. "
                  "If it never was, leave this finding with that reason.",
}


def secret_findings(hits):
    """One finding per place; the subject counts the rule's hits in that file."""
    findings, seen = [], {}
    for hit in sorted(hits, key=lambda hit: (hit.path, hit.rule, hit.line)):
        seen[hit.path, hit.rule] = count = seen.get((hit.path, hit.rule), 0) + 1
        if _is_published(hit.value):  # Counted all the same, so that the others keep their number.
            continue
        is_sample = (hit.rule in GUESSING_RULES or hit.rule in AI_TOOL_RULES) and is_sample_place(hit.path)
        findings.append(finding(
            "secret", "gitleaks/secret", f"{hit.rule} #{count}", hit.path, hit.line, "low" if is_sample else "high",
            f"{'What looks like a secret' if is_sample else 'A secret'} is written in this file ({hit.rule})",
            **(IN_A_SAMPLE_PLACE if is_sample else _WORDS_FOR.get(hit.rule, {})),
        ))
    return findings


# In a long history most of what the guessing rules find are checksums, logs, examples and short-lived
# tokens, so there they count only in a file that is made to hold keys.
MADE_TO_HOLD_KEYS = re.compile(r"(^|/)\.env(?!.*(example|sample|template|dist|test))[^/]*$", re.IGNORECASE)
STANDS_FOR_A_KEY = re.compile(r"placeholder|example|x{6}", re.IGNORECASE)
BODY_OF_A_PRIVATE_KEY = re.compile(r"[A-Za-z0-9+/=]{40}")


def _is_worth_telling(hit):
    if STANDS_FOR_A_KEY.search(hit.value) or _is_published(hit.value):
        return False
    if hit.rule == "private-key" and not BODY_OF_A_PRIVATE_KEY.search(hit.value):
        return False
    if hit.rule in GUESSING_RULES:
        return MADE_TO_HOLD_KEYS.search(hit.path) is not None
    return not is_test(hit.path)


def history_findings(hits, hits_in_files):
    """One finding per key that is no longer in the files, at the commit that first held it.
    The subject names that commit and never anything computed from the key."""
    findings, in_files, counted, count_in_commit = [], {hit.value for hit in hits_in_files}, set(), {}
    for hit in hits:
        if hit.value in counted or not _is_worth_telling(hit):
            continue
        counted.add(hit.value)
        place = hit.rule, hit.commit, hit.path
        count_in_commit[place] = count = count_in_commit.get(place, 0) + 1
        if hit.value in in_files:  # Counted all the same, so that the others keep their number.
            continue
        findings.append(finding(
            "secret", "history/secret", f"{hit.rule} in commit {hit.commit[:12]} #{count}", hit.path, hit.line,
            "high", f"A key is still in the git history ({hit.rule})",
            why="It is not in the files now, but whoever has a full copy of this repository can read it in an older commit.",
            what_to_do="Make a new key where this one was issued, put it where the old one was used, then switch "
                       "the old one off. If it was switched off already or never was a real key, leave this "
                       "finding with that reason. A new commit does not take a key out of the history.",
        ))
    return findings


# The check itself puts what was changed most often first.
KEEPS_ITS_ORDER = "upkeep/copied-code"


def ordered(findings):
    """By the model's order first, then by severity and place."""
    def place(each):
        return (0,) if each["check"] == KEEPS_ITS_ORDER else (1, each["path"], each["line"])
    return sorted(findings, key=lambda each: (
        each["order"] is None, each["order"] or 0, SEVERITIES.index(each["severity"]), place(each),
    ))
