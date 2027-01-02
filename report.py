"""findings/1 as one readable page. Every value is escaped: the code wrote much of it."""

from base64 import b64encode
from datetime import UTC, datetime
from html import escape
from pathlib import Path

from .reading import READ_NONE, READ_ONLY_PART

SECTIONS = (
    ("fix-first", "Fix first"),
    ("hand-over", "Safe to hand to an agent"),
    (None, "Found"),
    ("leave", "Can be left"),
)
NEVER_PART_OF_THE_AUDIT = (
    "Only Python code can be searched for risky patterns. In every other language, flaws in the code come only "
    "from the model's reading, and a person has to confirm them.",
    "The model misses some questions about money. No question does not mean that your payments are safe.",
    "Only files were read: not what is set in the web console of GitHub, Supabase, Firebase or another service, "
    "and not whether a database change was ever applied.",
)
STEP_NAMES = {
    "gitleaks": "Secrets (gitleaks)", "trivy": "Packages (Trivy)", "reading": "Model reading",
    "history": "Secrets in the git history (gitleaks)", "pull-request-checks": "Checks of a change",
    "data-rules": "Who can reach the data",
    "browser-names": "Secrets under a name for the browser", "copies": "Copied code (jscpd)", "file-size": "Very large files",
    "settings": "Settings nobody wrote down", "running": "Whether the app can be rebuilt, watched, restored and moved, and a person deleted",
    "payments": "Whether Stripe's messages are checked", "registries": "Whether the packages exist",
    "server-settings": "Docker, Kubernetes and Terraform settings (Trivy)",
    "workflow-safety": "GitHub workflows that can be misused (zizmor)", "python-code": "Risky Python code (bandit)",
    "written-tests": "Tests that check nothing (oxlint for JavaScript)",
    "passwords": "Whether passwords are kept readable", "source-maps": "Whether the site hands out its source code",
    "licences": "Licences that forbid closed use (Trivy)",
    "versions": "Versions that are too old or do not agree (endoflife.date)",
    "malicious-packages": "Packages that are known malware (OpenSSF's list)",
}
MOST_NOT_READ_SHOWN = 10
LOOK = Path(__file__).parent / "look"  # Kata's own fonts and mark, inside the page: it loads nothing from anywhere.
# Colours, type and slips as in Kata's internal/web/assets/pages.css.
STYLE = """
:root { --page: #f5efe4; --slip: #fffbf4; --ink: #1c1814; --muted: #665a4d; --line: #dfd5c4; --red: #a12b22;
        --sans: "Instrument Sans", system-ui, sans-serif; --serif: "Instrument Serif", Georgia, serif;
        --lifted: 0 0 0 1px rgb(74 52 28 / .09), 0 1px 2px rgb(74 52 28 / .05), 0 10px 28px -10px rgb(74 52 28 / .14);
        color-scheme: light; }
*, ::before { box-sizing: border-box; }
body { margin: 0 auto; padding: 0 clamp(1.25rem, 4vw, 3rem) 4rem; max-width: 76rem; background: var(--page);
       color: var(--ink); font: 1rem/1.5 var(--sans); -webkit-font-smoothing: antialiased; overflow-wrap: anywhere; }
h1, h2, h3, p, ul { margin: 0; }
h1, h2, .brand { font-family: var(--serif); font-weight: 400; letter-spacing: -.01em; line-height: 1.15; text-wrap: balance; }
h1 { font-size: 2.5rem; } h2 { font-size: 1.5rem; }
h3 { font-size: 1.125rem; font-weight: 500; line-height: 1.4; text-wrap: balance; }
p, li { max-width: 65ch; text-wrap: pretty; } b { font-weight: 600; }
code { font: .9em ui-monospace, "SF Mono", Menlo, Consolas, monospace; }
.brand { display: flex; align-items: center; gap: .625rem; padding-block: 1.25rem; font-size: 1.375rem; }
.brand svg { width: 1.75rem; height: 1.75rem; border-radius: .375rem; }
.meta { color: var(--muted); font-size: .875rem; word-spacing: .15em; font-variant-numeric: tabular-nums; }
.count { margin-left: .25rem; color: var(--muted); font: .875rem var(--sans); letter-spacing: 0; font-variant-numeric: tabular-nums; }
.top { padding-block: 1.25rem 2.5rem; } .top p { margin-top: .75rem; }
.audit { display: grid; gap: 3rem 4rem; }
.gaps ul, .ran ul { display: grid; gap: .5rem; margin-top: 1rem; padding-left: 1.125rem; font-size: .9375rem; }
.gaps h2 { display: flex; align-items: center; gap: .625rem; } .mark { flex: none; width: 1.125rem; height: 1.125rem; color: var(--red); }
.found { display: grid; gap: 1rem; min-width: 0; max-width: 45rem; } .found h2:not(:first-child) { margin-top: 2rem; }
article { padding: 1.5rem 1.75rem; border-radius: .75rem; background: var(--slip); box-shadow: var(--lifted); break-inside: avoid; }
article p { max-width: none; } article .meta { margin-top: .25rem; } article h3 + .meta + p { margin-top: .875rem; } article p + p { margin-top: .5rem; }
.severity { display: inline-block; font-weight: 600; } .severity::first-letter { text-transform: uppercase; }
.critical, .high { color: var(--red); }
.to-do { padding-top: .875rem; border-top: 1px solid var(--line); } article p + .to-do { margin-top: .875rem; }
.to-do b { display: block; color: var(--muted); font-size: .875rem; font-weight: 400; }
.ran { display: grid; gap: 2.5rem 4rem; margin-top: 3.5rem; padding-top: 2.5rem; border-top: 1px solid var(--line); color: var(--muted); }
.ran h2 { color: var(--ink); } .ran ul { font-size: .875rem; }
@media (min-width: 64rem) {
  .audit { grid-template-columns: minmax(0, 1fr) 21rem; align-items: start; } .gaps { grid-column: 2; }
  .found { grid-column: 1; grid-row: 1; } .ran { grid-template-columns: minmax(0, 1fr) 21rem; }
}
@media (max-width: 40rem) { h1 { font-size: 2rem; } article { padding: 1.25rem; } }
"""
PROBLEM_MARK = (
    '<svg class="mark" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2.75 14 13.25H2ZM8 6.75v2.75M8 11.4v.1" '
    'fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>'
)
SEVERITIES = ("critical", "high", "medium", "low")


def _fonts():
    """The two fonts as part of the page."""
    faces = (("Instrument Serif", "instrument-serif.woff2", "400"), ("Instrument Sans", "instrument-sans.woff2", "400 700"))
    return "".join(
        f'@font-face {{ font-family: "{family}"; font-weight: {weight}; '
        f"src: url(data:font/woff2;base64,{b64encode((LOOK / file).read_bytes()).decode()}) format(\"woff2\"); }}"
        for family, file, weight in faces
    )


def _read_in_part(step):
    return step["step"] == "reading" and step["note"].startswith((READ_ONLY_PART, READ_NONE))


def _how_it_ended(step):
    return "not finished" if _read_in_part(step) else step["result"].replace("-", " ")


def not_run(document):
    """What this audit does not say, the steps of this run first."""
    gaps = []
    for step in document["coverage"]:
        name = STEP_NAMES[step["step"]]
        if step["result"] == "nothing-to-scan":
            missing = "found no list of packages, so there was none to check" if step["step"] == "trivy" else "found nothing to check"
            gaps.append(f"{name}: {missing}.")
        elif _read_in_part(step):
            gaps.append(f"{name}: {step['note']}. What it found is here.")
        elif step["result"] != "ran":
            gaps.append(f"{name}: {step['result'].replace('-', ' ')} ({step['note']}).")
        elif step["note"]:
            gaps.append(f"{name}: {step['note']}.")
        if unread := step.get("not_read", []):
            more = f" and {len(unread) - MOST_NOT_READ_SHOWN} more" if len(unread) > MOST_NOT_READ_SHOWN else ""
            why = f" ({step['note']})" if step["result"] == "nothing-to-scan" and step["note"] else ""
            gaps.append(f"{name}: not checked: {', '.join(unread[:MOST_NOT_READ_SHOWN])}{more}{why}.")
        if step["isolation"] == "none":
            gaps.append(f"{name}: ran without being cut off from the network.")
    if "registries" not in {step["step"] for step in document["coverage"]}:
        gaps.append(f"{STEP_NAMES['registries']}: not asked, because the names would leave your machine. "
                    "Switch on ask_public_registries to ask.")
    return gaps + list(NEVER_PART_OF_THE_AUDIT)


def _moment(written):
    """2026-12-27T18:35:42Z as 27 December 2026, 18:35 UTC."""
    moment = datetime.fromisoformat(written).astimezone(UTC)
    return f"{moment.day} {moment:%B %Y, %H:%M} UTC"


def _items(texts):
    return "<ul>" + "".join(f"<li>{escape(text)}</li>" for text in texts) + "</ul>"


def _finding(finding):
    evidence = finding["evidence"]
    place = f"{finding['path']}:{finding['line']}" if finding["line"] else finding["path"]
    source = "a scanner" if finding["found_by"] == "scanner" else "the model, not confirmed"
    severity = escape(finding["severity"])
    parts = [
        f"<article><h3>{escape(finding['title'])}</h3>"
        f'<p class="meta"><span class="severity {severity}">{severity}</span> · <code>{escape(place)}</code></p>'
    ]
    if finding["why"]:
        parts.append(f"<p>{escape(finding['why'])}</p>")
    if finding["kind"] == "dependency" and evidence.get("fixed"):
        parts.append(f"<p class='to-do'><b>What to do</b> Update {escape(finding['subject'])} to <code>{escape(evidence['fixed'])}</code>.</p>")
    elif finding["kind"] == "dependency":
        parts.append("<p>No fixed version is published yet.</p>")
    if finding.get("what_to_do"):
        parts.append(f"<p class='to-do'><b>What to do</b> {escape(finding['what_to_do'])}</p>")
    elif finding["kind"] == "secret":
        parts.append("<p class='to-do'><b>What to do</b> Replace the key or password first, then take it out of the file.</p>")
    if finding["list_reason"]:
        parts.append(f'<p class="meta">{escape(finding["list_reason"])}</p>')
    detail = ", ".join(evidence.get("advisories", []))
    parts.append(f'<p class="meta">Found by {source}. {escape(detail)}</p></article>')
    return "".join(parts)


def render(document):
    source, skipped = document["source"], document["skipped"]
    commit = f"commit {source['commit'][:12]}" if source["commit"] else "a folder without git"
    if source["dirty"]:
        commit += ", with changes not committed"
    count, packages = len(document["findings"]), len(document["packages"])
    of_each = [(sum(f["severity"] == severity for f in document["findings"]), severity) for severity in SEVERITIES]
    how_bad = ", ".join(f"{number} {severity}" for number, severity in of_each if number)
    found = []
    for key, heading in SECTIONS:
        group = [f for f in document["findings"] if f["list"] == key]
        if group:
            found.append(f'<h2>{heading} <span class="count">{len(group)}</span></h2>' + "".join(map(_finding, group)))
    if not count:
        found.append("<h2>Nothing found</h2><p>That does not mean the code is safe: read what did not run.</p>")
    left_out = [
        f"{skipped['links']} links and special files",
        f"{skipped['submodules']} submodules",
        f"{document['dropped']} model answers that pointed at nothing real",
    ]
    left_out += [f"Scanner settings not followed: {path}" for path in skipped["settings_not_followed"]]
    how_it_ran = [
        " ".join(filter(None, (STEP_NAMES[step["step"]], step["version"])))
        + f": {_how_it_ended(step)}, isolation {step['isolation']}"
        + (f", data of {step['data']}" if step["data"] else "")
        for step in document["coverage"]
    ]
    body = [
        f'<header class="brand">{(LOOK / "favicon.svg").read_text()}<span>Kata</span></header><main>',
        f'<div class="top"><h1>Audit of {escape(source["repo"])}</h1>',
        f"<p><b>{count} finding{'' if count == 1 else 's'}</b>{': ' + how_bad if how_bad else ''}, "
        f"in {packages} package{'' if packages == 1 else 's'} and the files.</p>",
        f'<p class="meta">{escape(commit)} · {escape(_moment(document["made"]["at"]))} · model: '
        f"{escape(document['made']['model'] or 'none')}</p></div>",
        f'<div class="audit"><section class="gaps"><h2>{PROBLEM_MARK}What did not run</h2>{_items(not_run(document))}</section>',
        f'<section class="found">{"".join(found)}</section></div>',
        f'<div class="ran"><section><h2>How it ran</h2>{_items(how_it_ran)}</section>',
        f"<section><h2>Left out</h2>{_items(left_out)}</section></div></main>",
    ]
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; font-src data:\">"
        f"<title>Audit of {escape(source['repo'])}</title><style>{_fonts()}{STYLE}</style></head>"
        f"<body>{''.join(body)}</body></html>\n"
    )
