"""findings/1 as one readable page. Every value is escaped: the code wrote much of it."""

from html import escape

SECTIONS = (
    ("fix-first", "Fix first"),
    ("hand-over", "Safe to hand to an agent"),
    (None, "Found"),
    ("leave", "Can be left"),
)
NEVER_PART_OF_THE_AUDIT = (
    "Only Python code can be searched for risky patterns. In every other language, flaws in the code come only "
    "from the model's reading, and a person has to confirm them.",
    "Only files were read: not what is set in the web console of GitHub, Supabase, Firebase or another service, "
    "and not whether a database change was ever applied.",
)
STEP_NAMES = {
    "gitleaks": "Secrets (gitleaks)", "trivy": "Packages (Trivy)", "reading": "Model reading",
    "history": "Secrets in the git history (gitleaks)", "pull-request-checks": "Checks of a change",
    "data-rules": "Who can reach the data",
    "browser-names": "Secrets under a name for the browser", "copies": "Copied code (jscpd)", "file-size": "Very large files",
    "settings": "Settings nobody wrote down", "running": "Whether the app can be rebuilt, watched and restored",
    "payments": "Whether Stripe's messages are checked", "registries": "Whether the packages exist",
    "server-settings": "Docker, Kubernetes and Terraform settings (Trivy)",
    "workflow-safety": "GitHub workflows that can be misused (zizmor)", "python-code": "Risky Python code (bandit)",
}
MOST_NOT_READ_SHOWN = 10
STYLE = """
:root { color-scheme: light dark; --edge: #8886; --quiet: color-mix(in srgb, currentColor 70%, transparent); }
body { font: 16px/1.5 system-ui, sans-serif; margin: 0 auto; padding: 1.25rem; max-width: 46rem;
       overflow-wrap: anywhere; }
h1 { font-size: 1.5rem; margin: 0 0 .25rem; } h2 { font-size: 1.15rem; margin: 2rem 0 .5rem; }
h3 { font-size: 1rem; margin: 0; }
.quiet { color: var(--quiet); font-size: .9rem; }
.gaps { border: 2px solid #c2571a; border-radius: .5rem; padding: .25rem 1rem; }
.gaps h2 { margin-top: .5rem; } li { margin: .25rem 0; }
article { border-top: 1px solid var(--edge); padding: .75rem 0; }
.severity { font-size: .75rem; font-weight: 700; text-transform: uppercase; border: 1px solid;
            border-radius: .25rem; padding: 0 .3rem; margin-right: .4rem; white-space: nowrap; }
.critical, .high { color: #b3261e; }
@media (prefers-color-scheme: dark) { .critical, .high { color: #ff8a80; } }
p { margin: .25rem 0; } code { font-size: .9em; }
"""


def not_run(document):
    """What this audit does not say, the steps of this run first."""
    gaps = []
    for step in document["coverage"]:
        name = STEP_NAMES[step["step"]]
        if step["result"] == "nothing-to-scan":
            missing = "found no list of packages, so there was none to check" if step["step"] == "trivy" else "found nothing to check"
            gaps.append(f"{name}: {missing}.")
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


def _items(texts):
    return "<ul>" + "".join(f"<li>{escape(text)}</li>" for text in texts) + "</ul>"


def _finding(finding):
    evidence = finding["evidence"]
    place = f"{finding['path']}:{finding['line']}" if finding["line"] else finding["path"]
    parts = [
        f'<article><h3><span class="severity {escape(finding["severity"])}">'
        f'{escape(finding["severity"])}</span>{escape(finding["title"])}</h3>',
        f"<p><code>{escape(place)}</code></p>",
    ]
    if finding["why"]:
        parts.append(f"<p>{escape(finding['why'])}</p>")
    if evidence.get("fixed"):
        parts.append(f"<p>Update <b>{escape(finding['subject'])}</b> to <code>{escape(evidence['fixed'])}</code>.</p>")
    elif finding["kind"] == "dependency":
        parts.append("<p>No fixed version is published yet.</p>")
    if finding.get("what_to_do"):
        parts.append(f"<p><b>What to do:</b> {escape(finding['what_to_do'])}</p>")
    elif finding["kind"] == "secret":
        parts.append("<p>Replace the key or password first, then take it out of the file.</p>")
    if finding["list_reason"]:
        parts.append(f'<p class="quiet">{escape(finding["list_reason"])}</p>')
    source = "a scanner" if finding["found_by"] == "scanner" else "the model, not confirmed"
    detail = ", ".join(evidence.get("advisories", []))
    parts.append(f'<p class="quiet">Found by {source}. {escape(detail)}</p></article>')
    return "".join(parts)


def render(document):
    source, skipped = document["source"], document["skipped"]
    commit = f"commit {source['commit'][:12]}" if source["commit"] else "a folder without git"
    if source["dirty"]:
        commit += ", with changes not committed"
    count = len(document["findings"])
    body = [
        f"<h1>Audit of {escape(source['repo'])}</h1>",
        f'<p class="quiet">{escape(commit)} · {escape(document["made"]["at"])} · model: '
        f"{escape(document['made']['model'] or 'none')}</p>",
        f"<p><b>{count} finding{'' if count == 1 else 's'}</b> in {len(document['packages'])} packages "
        "and the files.</p>",
        f'<section class="gaps"><h2>What did not run</h2>{_items(not_run(document))}</section>',
    ]
    for key, heading in SECTIONS:
        group = [f for f in document["findings"] if f["list"] == key]
        if group:
            body.append(f"<h2>{heading} ({len(group)})</h2>" + "".join(map(_finding, group)))
    left_out = [
        f"{skipped['links']} links and special files",
        f"{skipped['submodules']} submodules",
        f"{document['dropped']} model answers that pointed at nothing real",
    ]
    left_out += [f"Scanner settings not followed: {path}" for path in skipped["settings_not_followed"]]
    body.append(f"<h2>Left out</h2>{_items(left_out)}<h2>How it ran</h2>" + _items(
        " ".join(filter(None, (STEP_NAMES[step["step"]], step["version"])))
        + f": {step['result'].replace('-', ' ')}, isolation {step['isolation']}"
        + (f", data of {step['data']}" if step["data"] else "")
        for step in document["coverage"]
    ))
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>Audit of {escape(source['repo'])}</title><style>{STYLE}</style></head>"
        f"<body><main>{''.join(body)}</main></body></html>\n"
    )
