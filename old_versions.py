"""Is what the app stands on getting too old? A release line without support, one thing at two lines, and
a deploy file without a version. The dates come from endoflife.date as one list of every product it knows,
so nobody there learns which of them the app uses."""

import datetime
import json
import re
from dataclasses import dataclass
from pathlib import Path

from . import public_packages, version_pins
from .checked import Checked
from .findings import finding
from .process import AuditFailed
from .running import RUNS_THE_APP

SUPPORT_ENDED, DISAGREE, NO_NUMBER = "versions/support-ended", "versions/disagree", "versions/no-number"
EVERY_PRODUCT = "https://endoflife.date/api/v1/products/full"
SOON_DAYS = 180
# The first release of a line is rarely the one to take.
SETTLED_AFTER_DAYS = 30
MOST_PINS = 5_000
NOTE = "Only well-known runtimes, databases, images and frameworks are looked at"
_ONLY_NUMBERS = re.compile(r"\d+(\.\d+)*")
_MOMENT = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")
# These folders hold the settings of the app in the folder above.
_BELONGS_TO_THE_FOLDER_ABOVE = ("config", "docker", ".devcontainer")


@dataclass(frozen=True)
class Release:
    line: str
    since: datetime.date
    ends: datetime.date | None
    has_ended: bool
    is_long_term: bool

    @property
    def order(self):
        return tuple(map(int, self.line.split(".")))

    def lasts(self, today):
        return not self.has_ended and (self.ends is None or (self.ends - today).days > SOON_DAYS)


def _day(text):
    return datetime.date.fromisoformat(text) if text else None


def releases_of_every_product(today):
    """({product: its releases, oldest first}, the moment the list was made)."""
    answer = public_packages.ask(EVERY_PRODUCT)
    if answer is None:
        raise public_packages.NoAnswer
    try:
        content = json.loads(answer[1])
        made = _MOMENT.match(content["generated_at"])[0] + "Z"
        return {product["name"]: _releases(product, today) for product in content["result"]}, made
    except (ValueError, KeyError, TypeError, AttributeError):
        raise public_packages.NoAnswer from None


def _releases(product, today):
    releases = []
    for each in product["releases"]:
        if _ONLY_NUMBERS.fullmatch(each["name"]) and each["releaseDate"]:
            ends = _day(each["eolFrom"])
            has_ended = ends <= today if ends else each["isEol"] is True
            releases.append(Release(each["name"], _day(each["releaseDate"]), ends, has_ended, each["isLts"] is True))
    return sorted(releases, key=lambda release: release.order)


@dataclass(frozen=True)
class Support:
    """How long a release line is looked after, and the lines on the way to one that lasts."""

    release: Release
    way: tuple  # of lines; empty when no newer line lasts longer


def support_of(pin, releases, today):
    """None when the list does not know the line. A line newer than the whole list counts as looked after."""
    same = [each for each in releases if f"{each.line}.".startswith(f"{pin.line}.")]
    if not same:
        is_newer = releases and tuple(map(int, pin.line.split("."))) > releases[-1].order
        return Support(Release(pin.line, today, None, False, False), ()) if is_newer else None
    # "8" stands for 8.0 and 8.4, and only when both have ended has it.
    release = max(same, key=lambda each: (not each.has_ended, each.ends or datetime.date.max))
    newer = [each for each in releases if each.order > same[-1].order and (each.is_long_term or not pin.product.only_long_term)]
    way = []
    for each in newer:
        way.append(each.line)
        if each.lasts(today) and (today - each.since).days >= SETTLED_AFTER_DAYS:
            return Support(release, tuple(way[-1:] if pin.product.may_skip_lines else way))
    return Support(release, ())


def look(code, deadline, trivy_report, today=None):
    today = today or datetime.datetime.now(datetime.UTC).date()
    not_read = []
    pins, read = version_pins.in_files(Path(code.folder), not_read, deadline)
    of_frameworks, lockfiles = version_pins.of_frameworks(trivy_report)
    if not pins and not of_frameworks:
        return Checked(result="nothing-to-scan", note="no file names a version that is known here", not_read=not_read)
    if len(pins) + len(of_frameworks) > MOST_PINS:
        raise AuditFailed("too many versions are named to list them all")
    deadline.limit(1)
    try:
        releases, made = releases_of_every_product(today)
    except public_packages.NoAnswer:
        return Checked(result="not-run", note="endoflife.date did not answer, so nobody can say which versions are too old", not_read=not_read)

    support = {}
    for pin in [*pins, *of_frameworks]:
        known = pin.line and support_of(pin, releases.get(pin.product.name, []), today)
        if known:
            support[pin] = known
        else:
            not_read.append(pin.path)
    with_a_hole = {
        (result.get("Target", "")[:1000], each["PkgName"])
        for result in trivy_report.get("Results") or [] for each in result.get("Vulnerabilities") or []
    }
    found = [
        _support_ended(pin, known, _workflow_that_stays_behind(pin, pins))
        for pin, known in support.items()
        # A hole in the same package is a finding already, and its repair comes first.
        if (known.release.has_ended or known.way and not known.release.lasts(today)) and (pin.path, pin.package) not in with_a_hole
    ]
    unclear = {pin.product for pin in pins if not pin.line}
    found += _disagreements(pins, support, unclear, today)
    found += [_no_number(pin) for pin in pins if pin.floats and RUNS_THE_APP.search(pin.path)]
    beside_an_unclear_one = {pin.path for pin in pins if pin.product in unclear}
    told_once = {}
    for each in found:
        told_once.setdefault(each["id"], each)
    return Checked(
        list(told_once.values()),
        {
            SUPPORT_ENDED: read + lockfiles,
            DISAGREE: [path for path in read if path not in beside_an_unclear_one],
            NO_NUMBER: [path for path in read if RUNS_THE_APP.search(path)],
        },
        sorted(set(not_read)), note=NOTE, data=made,
        pins=[{"name": name, "line": line, "path": path} for name, line, path in sorted(
            {(pin.product.name, pin.line, pin.path[:1000]) for pin in [*pins, *of_frameworks]}
        )],
    )


def _is_workflow(path):
    return version_pins.WORKFLOW.search(path) is not None


def _workflow_that_stays_behind(pin, pins):
    """The factory may not change a workflow, so what a workflow names too cannot move by its hand."""
    if _is_workflow(pin.path):
        return ""
    of_the_same = (each for each in pins if _is_workflow(each.path) and each.product == pin.product)
    return next((each.path for each in of_the_same if not each.line or _agree(each.line, pin.line)), "")


def _support_ended(pin, known, workflow):
    label, ends, way = pin.product.label, known.release.ends, known.way
    name = f"{label} {pin.line}"
    has_ended = known.release.has_ended
    when = f"on {ends}" if ends else "already"
    target = {}
    if pin.product.holds_data:
        what_to_do = (
            f"This one holds your data, and a newer {label} may not open it. Do not just change the number. Make a backup, restore it "
            "into an empty database as a test, and only then move" + (f" from {pin.line} to {' to '.join(way)}, one step at a time." if way else ".")
        )
    elif not way:
        what_to_do = "No newer release line is known that lasts. Ask your coding agent what others use instead."
    elif len(way) > 1:
        what_to_do = (
            f"The way is longer than one step: from {pin.line} to {' to '.join(way)}. Ask your coding agent to go one step at a time, and "
            "to run the app and its checks after each."
        )
    elif workflow:
        what_to_do = (
            f"Move it to {way[0]}. {workflow[:200]} names it too and has to move in the same change, and the factory may not change that "
            "file. Ask your own coding agent to move both."
        )
    else:
        target = {"fixed": way[0]}
        what_to_do = f"Ask your coding agent to move it to {way[0]}, here and in every other file that names it, and to run the app and its checks."
    return finding(
        "code", SUPPORT_ENDED, f"{pin.product.name} {pin.line}", pin.path, pin.place, "medium" if has_ended else "low",
        f"Support for {name} {'ended' if has_ended else 'ends'} {when}", audit="upkeep", evidence=target, what_to_do=what_to_do,
        why="Its makers repair no more security holes in it after that day, also not the ones that become known later. The date is from endoflife.date.",
    )


def _folder(path):
    if _is_workflow(path):
        return []
    parts = path.split("/")[:-1]
    return parts[:-1] if parts and parts[-1] in _BELONGS_TO_THE_FOLDER_ABOVE else parts


def _are_about_one_app(pin, other):
    """Two apps side by side may differ, and nobody can tell which of the apps in folders a workflow is about."""
    one, two = sorted((_folder(pin.path), _folder(other.path)), key=len)
    if _is_workflow(pin.path):
        return not two
    return two[:len(one)] == one


def _agree(one, other):
    return f"{one}.".startswith(f"{other}.") or f"{other}.".startswith(f"{one}.")


def _nearest_to_what_runs(pin):
    """What people use comes first, what only builds or checks it last."""
    if RUNS_THE_APP.search(pin.path):
        rank = 0
    elif version_pins.CONTAINER_FILE.search(pin.path):
        rank = 1
    else:
        rank = 3 if _is_workflow(pin.path) else 2
    return rank, pin.path, -pin.place  # The last image of a container file is the one that runs.


def _disagreements(pins, support, unclear, today):
    found, measures = [], []
    for pin in sorted((each for each in pins if each.line), key=_nearest_to_what_runs):
        to_compare = [each for each in measures if each.product == pin.product and _are_about_one_app(pin, each)]
        if not to_compare:
            if not _is_workflow(pin.path):
                measures.append(pin)
        elif not any(_agree(pin.line, each.line) for each in to_compare):
            measure = to_compare[0]
            lasts = measure in support and support[measure].release.lasts(today)
            is_clear = len({each.line for each in to_compare}) == 1 and pin.product not in unclear
            found.append(_disagreement(pin, measure, lasts, is_clear))
    return found


def _disagreement(pin, measure, lasts, is_clear):
    label, target = pin.product.label, {}
    if pin.product.holds_data:
        what_to_do = (
            f"Find out which {label} your real data is on. Then write that release line in the other files, so that you try the app on what "
            "your customers use. Do not change the one that holds real data without a backup that you restored once as a test."
        )
    elif not lasts:
        what_to_do = f"{measure.path[:200]} is nearer to what runs, but the support of its line ends. Repair that first, then name the same line here."
    else:
        target = {"fixed": measure.line} if is_clear else {}
        what_to_do = f"Ask your coding agent to name {label} {measure.line} here too, and to run the app and its checks. {measure.path[:200]} is nearer to what runs."
    return finding(
        "code", DISAGREE, f"{pin.product.name}, here and in {measure.path}", pin.path, pin.place, "low",
        f"{label} is {pin.line} here and {measure.line} elsewhere", audit="upkeep", what_to_do=what_to_do,
        evidence=target,
        why=f"{measure.path[:200]} names {label} {measure.line}. What works on one release line may break on the other, so a check on one says little about the other.",
    )


def _no_number(pin):
    label = pin.product.label
    return finding(
        "code", NO_NUMBER, pin.product.name, pin.path, pin.place, "medium", f"The file that runs your app names no version of {label}",
        audit="upkeep",
        why="The next start may bring a new release that nobody tried." + (" A newer one may not open your data." if pin.product.holds_data else ""),
        what_to_do=f"Look on your server which version of {label} runs now, and have your coding agent write that number into this file. "
                   "Do not write a newer one in the same step.",
    )
