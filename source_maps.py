"""Does my site hand out its own source code? The Next.js setting that publishes source maps.

Vite's `sourcemap` is not read. On real repositories it was wrong more than one time in five: the same
line stands in desktop apps, browser extensions, libraries, samples and server builds."""

import re

from . import codetext
from .checked import Checked
from .findings import finding

SOURCE_MAP = "browser/source-map"
_SETTINGS_FILE = re.compile(r"(^|/)next\.config\.[cm]?[jt]s$")
# Only a plain yes counts: whatever is computed may well be off for the published site.
_PUBLISHES = re.compile(r"""\bproductionBrowserSourceMaps["']?\s*+[:=]\s*+true\b(?!\s*+(&&|\|\||\?|=))""")
# Such a build sends the maps to an error service and takes them away again.
_TAKES_THE_MAPS_AWAY = re.compile(r"sentry|filesToDeleteAfterUpload", re.IGNORECASE)


def _is_settings_file(path):
    return _SETTINGS_FILE.search(path) is not None and not codetext.is_test(path)


def look(code, deadline):
    found, read, not_read = [], [], []
    for path, text in codetext.texts(codetext.own_files(code.folder, _is_settings_file), not_read, deadline):
        read.append(path)
        text = codetext.without_comments(text)
        setting = _PUBLISHES.search(text)
        if setting and not _TAKES_THE_MAPS_AWAY.search(text):
            found.append(_published(path, codetext.line_at(text, setting.start())))
    if not read and not not_read:
        return Checked(result="nothing-to-scan", note="no Next.js setting file was found")
    return Checked(found, {SOURCE_MAP: read}, not_read, note="Only Next.js settings are read, not those of Vite or other build tools")


def _published(path, line):
    return finding(
        "code", SOURCE_MAP, path, path, line, "low", "Your site hands out its own source code",
        why="This setting puts source maps beside the pages. With them every visitor can read your code as you wrote it, with "
            "its comments.",
        what_to_do="Ask your coding agent to switch source maps off for the published site. If your code is public anyway, leave "
                   "this finding with that reason.",
    )
