"""Does the build put an AI service's key into the page? The name looks like a server's, so only the
build's own settings and the file that reads the name show it together."""

import re

from . import codetext
from .findings import finding

_AI_SERVICES = "OPENAI|ANTHROPIC|CLAUDE|GEMINI|GROQ|MISTRAL|REPLICATE|ELEVENLABS|OPENROUTER"
# 'process.env.API_KEY': JSON.stringify(env.GEMINI_API_KEY)
_FILLED_FROM_AN_AI_KEY = re.compile(
    r"""(?<![\w$.])(?P<quote>["']?)(?P<name>[\w$]{1,80}(?:\.[\w$]{1,80}){0,4})(?P=quote)\s{0,9}:\s{0,9}(?:JSON\.stringify\(\s{0,9})?"""
    r"""(?:[\w$]{1,40}\.){1,3}(?P<setting>(?:[A-Z0-9]{1,30}_){0,4}(?:""" + _AI_SERVICES + r""")(?:_API)?_(?:KEY|TOKEN))\b"""
)
_BUILD_SETTINGS = re.compile(r"(^|/)vite\.config\.\w+$")
_NEVER_IN_THE_PAGE = re.compile(r"(^|/)(server|api|functions|backend|scripts)(/|\.\w+$)")


def _is_settings_file(path):
    return _BUILD_SETTINGS.search(path) is not None and not codetext.is_test(path)


def keys_put_into_the_page(folder, check, not_read, deadline):
    """(findings, the settings files read). The setting alone is no evidence: most apps that have it never use the key."""
    found, settings_files, filled = [], [], []
    for path, text in codetext.texts(codetext.own_files(folder, _is_settings_file), not_read, deadline):
        settings_files.append(path)
        code = codetext.without_comments(text)
        if "define" in code:
            filled += [(path, codetext.line_at(code, each.start()), each["name"], each["setting"])
                       for each in _FILLED_FROM_AN_AI_KEY.finditer(code)]
    if not filled:
        return [], settings_files
    pages = [(path, codetext.without_comments(text)) for path, text in codetext.written_texts(folder, not_read, deadline)
             if not _NEVER_IN_THE_PAGE.search(path) and not _is_settings_file(path)]
    told = set()
    for path, line, name, setting in filled:
        app_folder = path.rpartition("/")[0]
        reads_the_name = re.compile(rf"(?<![\w$.]){re.escape(name)}(?![\w$])")
        if (path, setting) not in told and any(
            page.startswith(f"{app_folder}/" if app_folder else "") and reads_the_name.search(text) for page, text in pages
        ):
            told.add((path, setting))
            found.append(_key_in_the_page(check, setting, path, line))
    return found, settings_files


def _key_in_the_page(check, setting, path, line):
    return finding(
        "code", check, setting, path, line, "high", f"The build puts a secret key into the page: {setting}",
        why="This setting copies the key into the code that is sent to the browser, and the app uses it there. Every visitor can read "
            "it and use the AI service at your cost.",
        what_to_do="Make a new key and switch the old one off, because the old one may have been seen. Take this line out of the build "
                   "settings, and ask your coding agent to call the AI service from code that runs on your server.",
    )
