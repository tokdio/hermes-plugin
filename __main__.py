"""The audit without Hermes: python3 -I <this folder> audit <folder of an app>

For Claude Code, Codex or a plain terminal. It is the same audit with scanners only: no model, no
setting and no token is read, and nothing is sent anywhere.
"""

import sys

OLDEST_PYTHON = (3, 11)
NAME = "tokdio_plugin"


def _package():
    """This folder as a package, whatever it is called. Only it and Python itself are looked in."""
    import importlib.util
    from pathlib import Path

    here = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location(NAME, here / "__init__.py", submodule_search_locations=[str(here)])
    sys.modules[NAME] = module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)


class _NoHermes:
    """Stands where the commands expect Hermes: nothing is set."""

    def get_config(self, _key, default=None):
        return default


def _reports():
    from pathlib import Path

    folder = Path.home() / ".tokdio"
    folder.mkdir(mode=0o700, exist_ok=True)
    folder.chmod(0o700)
    return folder


def main(arguments):
    if sys.version_info < OLDEST_PYTHON:
        print(f"tokdio: this needs Python 3.11 or newer, and this is Python {sys.version.split()[0]}. "
              "Install it: brew install python")
        return 1
    if not sys.flags.isolated:
        print("tokdio: start it with python3 -I, so that no file of the audited app is taken for a part of Python.")
        return 1
    import argparse

    parser = argparse.ArgumentParser(prog="python3 -I <this folder>", description="Audit a folder with scanners only.")
    audit = parser.add_subparsers(dest="action", required=True).add_parser("audit", help="Audit a folder")
    audit.add_argument("target", help="The folder of the app")
    asked = parser.parse_args(arguments)
    asked.no_model = True
    _package()
    from tokdio_plugin import commands

    return commands.command(_NoHermes(), _reports, asked)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
