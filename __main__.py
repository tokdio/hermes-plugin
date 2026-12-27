"""The audit without Hermes: python3 -I <this folder> audit <folder of an app>

For Claude Code, Codex or a plain terminal. It is the same audit with scanners only: no model, no
setting and no token is read, and nothing is sent anywhere.
"""

import sys

OLDEST_PYTHON = (3, 11)
NAME = "tokdio_plugin"


def _package():
    """This folder as a package, whatever it is called. Only it and Python itself are looked in, and
    its __init__.py is not run: that one is for Hermes."""
    from pathlib import Path
    from types import ModuleType

    package = ModuleType(NAME)
    package.__path__ = [str(Path(__file__).resolve().parent)]
    sys.modules[NAME] = package


class _NothingSet:
    def get(self, _name, default=None):
        return default


def _services():
    """Stands where the commands expect Hermes's services: no setting, no secret and no model."""
    from pathlib import Path
    from types import SimpleNamespace

    folder = Path.home() / ".tokdio"
    folder.mkdir(mode=0o700, exist_ok=True)
    folder.chmod(0o700)
    return SimpleNamespace(
        settings=_NothingSet(), secrets=_NothingSet(), llm=None, redaction=SimpleNamespace(redact=str), data_dir=folder
    )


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
    _package()
    from tokdio_plugin import commands

    return commands.audit_command(_services(), print, asked.target, no_model=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
