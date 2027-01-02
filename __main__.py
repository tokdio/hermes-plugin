"""The audit without Hermes: python3 -I <this folder> audit <folder of an app>

For Claude Code, Codex or a plain terminal. It is the same audit with scanners only: no model, no
setting and no token is read, and nothing is sent anywhere.
"""

import os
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
    actions = parser.add_subparsers(dest="action", required=True)
    audit = actions.add_parser("audit", help="Audit a folder")
    audit.add_argument("target", help="The folder of the app")
    scan = actions.add_parser("scan-job", help=argparse.SUPPRESS)
    steps = scan.add_subparsers(dest="step", required=True)
    for name in ("fetch", "send"):
        step = steps.add_parser(name)
        step.add_argument("folder")
    scanning = steps.add_parser("scan")
    scanning.add_argument("folder")
    scanning.add_argument("--trivy-list", default="")
    listing = actions.add_parser("malicious-list", help=argparse.SUPPRESS)  # for Kata's scanner, which has no network
    listing.add_argument("folder")
    asked = parser.parse_args(arguments)
    _package()
    if asked.action == "malicious-list":
        return _malicious_list(asked.folder)
    if asked.action == "scan-job":
        return _scan_job(asked)
    from tokdio_plugin import commands

    return commands.audit_command(_services(), print, asked.target, no_model=True)


def _malicious_list(folder):
    from tokdio_plugin import malicious
    from tokdio_plugin.process import Deadline

    note = malicious.refresh(folder, Deadline(), older_than=0)
    if note:
        print(f"tokdio malicious-list: {note}")
    return 1 if note else 0


def _scan_job(asked):
    from tokdio_plugin import kata, scan_job
    from tokdio_plugin.process import Deadline

    if asked.step == "fetch":
        clients = _kata_clients()
        if not clients:
            return 1
        try:
            scan_job.fetch_job(asked.folder, clients, Deadline())
        except (kata.KataFailed, OSError) as failure:
            print(f"tokdio scan fetch: {failure}")
            return 1
        return 0
    if asked.step == "send":
        clients = _kata_clients()
        if not clients:
            return 1
        try:
            scan_job.send_result(asked.folder, clients)
        except (kata.KataFailed, OSError) as failure:
            print(f"tokdio scan send: {failure}")
            return 1
        return 0
    folder = scan_job.prepare_data_folder(asked.trivy_list)
    try:
        scan_job.scan_job(asked.folder, folder, Deadline())
    except OSError:
        return 1
    return 0


def _kata_clients():
    from tokdio_plugin.kata import Kata

    url = os.environ.get("TOKDIO_KATA_URL", "")
    tokens = os.environ.get("TOKDIO_KATA_TOKENS", "") or os.environ.get("TOKDIO_KATA_TOKEN", "")
    tokens = [token.strip() for token in tokens.split(",") if token.strip()]
    if not url or not tokens:
        print("tokdio scan: TOKDIO_KATA_URL and TOKDIO_KATA_TOKEN or TOKDIO_KATA_TOKENS must be set")
        return []
    ca_file = os.environ.get("TOKDIO_KATA_CA_FILE", "")
    return [Kata(url, token, ca_file) for token in tokens]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
