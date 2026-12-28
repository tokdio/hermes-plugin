"""The plugin's settings in Hermes."""

import os
import re
from dataclasses import dataclass
from pathlib import Path

TOKEN_VARIABLE = "TOKDIO_KATA_TOKEN"
TOKEN_FILE = "kata-token"
GITHUB = "https://github.com"
FORGEJO_TOKEN_VARIABLE = "TOKDIO_FORGEJO_TOKEN"


class BadSettings(Exception):
    pass


def token_of(services):
    """TOKDIO_KATA_TOKEN wins; a file the plugin itself wrote is the fallback."""
    stored = os.environ.get(TOKEN_VARIABLE) or ""
    if not stored:
        try:
            stored = services.secrets.get(TOKEN_VARIABLE) or ""
        except (AttributeError, ValueError):
            stored = ""
    if stored:
        return str(stored)
    try:
        path = Path(services.data_dir) / TOKEN_FILE
        if path.is_file():
            return path.read_text().strip()
    except (AttributeError, OSError):
        pass
    return ""


def keep_token(services, token):
    """Keep the token in Hermes's secrets when it may, else in a 0600 file of ours. Never returns or shows it."""
    try:
        services.secrets.set(TOKEN_VARIABLE, token)
    except (AttributeError, OSError, TypeError, ValueError):
        folder = Path(services.data_dir)
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        target = folder / TOKEN_FILE
        temporary = folder / (TOKEN_FILE + ".new")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(descriptor, "w") as written:
                written.write(token)
            os.replace(temporary, target)
            target.chmod(0o600)
        except Exception:
            try:
                temporary.unlink()
            except OSError:
                pass
            raise
        return str(target)
    try:
        (Path(services.data_dir) / TOKEN_FILE).unlink(missing_ok=True)
    except (AttributeError, OSError):
        pass
    return "Hermes's secrets"


@dataclass
class Settings:
    repositories: dict  # name -> clone address
    kata_url: str = ""
    kata_token: str = ""
    ca_file: str = ""
    forgejo_url: str = ""
    forgejo_token: str = ""
    forgejo_ca_file: str = ""
    policy_repository: str = ""  # empty: no levels are read or sent
    policy_copy: str = ""
    connected_accounts: frozenset = frozenset()  # GitHub accounts, in small letters
    ask_public_registries: bool = False

    def address_of(self, repository):
        """The address to clone a repository from that Kata names, or None. Kata never gives one."""
        if repository in self.repositories:
            return self.repositories[repository]
        github_name = re.fullmatch(r"([A-Za-z0-9-]+)/(?!\.{1,2}$)[A-Za-z0-9._-]+", repository)
        if github_name and github_name[1].lower() in self.connected_accounts:
            return f"{GITHUB}/{repository}.git"
        return None

    @property
    def kata_is_set(self):
        return bool(self.kata_url and self.kata_token)


def load(services):
    repositories = {}
    for entry in services.settings.get("repositories", []) or []:
        name, address = (entry.get("name"), entry.get("clone")) if isinstance(entry, dict) else (None, None)
        if not name or not address or not re.fullmatch(r"[\w.-]+(/[\w.-]+)+", str(name)):
            raise BadSettings('each repository needs "name" (owner/repository) and "clone" (its address)')
        repositories[str(name)] = str(address)
    accounts = services.settings.get("connected_accounts", []) or []
    if not isinstance(accounts, list) or not all(re.fullmatch(r"[A-Za-z0-9-]+", str(name)) for name in accounts):
        raise BadSettings('connected_accounts is a list of GitHub account names, such as ["me"]')

    # Names of packages leave the machine only on a clear yes: "false" as a text is none.
    ask_public_registries = services.settings.get("ask_public_registries", False)
    if not isinstance(ask_public_registries, bool):
        raise BadSettings("ask_public_registries is true or false")

    def text(key):
        return str(services.settings.get(key, "") or "")

    for key in ("policy_repository", "policy_copy"):
        if text(key) and not re.fullmatch(r"[\w-][\w.-]*/[\w-][\w.-]*", text(key)):
            raise BadSettings(f'"{key}" is owner/name')
    return Settings(
        repositories=repositories,
        kata_url=text("kata_url"),
        kata_token=token_of(services),
        ca_file=os.path.expanduser(text("ca_file")),
        forgejo_url=text("forgejo_url").rstrip("/"),
        forgejo_token=services.secrets.get(FORGEJO_TOKEN_VARIABLE) or "",
        forgejo_ca_file=os.path.expanduser(text("forgejo_ca_file")),
        policy_repository=text("policy_repository"),
        policy_copy=text("policy_copy"),
        connected_accounts=frozenset(str(name).lower() for name in accounts),
        ask_public_registries=ask_public_registries,
    )
