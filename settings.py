"""The plugin's settings in Hermes."""

import os
import re
from dataclasses import dataclass

TOKEN_VARIABLE = "TOKDIO_KATA_TOKEN"
GITHUB = "https://github.com"
FORGEJO_TOKEN_VARIABLE = "TOKDIO_FORGEJO_TOKEN"


class BadSettings(Exception):
    pass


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


def _secret(name):
    try:
        from agent.secret_scope import get_secret  # Hermes's own route to secrets
    except ImportError:
        return ""
    return get_secret(name) or ""


def load(ctx):
    repositories = {}
    for entry in ctx.get_config("repositories", []) or []:
        name, address = (entry.get("name"), entry.get("clone")) if isinstance(entry, dict) else (None, None)
        if not name or not address or not re.fullmatch(r"[\w.-]+(/[\w.-]+)+", str(name)):
            raise BadSettings('each repository needs "name" (owner/repository) and "clone" (its address)')
        repositories[str(name)] = str(address)
    accounts = ctx.get_config("connected_accounts", []) or []
    if not isinstance(accounts, list) or not all(re.fullmatch(r"[A-Za-z0-9-]+", str(name)) for name in accounts):
        raise BadSettings('connected_accounts is a list of GitHub account names, such as ["me"]')

    # Names of packages leave the machine only on a clear yes: "false" as a text is none.
    ask_public_registries = ctx.get_config("ask_public_registries", False)
    if not isinstance(ask_public_registries, bool):
        raise BadSettings("ask_public_registries is true or false")

    def text(key):
        return str(ctx.get_config(key, "") or "")

    for key in ("policy_repository", "policy_copy"):
        if text(key) and not re.fullmatch(r"[\w-][\w.-]*/[\w-][\w.-]*", text(key)):
            raise BadSettings(f'"{key}" is owner/name')
    return Settings(
        repositories=repositories,
        kata_url=text("kata_url"),
        kata_token=_secret(TOKEN_VARIABLE),
        ca_file=os.path.expanduser(text("ca_file")),
        forgejo_url=text("forgejo_url").rstrip("/"),
        forgejo_token=_secret(FORGEJO_TOKEN_VARIABLE),
        forgejo_ca_file=os.path.expanduser(text("forgejo_ca_file")),
        policy_repository=text("policy_repository"),
        policy_copy=text("policy_copy"),
        connected_accounts=frozenset(str(name).lower() for name in accounts),
        ask_public_registries=ask_public_registries,
    )
