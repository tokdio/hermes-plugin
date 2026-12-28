"""People can sign up: is there a way to delete one? Any sign of one keeps this silent, because a
wrong "nothing deletes" is worse than saying nothing.

Not seen: whether a deletion is complete, code in another repository, a provider's console, and
other ways to sign up."""

import re
from pathlib import PurePosixPath

from . import codetext
from .checked import Checked
from .findings import finding

NO_WAY_TO_DELETE_A_PERSON = "running/no-way-to-delete-a-person"
JAVASCRIPT_ENDINGS = frozenset((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro"))
_NOT_THE_APP = re.compile(r"(^|/)(scripts?|samples?|docs?)/", re.IGNORECASE)
_TRANSLATIONS = re.compile(r"(^|/)(locales?|i18n|lang|messages|translations)/.*\.json$", re.IGNORECASE)
_MOBILE = re.compile(r"""["'](expo|react-native|@capacitor/ios)["']""")
# Every pattern has a bound or never goes back, so that a file made to be slow ends soon.
_SIGNS_UP = re.compile(
    r"(?:auth\s{0,40}\??\.\s{0,40}(?:signUp|signInWithOAuth|signInWithOtp)|createUserWithEmailAndPassword|\.signUp\.email)\s{0,9}\("
)
_REMOVES = r"(?:delet(?:e|es|ed|ing|ion)|remov(?:e|es|ed|ing|al)|eras(?:e|es|ed|ing|ure)|anonymi[sz](?:e|es|ed|ing|ation))"
_PERSON = r"(?:account|user|profile|member|customer)"
_JOIN = r"[ _\-]{0,3}"
_WHOSE = rf"(?:(?:my|your|the|this|an?|own|current|all|their){_JOIN}){{0,3}}"
_OTHER_LANGUAGES = (
    rf"(?:eliminar|borrar|excluir|apagar|supprimer|elimina|cancella|verwijder){_JOIN}"
    rf"(?:(?:mi|tu|su|la|el|minha|sua|a|o|mon|le|il|mio|mijn|de){_JOIN}){{0,3}}"
    r"(?:cuenta|conta|compte|account|usuario|usuário|utilisateur|utente|perfil|profil)",
    rf"konto{_JOIN}l(?:ö|oe)sch",
    rf"l(?:ö|oe)sch\w{{0,4}}{_JOIN}(?:(?:mein|dein|das){_JOIN})?(?:konto|benutzer|nutzer)",
    r"(?:删除|注销)(?:账户|账号|帐号|帐户)",
)
_DELETES = re.compile("|".join((
    rf"{_REMOVES}{_JOIN}{_WHOSE}(?:{_PERSON}|data)",
    # "Close" counts only beside an account: an app closes its user menu all day.
    rf"clos(?:e|es|ed|ing|ure){_JOIN}{_WHOSE}account",
    rf"account{_JOIN}closure",
    # user.delete(), currentUser?.delete(), account_deletion, /account/delete
    rf"{_PERSON}s?(?:[?!]?\.|[ _\-/]){{0,3}}{_REMOVES}",
    rf"data{_JOIN}(?:deletion|removal|erasure)",
    r"(?:user|profile|account)s?\.(?:findByIdAndDelete|findOneAndDelete|destroy)",
    # A delete on the table of users or profiles, as SQL, Supabase and Drizzle write it.
    r"""delete\s{1,20}from\s{1,20}(?:["`]?(?:public|auth)["`]?\.)?["`\[]?(?:users?|profiles?|accounts)\b""",
    r"""from\(\s{0,9}['"`](?:users?|profiles?)['"`]\s{0,9}\)[^;]{0,200}?\.delete\(""",
    r"delete\(\s{0,9}(?:schema\.)?(?:users|profiles)\b",
    r"""\.delete\(\s{0,9}['"`][^'"`\n]{0,60}?/(?:users?|account|profile|me)\b""",
    *_OTHER_LANGUAGES,
)), re.IGNORECASE)
_PERSON_ROUTE = re.compile(r"(^|/)(account|users?|profile|me)/(\[\w{1,30}\]/)?route\.[jt]s$", re.IGNORECASE)
_ROUTE_DELETES = re.compile(r"\b(?:function|const)\s{1,9}DELETE\b")


def is_app_code(path):
    """Source of the app itself: no test, no script, no sample, nothing made by a tool."""
    return (PurePosixPath(path).suffix in codetext.SOURCE_ENDINGS and not codetext.is_test(path)
            and not _NOT_THE_APP.search(path) and not codetext.is_generated(path, ""))


def first_path(paths):
    return min(paths, key=lambda path: (path.count("/"), path))


def _may_delete(path):
    if codetext.is_test(path) or codetext.is_generated(path, ""):
        return False
    suffix = PurePosixPath(path).suffix
    return suffix in codetext.SOURCE_ENDINGS or suffix == ".sql" or _TRANSLATIONS.search(path) is not None


def look(code, package_lists, deadline):
    """`package_lists` holds the text of each package list by its path."""
    signs_up, not_read = {}, []
    deletes = False
    for path, text in codetext.texts(codetext.own_files(code.folder, _may_delete), not_read, deadline):
        if PurePosixPath(path).suffix in JAVASCRIPT_ENDINGS:
            text = codetext.without_comments(text)
        deletes = deletes or _DELETES.search(text) is not None or bool(_PERSON_ROUTE.search(path) and _ROUTE_DELETES.search(text))
        if is_app_code(path) and "admin" not in path.lower() and (place := _SIGNS_UP.search(text)):
            signs_up[path] = codetext.line_at(text, place.start())
    if not signs_up:
        return Checked(result="nothing-to-scan", not_read=not_read)
    signs_up_at = first_path(signs_up)
    app = first_path(package_lists) if package_lists else signs_up_at
    found = []
    if not deletes:
        is_mobile = any(_MOBILE.search(text) for text in package_lists.values())
        found.append(_no_way_to_delete(app, f"{signs_up_at}:{signs_up[signs_up_at]}", is_mobile))
    return Checked(found, {NO_WAY_TO_DELETE_A_PERSON: sorted({*package_lists, app})}, not_read)


def _no_way_to_delete(path, place, is_mobile):
    apple = " Apple asks for it inside every app where people can make an account (its guideline 5.1.1)." if is_mobile else ""
    return finding(
        "code", NO_WAY_TO_DELETE_A_PERSON, "the app", path, 0, "medium", "Nothing here deletes a person who asks for it",
        audit="checks",
        why=f"People can sign up at {place}, and no code was found that deletes one. When somebody asks you to delete their data, "
            f"you would have to find it all by hand. In many countries people may ask for that.{apple}",
        what_to_do='Ask your coding agent for a "Delete my account" that removes the person and everything kept about them: rows, '
                   "files and what other services hold. Try it with an account made for this. If you delete people by hand, write "
                   "down how, try it once, and say that this is done.",
    )
