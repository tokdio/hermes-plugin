"""Can a stranger tell my app that somebody paid? Stripe's messages, taken without checking their signature."""

import re
from pathlib import PurePosixPath

from . import codetext
from .checked import Checked
from .findings import finding

UNSIGNED_MESSAGE = "payments/unsigned-message"
_STRIPE_MESSAGE = re.compile(
    r"""['"](checkout\.session\.(completed|async_payment_succeeded)|invoice\.(paid|payment_succeeded|payment_failed)|"""
    r"""customer\.subscription\.(created|updated|deleted)|payment_intent\.succeeded|charge\.(succeeded|refunded))['"]"""
)
_TAKES_A_REQUEST = re.compile(r"\b(req|request|params|payload|body)\b", re.IGNORECASE)
# What only a check of Stripe's messages says, and what a check written by hand says beside other code.
_STRIPE_CHECK = re.compile(r"construct_?event|stripe[-_]signature|events?\.retrieve", re.IGNORECASE)
_HAND_MADE_CHECK = re.compile(
    r"webhook_?secret|verify_?(signature|header|webhook)|create_?hmac|compare_digest|hmac\.new", re.IGNORECASE
)
# These take the messages and check them by themselves, so they count wherever they stand.
_CHECKS_BY_ITSELF = re.compile(r"djstripe|dj-stripe|laravel/cashier|pay-rails", re.IGNORECASE)
_BRINGS_IN = re.compile(r"\b(import|from|require\w*|include\w*)\b")


def look(code, deadline):
    handlers, texts, read, not_read = {}, {}, [], []
    for path, text in codetext.written_texts(code.folder, not_read, deadline):
        read.append(path)
        texts[path] = text
        message = _STRIPE_MESSAGE.search(text)
        if message and _TAKES_A_REQUEST.search(text):
            handlers[path] = codetext.line_at(text, message.start())
    if not handlers:
        return Checked(result="nothing-to-scan", note="no code that takes Stripe's messages was found", not_read=not_read)
    if not_read:
        return Checked(note="A file could not be read, and the check may stand there", not_read=not_read)
    if any(_CHECKS_BY_ITSELF.search(text) for text in texts.values()):
        return Checked(read={UNSIGNED_MESSAGE: read})
    linked = {}
    for handler in handlers:
        deadline.limit(1)
        linked[handler] = {handler} | {path for path in texts if _names(texts[handler], path) or _names(texts[path], handler)}
    unchecked = [
        handler for handler in handlers
        if not any(_STRIPE_CHECK.search(texts[path]) or _HAND_MADE_CHECK.search(texts[path]) for path in linked[handler])
    ]
    # A check in a file that no handler is linked to may still run before one, as a middleware does.
    taken = set(handlers).union(*linked.values())
    if unchecked and any(path not in taken and _STRIPE_CHECK.search(text) for path, text in texts.items()):
        return Checked(
            result="not-run", read={UNSIGNED_MESSAGE: [path for path in read if path not in unchecked]}, not_read=unchecked,
            note="A check of Stripe's signature stands in a file that these neither name nor are named by, so nobody can tell "
                 "whether it runs for them",
        )
    return Checked([_unsigned(handler, handlers[handler]) for handler in unchecked], {UNSIGNED_MESSAGE: read})


def _names(text, path):
    """Whether this text brings in the file at `path`, or calls what its name says, as Rails does."""
    name = PurePosixPath(path).stem
    if name in ("index", "route", "__init__"):
        name = PurePosixPath(path).parent.name
    if not name:
        return False
    class_name = "".join(part[:1].upper() + part[1:] for part in re.split(r"[-_.]", name))
    if re.search(rf"\b{re.escape(class_name)}(\.|::)\w", text):
        return True
    # "stripe" alone is Stripe's own package, so a file of that name counts only with its path.
    before = r"(?<=[/.])" if name.lower() == "stripe" else r"(?<![\w-])"
    word = re.compile(rf"{before}{re.escape(name)}(?![\w-])")
    return any(name in line and word.search(line) and _BRINGS_IN.search(line) for line in text.splitlines())


def _unsigned(path, line):
    return finding(
        "code", UNSIGNED_MESSAGE, path, path, line, "high", "Anybody can tell your app that somebody paid",
        why="This code acts on Stripe's messages, and no check that they come from Stripe was found for it. Whoever knows "
            "the address can send one and get what others pay for.",
        what_to_do="Ask your coding agent to check Stripe's signature before the message is used (constructEvent with the secret "
                   "of the webhook), and to add a test in which a message with a wrong signature is refused.",
    )
