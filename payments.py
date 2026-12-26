"""Can a stranger tell my app that somebody paid? Stripe's messages, taken without checking their signature."""

import re

from . import codetext
from .checked import Checked
from .findings import finding

UNSIGNED_MESSAGE = "payments/unsigned-message"
_STRIPE_MESSAGE = re.compile(
    r"""['"](checkout\.session\.(completed|async_payment_succeeded)|invoice\.(paid|payment_succeeded|payment_failed)|"""
    r"""customer\.subscription\.(created|updated|deleted)|payment_intent\.succeeded|charge\.(succeeded|refunded))['"]"""
)
_TAKES_A_REQUEST = re.compile(r"\b(req|request|params|payload|body)\b", re.IGNORECASE)
# The check may stand in another file, so it counts wherever it is.
_CHECKS_THE_SIGNATURE = re.compile(
    r"construct_?event|stripe[-_]signature|webhook_?secret|verify_?(signature|header|webhook)|create_?hmac|compare_digest|hmac\.new|"
    r"events?\.retrieve|djstripe|dj-stripe|laravel/cashier|pay-rails", re.IGNORECASE
)


def look(code, deadline):
    handlers, read, not_read, has_check = [], [], [], False
    for path, text in codetext.written_texts(code.folder, not_read, deadline):
        read.append(path)
        has_check = has_check or _CHECKS_THE_SIGNATURE.search(text) is not None
        message = _STRIPE_MESSAGE.search(text)
        if message and _TAKES_A_REQUEST.search(text):
            handlers.append((path, codetext.line_at(text, message.start())))
    if not handlers:
        return Checked(result="nothing-to-scan", note="no code that takes Stripe's messages was found", not_read=not_read)
    if not_read:
        return Checked(note="A file could not be read, and the check may stand there", not_read=not_read)
    return Checked([] if has_check else [_unsigned(*place) for place in handlers], {UNSIGNED_MESSAGE: read})


def _unsigned(path, line):
    return finding(
        "code", UNSIGNED_MESSAGE, path, path, line, "high", "Anybody can tell your app that somebody paid",
        why="This code acts on Stripe's messages, and nothing in the repository checks that they come from Stripe. Whoever knows "
            "the address can send one and get what others pay for.",
        what_to_do="Ask your coding agent to check Stripe's signature before the message is used (constructEvent with the secret "
                   "of the webhook), and to add a test in which a message with a wrong signature is refused.",
    )
