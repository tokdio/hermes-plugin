"""Keep the values of found secrets out of everything that leaves this process."""

BLANK = "[secret removed]"
SHORTEST_BLANKED_PART = 6


def secret_parts(hits):
    """Each value, and each line of a value that spans several, longest first."""
    parts = set()
    for hit in hits:
        parts.add(hit.value)
        parts.update(line.strip() for line in hit.value.splitlines())
    return sorted((part for part in parts if len(part) >= SHORTEST_BLANKED_PART), key=len, reverse=True)


def blank(text, parts):
    for part in parts:
        text = text.replace(part, BLANK)
    return text


def one_line(text, parts, limit):
    """A model's or a stranger's text: one line, printable, no secret, cut at a word."""
    printable = "".join(char if char.isprintable() else " " for char in blank(text, parts))
    line = " ".join(printable.split())
    return line if len(line) <= limit else line[: limit - 1].rsplit(" ", 1)[0] + "…"


def blank_everywhere(value, parts):
    """The same for every string inside lists and objects."""
    if isinstance(value, str):
        return blank(value, parts)
    if isinstance(value, list):
        return [blank_everywhere(item, parts) for item in value]
    if isinstance(value, dict):
        return {key: blank_everywhere(item, parts) for key, item in value.items()}
    return value
