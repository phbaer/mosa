"""Dependency-Track's printable-text representation of assessment text."""

from unicodedata import category


def export_text(text: str) -> str:
    """Keep Alpine PRINTABLE_CHARS_PLUS characters; leave local records intact.

    Dependency-Track accepts Unicode letters, marks, symbols, numbers,
    punctuation and White_Space. Python's isspace() additionally accepts
    U+001C–U+001F, which Unicode White_Space excludes.

    Rule: https://github.com/stevespringett/Alpine/blob/master/alpine-common/
    src/main/java/alpine/common/validation/RegexSequence.java
    """
    return "".join(
        char for char in text
        if category(char)[0] in "LMSNP"
        or (char.isspace() and char not in "\x1c\x1d\x1e\x1f")
    )
