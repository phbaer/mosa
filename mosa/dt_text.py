"""Dependency-Track's printable-text representation of assessment text."""

import re
from unicodedata import category

HEADER = re.compile(r"^---[ \t]+\[Team:[^\]\r\n]+\](?:[ \t]+\[[^\]\r\n]*\])*(?:[ \t]+---)?[ \t]*(?=\r?$)", re.M)
ACTOR = re.compile(r"\[(Assessed|Reviewed) By: ([^\]\r\n]+)\]")
AGENT_SUFFIX = re.compile(r" \(via [A-Za-z0-9 ._-]+\)$")


def without_agent_labels(text: str) -> str:
    """Keep MCP provenance on exported headers while omitting token labels."""
    if " (via " not in text:
        return text

    def redact(match):
        actor = AGENT_SUFFIX.sub(" (via MCP)", match[2])
        return f"[{match[1]} By: {actor}]"

    return HEADER.sub(lambda header: ACTOR.sub(redact, header[0]), text)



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
