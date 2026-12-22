"""CPE names in the form the matcher reads: CPE 2.3 formatted strings (ADR 0029).

Publishers give CPE in two forms. NVD gives 2.3 formatted strings. CSAF
documents give CPE 2.2 URIs (``cpe:/o:vendor:product:version``), which
NIST IR 7695 binds to 2.3 by position: a 2.2 URI has seven components after
``cpe:/`` (part, vendor, product, version, update, edition, language), and a
2.3 name adds four more (sw_edition, target_sw, target_hw, other), each
matching anything when it is missing.
"""

from __future__ import annotations

from urllib.parse import unquote

CPE_23_PREFIX = "cpe:2.3:"
CPE_22_PREFIX = "cpe:/"
_PARTS = frozenset({"a", "o", "h"})
# Characters a 2.3 formatted string must escape with a backslash (NIST IR 7695, section 6.2).
_SPECIAL = frozenset('!"#$%&\'()+,/:;<=>@[]^`{|}~')
_COMPONENTS_22 = 7
_COMPONENTS_23 = 11  # after ``cpe:2.3:``


def _escape(value: str) -> str:
    return "".join("\\" + char if char in _SPECIAL else char for char in value)


def cpe_23_from_22(uri: str) -> str | None:
    """The 2.3 formatted string of a CPE 2.2 URI, or None when ``uri`` is not one.

    Percent-encoded characters are decoded before they are escaped, so the
    result has the same components the URI names. An empty component means
    ANY, which 2.3 writes as ``*``.
    """
    if not isinstance(uri, str) or not uri.startswith(CPE_22_PREFIX):
        return None
    fields = uri[len(CPE_22_PREFIX):].split(":")
    if not fields or fields[0] not in _PARTS or len(fields) > _COMPONENTS_22:
        return None
    fields += [""] * (_COMPONENTS_22 - len(fields))
    components = []
    for raw in fields:
        value = unquote(raw).strip()
        components.append(_escape(value) if value else "*")
    components += ["*"] * (_COMPONENTS_23 - len(components))
    return CPE_23_PREFIX + ":".join(components)


def as_cpe_23(value: object) -> str | None:
    """``value`` as a CPE 2.3 formatted string: 2.3 is kept, 2.2 is converted, anything else is None."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith(CPE_23_PREFIX):
        return text
    return cpe_23_from_22(text)
