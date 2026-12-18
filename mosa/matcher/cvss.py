"""CVSS vectors and scores: version, base score and rating band.

The one place in the backend that reads a CVSS vector or turns a score into a
band. The matcher's findings, the CycloneDX export and the original-severity
rule all call it, so every view agrees. Scores are computed with the ``cvss``
library, which the rescore rules use as well.

Not unified: ``logic.score_to_severity`` is its own copy of ``severity_of``
for one score (the same bands, also INFO for 0.0).
"""

from __future__ import annotations

import math
import re

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

# A CVSS v2 vector has no version prefix; some sources write it in brackets.
_V2_WITHOUT_PREFIX = re.compile(r"^\(?AV:[NAL]")
_V2_PREFIX = re.compile(r"^CVSS:2\.\d/")
# CVSS v2 has three bands: its top band is HIGH and a score of 0.0 is LOW.
_V2_BANDS = {"CRITICAL": "HIGH", "NONE": "LOW"}


def version_of(vector: str) -> str | None:
    """'4.0', '3.1', '3.0' or '2.0' for a vector string, None when it is none of these.

    Read from the prefix alone: ``base_score`` tells whether the rest is a vector.
    """
    text = vector.strip()
    if text.startswith("CVSS:4."):
        return "4.0"
    if text.startswith("CVSS:3.1"):
        return "3.1"
    if text.startswith("CVSS:3."):
        return "3.0"
    if text.startswith("CVSS:2.") or _V2_WITHOUT_PREFIX.match(text):
        return "2.0"
    return None


def base_score(vector: str) -> float | None:
    """The base score a vector states, or None when the vector cannot be read."""
    text = vector.strip()
    version = version_of(text)
    try:
        if version == "4.0":
            return float(CVSS4(text).base_score)
        if version in ("3.0", "3.1"):
            return float(CVSS3(text).base_score)
        if version == "2.0":
            return float(CVSS2(_V2_PREFIX.sub("", text.strip("()"))).base_score)
    except (CVSSError, ValueError, TypeError, ArithmeticError, KeyError):
        return None
    return None


def valid_score(value: object) -> float | None:
    """A CVSS score as a number from 0.0 to 10.0, or None for anything else.

    Scores come from feeds and from Dependency-Track. A truth value, a number
    out of range, NaN and text that is no number are not scores.
    """
    if value is None or isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if math.isfinite(score) and 0.0 <= score <= 10.0 else None


def band(score: float | None) -> str | None:
    """The rating of a base score in the words of CVSS v3 and v4: NONE (0.0), LOW, MEDIUM, HIGH, CRITICAL.

    The score must be a CVSS score (``valid_score``); other numbers have no band.
    """
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def severity_of(score: float | None, version: str | None = None) -> str | None:
    """The band of a base score as mosa and Dependency-Track name severities.

    They say INFO where CVSS says NONE. A CVSS v2 score is rated on the v2
    scale (LOW, MEDIUM, HIGH).
    """
    rating = band(score)
    if rating is None:
        return None
    if version == "2.0":
        return _V2_BANDS.get(rating, rating)
    return "INFO" if rating == "NONE" else rating
