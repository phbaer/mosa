"""Composer (Packagist) versions and their order.

univers reads a Composer version as semver. That is wrong where it matters for
matching: a fourth segment is ignored (``6.5.8.9``), stability tags compare as
case-sensitive text (``RC1`` before ``beta3``, ``beta10`` before ``beta2``) and
a patch level sorts before its release (``2.4.3-p2`` before ``2.4.3``).

This module follows Composer itself: ``VersionParser::normalize`` of
composer/semver decides what a version is, and PHP's ``version_compare``, which
Composer compares the normalised versions with, gives the order.

Only numbered versions are read. A branch (``dev-master``, ``1.x-dev``), a
date-based version (``20100102``) and any other text raise
``InvalidComposerVersion``: the evaluator then reports unknown instead of
guessing (ADR 0009, decision 1).
"""

from __future__ import annotations

import re
from functools import total_ordering

# The order of the stability tags in PHP's version_compare. A version without
# a tag is stable.
_STABILITY_RANK = {
    "dev": 0,
    "alpha": 1,
    "a": 1,
    "beta": 2,
    "b": 2,
    "rc": 3,
    "stable": 4,
    "patch": 5,
    "pl": 5,
    "p": 5,
}

# Composer's pattern for a numbered version: one to four numeric segments, an
# optional stability tag with its number (``-beta2``, ``RC1``, ``.p.3``) and an
# optional ``-dev``. The possessive quantifiers matter: with plain ones a refused
# version with a long number is tried in every way of splitting the number, and
# the time doubles with each digit.
_VERSION = re.compile(
    r"""
    v?
    (?P<release>\d{1,5}(?:\.\d+){0,3})
    [._-]?
    (?:(?P<stability>stable|beta|b|rc|alpha|a|patch|pl|p)(?P<number>(?:[.-]?\d++)*+))?
    (?P<dev>[.-]?dev)?
    """,
    re.ASCII | re.IGNORECASE | re.VERBOSE,
)
# Build metadata (``1.2.3+build.5``) is not part of the order.
_BUILD_METADATA = re.compile(r"\+\S+$")
_RELEASE_SEGMENTS = 4

# What two versions are compared by, in this order: the release segments, the
# rank of the stability tag, the tag's number, and whether it is not a "-dev" build.
_SortKey = tuple[tuple[int, ...], int, tuple[int, ...], bool]


class InvalidComposerVersion(ValueError):
    """The text is not a version Composer orders by number."""


def _sort_key(text: str) -> _SortKey:
    """Read a version text into the values it is ordered by."""
    match = _VERSION.fullmatch(_BUILD_METADATA.sub("", text.strip()))
    if match is None:
        raise InvalidComposerVersion(f"{text!r} is not a Composer version")
    release = tuple(int(segment) for segment in match["release"].split("."))
    release += (0,) * (_RELEASE_SEGMENTS - len(release))
    tag = match["stability"]
    is_dev = match["dev"] is not None
    if tag is None:
        # "1.0-dev" is the development build of 1.0: before every tagged pre-release.
        return (release, _STABILITY_RANK["dev" if is_dev else "stable"], (), True)
    rank = _STABILITY_RANK[tag.lower()]
    if rank == _STABILITY_RANK["stable"]:
        # Composer drops whatever follows an explicit "stable" tag.
        return (release, rank, (), True)
    number = tuple(int(digits) for digits in re.findall(r"\d+", match["number"]))
    # "1.0-beta2-dev" is the build before 1.0-beta2 and after 1.0-beta1.
    return (release, rank, number, not is_dev)


@total_ordering
class ComposerVersion:
    """One Composer version, built from its text and ordered as Composer orders it.

    ``1.2``, ``v1.2.0`` and ``1.2.0.0`` are equal. Within one release the order
    is dev, alpha, beta, RC, the release itself, then its patch levels.
    """

    def __init__(self, text: str) -> None:
        self.text = text
        self._key = _sort_key(text)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ComposerVersion):
            return NotImplemented
        return self._key == other._key

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, ComposerVersion):
            return NotImplemented
        return self._key < other._key

    def __hash__(self) -> int:
        return hash(self._key)

    def __repr__(self) -> str:
        return f"ComposerVersion({self.text!r})"
