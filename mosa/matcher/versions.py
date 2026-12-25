"""How versions are ordered in each ecosystem, and which strings are no version.

Every ecosystem orders versions by its own rules. univers gives most of them.
Where univers differs from the ecosystem's own tool in a way that can hide a
vulnerable version, the ordering is corrected here and the reason is written
at the function. ``tests/test_matcher_orderings.py`` pins the orderings.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any, Protocol

from univers.versions import (
    GolangVersion,
    MavenVersion,
    NugetVersion,
    PypiVersion,
    SemverVersion,
)

from .composer_version import ComposerVersion

# No released version is longer. The versions come from uploaded SBOMs, and the
# time some orderings take grows faster than the length of the text.
MAX_VERSION_LENGTH = 256


class OrderedVersion(Protocol):
    """What the evaluator needs of a version: it compares with another of its ecosystem."""

    def __lt__(self, other: Any, /) -> bool: ...

    def __le__(self, other: Any, /) -> bool: ...


# Builds the comparable form of a version text, or raises when it cannot read it.
Ordering = Callable[[str], OrderedVersion]

# What build tools write where they know no version (ADR 0009, decision 1).
# Compared in lower case. Today each of these has no digit, which
# ``is_placeholder`` refuses anyway; the list names them so the rule can be
# read, and it is where a placeholder with a digit in it would be added.
PLACEHOLDER_VERSIONS = frozenset({"n/a", "unspecified", "unknown", "latest", "head"})
# A version with one of these as a segment stands for many versions (``1.x``, ``1.*``).
WILDCARD_SEGMENTS = frozenset({"x", "*"})
_SEGMENT_SEPARATORS = re.compile(r"[.+-]")
# Maven reads the qualifier ``release`` as it reads ``ga`` and ``final``: as no qualifier.
_MAVEN_RELEASE_QUALIFIER = re.compile(r"(?<![a-z])release(?![a-z])", re.IGNORECASE)


def is_placeholder(version: str) -> bool:
    """True for a component version that names no single released version.

    Such a string must not be ordered: an ordering that accepts it would place
    it somewhere, and the component would be reported affected or not affected
    by chance. The matcher reports unknown instead. The rule is for component
    versions only; in a feed, ``introduced 0`` is meaningful.

    Not a version: a placeholder word (``PLACEHOLDER_VERSIONS``), a string with
    no digit (``*``, ``master``, empty), a snapshot build (``1.0-SNAPSHOT``),
    a wildcard (``1.x``) and a version of zeros only (``0``, ``0.0.0``), which
    tools write when the real version is missing. A string with characters
    outside ASCII is none either: no ecosystem writes versions that way, but
    some orderings read digits of other scripts as numbers.
    """
    text = version.strip().lower()
    if not text.isascii() or text in PLACEHOLDER_VERSIONS or "snapshot" in text:
        return True
    digits = {character for character in text if character.isdigit()}
    if not digits or digits == {"0"}:
        return True
    return not WILDCARD_SEGMENTS.isdisjoint(_SEGMENT_SEPARATORS.split(text))


def _semver_without_build(ordering: type[SemverVersion], text: str) -> SemverVersion:
    """A semver version ordered without its build metadata.

    Semver says build metadata (``+incompatible``, ``+build.5``) is no part of
    the order. univers compares it, and then ``1.0.0+a`` is neither before,
    after nor equal to ``1.0.0``: every range check on it fails, which reads as
    "not affected". univers also turns a fourth segment into build metadata
    (``1.2.3.4`` becomes ``1.2.3+4``); that string is not semver, so it is refused.
    """
    version = ordering(text.split("+", 1)[0])
    if version.build:
        raise ValueError(f"{text!r} is not a semver version")
    return version


def _semver(text: str) -> SemverVersion:
    return _semver_without_build(SemverVersion, text)


def _go(text: str) -> GolangVersion:
    return _semver_without_build(GolangVersion, text)


def _maven(text: str) -> MavenVersion:
    """A Maven version, with the ``release`` qualifier read as Maven reads it.

    Maven's ``ComparableVersion`` treats ``ga``, ``final`` and ``release`` as
    no qualifier, so ``5.2.0.RELEASE`` equals ``5.2.0``. univers knows the
    first two only and sorts ``5.2.0.RELEASE`` after ``5.2.0``, which puts a
    vulnerable Spring release outside a range that ends at ``5.2.0``.
    """
    return MavenVersion(_MAVEN_RELEASE_QUALIFIER.sub("ga", text))


# Ordering per OSV ecosystem. Only T1 ecosystems are listed; every other
# ecosystem gives UNKNOWN ("ecosystem_not_ordered") until its ordering is
# added with its own tests.
ORDERINGS: dict[str, Ordering] = {
    "PyPI": PypiVersion,
    "npm": _semver,
    "crates.io": _semver,
    "Go": _go,
    "Maven": _maven,
    "NuGet": NugetVersion,
    "Packagist": ComposerVersion,
}


def comparable(ordering: Ordering, text: str) -> OrderedVersion | None:
    """The comparable form of a version string, or None when the ordering cannot read it.

    The strings come from uploaded SBOMs and from feeds. The orderings signal an
    unreadable one in different ways: most raise ``InvalidVersion``, NuGet raises
    its own error (``*``, ``latest``), and some return a version without a value
    that fails when compared. Each of these means "not comparable", so one such
    string gives an unknown verdict instead of failing every finding of the version.
    A text over ``MAX_VERSION_LENGTH`` is not read at all.
    """
    if len(text) > MAX_VERSION_LENGTH:
        return None
    try:
        version = ordering(text)
    except Exception:  # see the docstring: the orderings share no error type
        return None
    return version if getattr(version, "value", version) is not None else None
