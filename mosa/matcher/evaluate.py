"""Deterministic T1 matching: a component against an advisory's affected data.

Versions are ordered with each ecosystem's own rules (``versions.py``). A result
is AFFECTED, NOT_AFFECTED or UNKNOWN. UNKNOWN is never reported as NOT_AFFECTED:
any range that cannot be evaluated (a commit-based GIT range, an unreadable
event, a version string that is no version) keeps the answer unknown unless
another entry already proves the component affected (ADR 0009, decision 1).

Ranges are evaluated as the OSV schema describes it
(https://ossf.github.io/osv-schema/#evaluation).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any

from packageurl import PackageURL

from .advisory import Advisory, Affected, CpeMatch, Event, VersionRange, normalise_name
from .product_map import cpe_vendor_product
from .versions import ORDERINGS, OrderedVersion, Ordering, comparable, is_placeholder

# Package URL type -> OSV ecosystem, for the T1 ecosystems.
PURL_ECOSYSTEMS: dict[str, str] = {
    "pypi": "PyPI",
    "npm": "npm",
    "cargo": "crates.io",
    "golang": "Go",
    "maven": "Maven",
    "nuget": "NuGet",
    "composer": "Packagist",
}

# Why a BOM entry cannot be compared at all (``read_purl``).
NO_PURL = "no_purl"
UNSUPPORTED_ECOSYSTEM = "unsupported_ecosystem"
NO_VERSION = "no_version"
UNCOMPARABLE_REASONS = (NO_PURL, UNSUPPORTED_ECOSYSTEM, NO_VERSION)
# Why the matcher left a component out that it could compare (``findings.MAX_PAIRS``).
TOO_MANY_RESULTS = "too_many_results"

# Events at one version, in the order they take effect. An exclusive end comes
# before a start, so "fixed 2.0, introduced 2.0" are two adjacent intervals. A
# start comes before an inclusive end, so "introduced 1.0, last_affected 1.0"
# is the single version 1.0.
_ORDER_AT_ONE_VERSION = {"fixed": 0, "introduced": 1, "last_affected": 2}
# OSV's word for "no limit" in a ``limit`` event.
_NO_LIMIT = "*"


class Verdict(StrEnum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Component:
    ecosystem: str
    name: str  # normalised with normalise_name
    version: str


@dataclass(frozen=True)
class MatchResult:
    verdict: Verdict
    reason: str
    fixed_in: str | None = None
    evidence: tuple[str, ...] = ()
    # The advisory's entry the verdict was read from (set by ``match_component``).
    entry: Affected | None = None


def read_purl(purl: str | None) -> tuple[Component | None, str | None]:
    """The T1 component of a package URL, or the reason it has none.

    Exactly one of the two is set. The reason is ``no_purl`` (no package URL,
    or one that cannot be read), ``unsupported_ecosystem`` (a type the matcher
    has no ordering for) or ``no_version``.
    """
    try:
        parsed = PackageURL.from_string(purl) if purl else None
    except ValueError:
        parsed = None
    if parsed is None:
        return None, NO_PURL
    ecosystem = PURL_ECOSYSTEMS.get(parsed.type)
    if ecosystem is None:
        return None, UNSUPPORTED_ECOSYSTEM
    if not parsed.version:
        return None, NO_VERSION
    if ecosystem == "Maven" and parsed.namespace:
        raw = f"{parsed.namespace}:{parsed.name}"
    elif parsed.namespace:
        raw = f"{parsed.namespace}/{parsed.name}"
    else:
        raw = parsed.name
    return Component(ecosystem=ecosystem, name=normalise_name(ecosystem, raw), version=parsed.version), None


def component_from_purl(purl: str) -> Component | None:
    """The T1 component for a package URL, or None when the matcher cannot compare it."""
    return read_purl(purl)[0]


class _UnreadableRange(Exception):
    """A range that cannot be evaluated. ``reason`` is the reason code of the unknown verdict."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class _Placed:
    """A range event with its version in comparable form."""

    event: Event
    version: OrderedVersion | None  # None: "introduced 0", before every version


@dataclass(frozen=True)
class _Interval:
    """The versions from ``start`` up to ``end``. Without an end, every later version."""

    start: _Placed
    end: _Placed | None

    def contains(self, version: OrderedVersion) -> bool:
        if self.start.version is not None and version < self.start.version:
            return False
        if self.end is None:
            return True
        if self.end.event.kind == "last_affected":
            return version <= self.end.version
        return version < self.end.version

    @property
    def fixed_in(self) -> str | None:
        """The version that ends the interval, when the interval ends with a fix."""
        if self.end is not None and self.end.event.kind == "fixed":
            return self.end.event.version
        return None

    def __str__(self) -> str:
        return f"{self.start.event.version} to {self.end.event.version if self.end else 'open'}"


def _place(event: Event, ordering: Ordering) -> _Placed:
    if event.kind == "introduced" and event.version == "0":
        return _Placed(event, None)
    version = comparable(ordering, event.version)
    if version is None:
        raise _UnreadableRange("invalid_event_version")
    return _Placed(event, version)


def _position(placed: _Placed) -> tuple[bool, Any, int]:
    """Sort key of an event: "introduced 0" first, then by version, then ``_ORDER_AT_ONE_VERSION``.

    The first slot keeps "introduced 0" (no version) from being compared with a version.
    """
    return (placed.version is not None, placed.version, _ORDER_AT_ONE_VERSION[placed.event.kind])


def _intervals(events: tuple[Event, ...], ordering: Ordering) -> list[_Interval]:
    """The affected intervals of one range, by the evaluation algorithm of the OSV schema.

    The events are taken in version order. ``introduced`` opens an interval
    unless one is open; ``fixed`` and ``last_affected`` close the open one. An
    end with no open interval changes nothing: "introduced 0, fixed 1.0, fixed
    2.0" is the versions before 1.0, and 1.5 is not affected. A range without
    an ``introduced`` event cannot be read.
    """
    placed = sorted((_place(event, ordering) for event in events if event.kind != "limit"), key=_position)
    if not any(item.event.kind == "introduced" for item in placed):
        raise _UnreadableRange("no_introduced_event")
    intervals: list[_Interval] = []
    start: _Placed | None = None
    for item in placed:
        if item.event.kind == "introduced":
            if start is None:
                start = item
        elif start is not None:
            intervals.append(_Interval(start, item))
            start = None
    if start is not None:
        intervals.append(_Interval(start, None))
    return intervals


def _limits(events: tuple[Event, ...]) -> list[str]:
    return [event.version for event in events if event.kind == "limit"]


def _before_limit(events: tuple[Event, ...], ordering: Ordering, version: OrderedVersion) -> bool:
    """OSV's limit rule: a range with ``limit`` events covers only versions before one of them."""
    limits = _limits(events)
    if not limits or _NO_LIMIT in limits:
        return True
    return any(version < _place(Event("limit", limit), ordering).version for limit in limits)


def _interval_containing(rng: VersionRange, ordering: Ordering, version: OrderedVersion) -> _Interval | None:
    """The interval of the range that contains ``version``, or None when the range does not.

    Raises ``_UnreadableRange`` for a range that cannot be evaluated: it may
    still contain the version, so the caller must not read it as "not affected".
    """
    if rng.kind == "GIT":
        raise _UnreadableRange("git_range_only")
    intervals = _intervals(rng.events, ordering)
    if not _before_limit(rng.events, ordering, version):
        return None
    return next((interval for interval in intervals if interval.contains(version)), None)


def _evidence(rng: VersionRange, interval: _Interval) -> tuple[str, ...]:
    return (f"{rng.kind} {interval}", *(f"limit {limit}" for limit in _limits(rng.events)))


def _fix_from_ranges(entry: Affected, ordering: Ordering, version: OrderedVersion) -> str | None:
    """The fixed version of the range that contains ``version``, when a range names one.

    A listed version carries no fix, so its fix is read from the ranges.
    """
    for rng in entry.ranges:
        try:
            interval = _interval_containing(rng, ordering, version)
        except _UnreadableRange:
            continue
        if interval is not None and interval.fixed_in:
            return interval.fixed_in
    return None


def _listed_as(
    entry: Affected, component: Component, ordering: Ordering | None, version: OrderedVersion | None,
) -> str | None:
    """The listed version that is the component's version, or None.

    The very same string counts first: the advisory names this version, so the
    component is affected even when the ordering cannot read it (``2004d``).
    Otherwise a listed version counts when the ordering calls it equal (``1.0``
    and ``1.0.0``).
    """
    if component.version in entry.versions:
        return component.version
    if ordering is None or version is None:
        return None
    return next((listed for listed in entry.versions if comparable(ordering, listed) == version), None)


def _match_ranges(entry: Affected, ordering: Ordering, version: OrderedVersion) -> MatchResult:
    unreadable: tuple[str, VersionRange] | None = None
    for rng in entry.ranges:
        try:
            interval = _interval_containing(rng, ordering, version)
        except _UnreadableRange as exc:
            if unreadable is None:
                unreadable = (exc.reason, rng)
            continue
        if interval is not None:
            return MatchResult(
                Verdict.AFFECTED, "in_range", fixed_in=interval.fixed_in, evidence=_evidence(rng, interval)
            )
    if unreadable is not None:
        # A range we cannot read may still contain this version, so the answer is unknown.
        reason, rng = unreadable
        return MatchResult(Verdict.UNKNOWN, reason, evidence=_unreadable_evidence(rng))
    return MatchResult(Verdict.NOT_AFFECTED, "outside_ranges" if entry.ranges else "not_listed")


def _unreadable_evidence(rng: VersionRange) -> tuple[str, ...]:
    """What a person needs to look up a range the matcher cannot read: for a commit range, its repository and commits."""
    if rng.kind != "GIT":
        return ()
    return (
        f"repository {rng.repo}" if rng.repo else "repository not named",
        *(f"{event.kind} commit {event.version}" for event in rng.events),
    )


# The reason of an affected verdict read from an NVD CPE criteria string (ADR 0028).
CPE_REASON = "nvd_cpe"
# An unescaped colon separates the parts of a CPE 2.3 criteria string.
_CPE_SEPARATOR = re.compile(r"(?<!\\):")
_CPE_ANY = ("*", "-", "")


def cpe_range(match: CpeMatch) -> VersionRange | None:
    """The version range of an NVD CPE match as an OSV range, or None when it has no OSV form
    (an exclusive start: OSV's ``introduced`` always includes its version)."""
    events: list[Event] = []
    if match.start is None:
        events.append(Event("introduced", "0"))
    elif match.start_inclusive:
        events.append(Event("introduced", match.start))
    else:
        return None
    if match.end is not None:
        events.append(Event("last_affected" if match.end_inclusive else "fixed", match.end))
    return VersionRange(kind="ECOSYSTEM", events=tuple(events))


def cpe_verdict(
    advisory: Advisory, component: Component, allowed: Mapping[tuple[str, str], tuple[int, int]],
) -> MatchResult | None:
    """An affected verdict from the NVD CPE criteria of ``advisory`` for ``component``, or None.

    ``allowed`` maps the vendor and product pairs the package-to-product map
    supports for this component to their (support, total) (ADR 0030). A criteria
    counts only when its vendor and product are one of them: the product name
    alone is not evidence, since several vendors use one product name. Only an
    affected verdict comes from a CPE: NVD's criteria do not name every
    package, so a CPE that does not cover the version proves nothing.
    """
    ordering = ORDERINGS.get(component.ecosystem)
    if not allowed or ordering is None or is_placeholder(component.version):
        return None
    version = comparable(ordering, component.version)
    if version is None:
        return None
    conditional_result = None
    for match in advisory.cpes:
        pair = cpe_vendor_product(match.criteria)
        if pair is None or pair not in allowed:
            continue
        parts = _CPE_SEPARATOR.split(match.criteria)
        cpe_version = parts[5]
        if cpe_version in _CPE_ANY:
            rng = cpe_range(match)
            if rng is None:
                continue
            try:
                if _interval_containing(rng, ordering, version) is None:
                    continue
            except _UnreadableRange:
                continue
        else:
            listed = comparable(ordering, cpe_version)
            if listed is None or listed < version or version < listed:
                continue
        support, total = allowed[pair]
        conditions = match.conditions
        if any(value not in _CPE_ANY for value in parts[6:]):
            conditions = (*conditions, "NVD specifies additional CPE attributes")
        result = MatchResult(
            Verdict.UNKNOWN if conditions else Verdict.AFFECTED,
            "nvd_configuration_unverified" if conditions else CPE_REASON,
            evidence=(
                f"NVD CPE {match.criteria}",
                f"vendor and product {pair[0]}:{pair[1]} named by {support} of {total} CVEs of the package",
                *conditions,
            ),
        )
        if not conditions:
            return result
        conditional_result = conditional_result or result
    return conditional_result


def _match_entry(entry: Affected, component: Component) -> MatchResult:
    if not entry.ranges and not entry.versions:
        return MatchResult(Verdict.UNKNOWN, "no_version_data")
    ordering = ORDERINGS.get(component.ecosystem)
    version = None
    if ordering is not None and not is_placeholder(component.version):
        version = comparable(ordering, component.version)

    listed = _listed_as(entry, component, ordering, version)
    if listed is not None:
        fixed_in = _fix_from_ranges(entry, ordering, version) if version is not None else None
        return MatchResult(Verdict.AFFECTED, "listed_version", fixed_in=fixed_in, evidence=(f"listed {listed}",))
    if ordering is None:
        return MatchResult(Verdict.UNKNOWN, "ecosystem_not_ordered")
    if version is None:
        return MatchResult(Verdict.UNKNOWN, "version_not_comparable")
    return _match_ranges(entry, ordering, version)


def match_component(advisory: Advisory, component: Component) -> MatchResult | None:
    """The verdict of one advisory for one component.

    Returns None when the advisory names no entry for the component's package:
    that is not a verdict of any kind and must not be read as "not affected".
    With several entries for the package, an affected one wins, then an
    unknown one. The result names the entry it was read from.
    """
    results = [
        replace(_match_entry(entry, component), entry=entry)
        for entry in advisory.affected
        if entry.package.ecosystem == component.ecosystem and entry.package.name == component.name
    ]
    if not results:
        return None
    for wanted in (Verdict.AFFECTED, Verdict.UNKNOWN):
        for result in results:
            if result.verdict is wanted:
                return result
    return results[0]
