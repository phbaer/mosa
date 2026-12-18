"""The normalised advisory model and the source port (ADR 0009, decision 3).

Every advisory source (OSV, GHSA, distribution feeds, ...) yields the same
shape. A source has no method that takes package data: it only reads its own
feed, so an outbound request never carries a component (ADR 0009, drivers).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Literal, Protocol
from urllib.parse import urlsplit

# Ecosystems whose package names compare case-insensitively. Go module paths are
# case-sensitive, but the package URL specification lowercases them, so a BOM
# cannot tell "github.com/Masterminds/goutils" from its lower-case spelling.
CASE_INSENSITIVE_ECOSYSTEMS = frozenset({"PyPI", "npm", "crates.io", "Go", "NuGet", "Packagist"})

EventKind = Literal["introduced", "fixed", "last_affected", "limit"]
RangeKind = Literal["ECOSYSTEM", "SEMVER", "GIT"]
LinkKind = Literal["upstream", "related", "document"]
SourceRole = Literal["matching", "enrichment", "alias"]


def normalise_name(ecosystem: str, name: str) -> str:
    """The comparison form of a package name in one ecosystem."""
    text = name.strip()
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", text).lower()
    if ecosystem in CASE_INSENSITIVE_ECOSYSTEMS:
        return text.lower()
    return text


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str  # already normalised with normalise_name


@dataclass(frozen=True)
class Event:
    kind: EventKind
    version: str


@dataclass(frozen=True)
class VersionRange:
    kind: RangeKind
    events: tuple[Event, ...]
    # The repository a GIT range names its commits in (OSV ``repo``); None otherwise.
    repo: str | None = None


@dataclass(frozen=True)
class Affected:
    package: Package
    purl: str | None
    ranges: tuple[VersionRange, ...] = ()
    versions: tuple[str, ...] = ()


@dataclass(frozen=True)
class Link:
    """A typed pointer to another record. Links never merge groups (ADR 0009, decision 8)."""

    kind: LinkKind
    target: str


@dataclass(frozen=True)
class Severity:
    """One severity statement of a record: a CVSS vector, or a qualitative rating.

    ``score`` is the base score the feed states, when it states one; otherwise
    the score is computed from the vector. ``designated`` marks the rating the
    feed names as its primary one (for example NVD's ``Primary`` metric).
    """

    vector: str | None = None
    score: float | None = None
    text: str | None = None
    designated: bool = False


def safe_url(value: object) -> str | None:
    """A feed's link, kept only when it is http or https: the UI links it, so no other scheme may pass."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text if text.lower().startswith(("https://", "http://")) else None


@dataclass(frozen=True)
class CpeMatch:
    """A CPE 2.3 criteria string from NVD's configurations, with the versions it covers."""

    criteria: str
    start: str | None = None
    start_inclusive: bool = True
    end: str | None = None
    end_inclusive: bool = False
    conditions: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProductSpec:
    """A product a record names, as the publisher states it (ADR 0029).

    ``vendor`` and ``name`` are the publisher's own strings, not normalised, and
    either may be None. ``cpe`` is a CPE 2.3 formatted string when the publisher
    gave one. ``version`` is the version text as written (EUVD's
    ``product_version``, CSAF's version or range such as ``<2.42``), not parsed.
    ``status`` is ``affected`` (EUVD), or CSAF's ``known_affected`` or ``last_affected``.
    """

    vendor: str | None
    name: str | None
    cpe: str | None
    version: str | None
    status: str


@dataclass(frozen=True)
class Mitigation:
    """A proposed mitigation. ``kind`` is CSAF's category (``vendor_fix``, ``workaround``,
    ``mitigation``, ``none_available``) or ``mitigation`` for a reference a feed tags as one."""

    kind: str
    text: str | None = None
    url: str | None = None


@dataclass(frozen=True)
class Advisory:
    source: str
    advisory_id: str
    aliases: tuple[str, ...] = ()
    links: tuple[Link, ...] = ()
    published: str | None = None
    modified: str | None = None
    withdrawn: str | None = None
    affected: tuple[Affected, ...] = field(default=())
    severities: tuple[Severity, ...] = ()
    # What the record says about the vulnerability itself, not about matching.
    description: str | None = None
    weaknesses: tuple[str, ...] = ()
    cpes: tuple[CpeMatch, ...] = ()
    references: tuple[str, ...] = ()
    products: tuple[str, ...] = ()
    mitigations: tuple[Mitigation, ...] = ()
    product_specs: tuple[ProductSpec, ...] = ()


@dataclass(frozen=True)
class SourceDescription:
    name: str
    licence: str
    attribution: str
    role: SourceRole
    # A source whose integrity or authenticity check is not built yet stays disabled.
    enabled: bool = True
    # The name advisories are stored under, when it differs from ``name``. Several
    # units can feed one store name, so one CVE is one row (NVD's year and modified feeds).
    store: str | None = None

    @property
    def stored_as(self) -> str:
        return self.store or self.name


@dataclass(frozen=True)
class Rejection:
    """A record a source read but could not use. It is reported, never stored."""

    record: str
    reason: str


# Fetches one URL and returns its body with a validator (ETag or Last-Modified,
# or None). Sources take this as an argument so tests never reach the network.
Fetch = Callable[[str], tuple[bytes, str | None]]


class HostNotAllowed(ValueError):
    """A feed URL points outside the source's host allowlist."""


def check_host(url: str, allowed_hosts: frozenset[str]) -> None:
    """Refuse any request to a host outside the allowlist, and any non-HTTPS URL."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise HostNotAllowed(f"Only HTTPS feeds are fetched: {parts.scheme or 'no scheme'!r}")
    host = (parts.hostname or "").lower()
    if host not in allowed_hosts:
        raise HostNotAllowed(f"Host {host!r} is not on this source's allowlist")


class AdvisorySource(Protocol):
    """The port every advisory source implements.

    ``sync(cursor)`` reads the source's own feed. It returns the cursor to store
    next (the cursor it was given when nothing changed) and an iterator of
    advisories and rejections. It takes no package or BOM data.
    """

    description: SourceDescription
    hosts: frozenset[str]

    def sync(self, cursor: str | None) -> tuple[str | None, Iterator[Advisory | Rejection]]: ...
