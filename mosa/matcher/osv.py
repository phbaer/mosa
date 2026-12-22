"""Normalise an OSV record (https://ossf.github.io/osv-schema/) into an Advisory.

Nothing is guessed (ADR 0009, decision 1), and what cannot be read stays visible:

- A record whose top level does not have the shape the matcher relies on (no
  id, a wrong type) raises OsvRecordError and is not stored.
- Each ``affected`` entry is read on its own, so one unreadable entry does not
  hide what the record says about another package.
- An unreadable entry that names a package is kept without version data. It
  evaluates to UNKNOWN: the package is reported as "cannot be judged", never
  as "no advisory".
- An entry that names no package cannot concern any component and is skipped.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .advisory import (
    Advisory,
    Affected,
    Event,
    Link,
    Package,
    Severity,
    VersionRange,
    normalise_name,
    safe_url,
)

EVENT_KINDS = frozenset({"introduced", "fixed", "last_affected", "limit"})
RANGE_KINDS = frozenset({"ECOSYSTEM", "SEMVER", "GIT"})
# Rating names that differ from the CVSS names used everywhere else. GitHub writes MODERATE.
RATING_NAMES = {"MODERATE": "MEDIUM"}


class OsvRecordError(ValueError):
    """The record does not have the shape the matcher relies on."""


def _text(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise OsvRecordError(f"{what} must be a non-empty string")
    return value.strip()


def _mapping(value: Any, what: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise OsvRecordError(f"{what} must be an object")
    return value


def _list(value: Any, what: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise OsvRecordError(f"{what} must be a list")
    return value


def _event(raw: Any) -> Event:
    item = _mapping(raw, "event")
    keys = [key for key in item if key in EVENT_KINDS]
    if len(item) != 1 or len(keys) != 1:
        raise OsvRecordError("each event must have exactly one known key")
    kind = keys[0]
    return Event(kind=kind, version=_text(item[kind], f"event {kind}"))


def _range(raw: Any) -> VersionRange:
    item = _mapping(raw, "range")
    kind = item.get("type")
    if kind not in RANGE_KINDS:
        raise OsvRecordError(f"unknown range type {kind!r}")
    events = tuple(_event(event) for event in _list(item.get("events"), "range events"))
    if not events:
        raise OsvRecordError("a range must have events")
    repo = item.get("repo") if isinstance(item.get("repo"), str) and item.get("repo") else None
    return VersionRange(kind=kind, events=events, repo=repo)


def _package(item: Mapping[str, Any]) -> Package:
    package = _mapping(item.get("package"), "affected package")
    ecosystem = _text(package.get("ecosystem"), "package ecosystem")
    return Package(ecosystem=ecosystem, name=normalise_name(ecosystem, _text(package.get("name"), "package name")))


def _readable_affected(item: Mapping[str, Any], package: Package) -> Affected:
    purl = item["package"].get("purl")
    return Affected(
        package=package,
        purl=_text(purl, "package purl") if purl is not None else None,
        ranges=tuple(_range(entry) for entry in _list(item.get("ranges"), "ranges")),
        versions=tuple(_text(v, "listed version") for v in _list(item.get("versions"), "versions")),
    )


def _affected(raw: Any) -> Affected | None:
    """One ``affected`` entry, or None when it names no package.

    An entry that names a package but cannot be read otherwise comes back
    without ranges and versions, which the evaluator reports as UNKNOWN
    (``no_version_data``).
    """
    try:
        package = _package(_mapping(raw, "affected entry"))
    except OsvRecordError:
        return None
    try:
        return _readable_affected(raw, package)
    except OsvRecordError:
        return Affected(package=package, purl=None)


def parse_osv(record: Mapping[str, Any], *, source: str) -> Advisory:
    """Read one OSV record. Raises OsvRecordError when its top level is malformed."""
    item = _mapping(record, "record")
    advisory_id = _text(item.get("id"), "id")
    aliases = tuple(sorted({_text(a, "alias") for a in _list(item.get("aliases"), "aliases")}))
    links = tuple(
        Link(kind=kind, target=_text(target, f"{kind} id"))
        for kind in ("upstream", "related")
        for target in _list(item.get(kind), kind)
    )
    withdrawn = item.get("withdrawn")
    affected = (_affected(entry) for entry in _list(item.get("affected"), "affected"))
    return Advisory(
        source=source,
        advisory_id=advisory_id,
        aliases=aliases,
        links=links,
        published=_text(item["published"], "published") if item.get("published") else None,
        modified=_text(item["modified"], "modified") if item.get("modified") else None,
        withdrawn=_text(withdrawn, "withdrawn") if withdrawn else None,
        affected=tuple(entry for entry in affected if entry is not None),
        severities=_severities(item),
        description=_optional(item.get("details")) or _optional(item.get("summary")),
        weaknesses=_osv_weaknesses(item),
        references=tuple(
            url for url in (safe_url(entry.get("url")) for entry in _list(item.get("references"), "references")
                            if isinstance(entry, Mapping)) if url
        ),
    )


def _optional(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _osv_weaknesses(item: Mapping[str, Any]) -> tuple[str, ...]:
    specific = item.get("database_specific")
    if not isinstance(specific, Mapping):
        return ()
    values = specific.get("cwe_ids")
    if not isinstance(values, list):
        return ()
    return tuple(dict.fromkeys(v.strip() for v in values if isinstance(v, str) and v.strip()))


def _severities(item: Mapping[str, Any]) -> tuple[Severity, ...]:
    """CVSS vectors from ``severity`` and the qualitative rating OSV keeps in ``database_specific``."""
    found: list[Severity] = []
    # ``_list`` rejects this one record for a ``severity`` that is not a list. An
    # uncaught TypeError here would fail the sync of the record's whole ecosystem.
    for entry in _list(item.get("severity"), "severity"):
        if isinstance(entry, Mapping) and isinstance(entry.get("score"), str) and entry["score"].strip():
            found.append(Severity(vector=entry["score"].strip()))
    specific = item.get("database_specific")
    if isinstance(specific, Mapping) and isinstance(specific.get("severity"), str) and specific["severity"].strip():
        rating = specific["severity"].strip().upper()
        found.append(Severity(text=RATING_NAMES.get(rating, rating)))
    return tuple(found)
