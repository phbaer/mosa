"""Compare persisted backend rows and advisory matches without mutating either (ADR 0038)."""

from __future__ import annotations

import asyncio
import os
from collections import Counter
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .feed_findings import FeedFindings
from .finding_composition import identifiers as _identifiers
from .matcher.advisory import Advisory
from .matcher.evaluate import (
    Component,
    Verdict,
    cpe_verdict,
    match_component,
    read_purl,
)
from .matcher.findings import read_bom
from .matcher.mirror import MirrorStore
from .matcher.product_map import cpe_vendor_product
from .matcher.source_nvd import NVD_STORE
from .project_backends import CHECK_REPORT_PARTS

# How many findings each list of a comparison names. The counts are complete.
COMPARISON_LISTED = 200
# Why the feeds give no finding where the other system gives one. The first
# three are the matcher's reasons for a component it cannot compare
# (``matcher.evaluate.UNCOMPARABLE_REASONS``).
COMPONENT_NOT_IN_BOM = "component_not_in_bom"
ECOSYSTEM_NOT_SYNCED = "ecosystem_not_synced"
NOT_IN_FEEDS = "not_in_feeds"
# An NVD record names the vulnerability for a product the package-to-product map gives the package, but
# its CPE does not cover this version (ADR 0030).
NVD_VERSION_NOT_COVERED = "nvd_version_not_covered"
ADVISORY_WITHDRAWN = "advisory_withdrawn"
PACKAGE_NOT_NAMED = "package_not_named"
UNDECIDED = "undecided"
VERSION_NOT_AFFECTED = "version_not_affected"
OTHER_IDENTIFIER = "other_identifier"

# Why a finding of the feeds has no counterpart: the other system lists the
# vulnerability for another component of the version, or not at all.
LISTED_FOR_OTHER_COMPONENT = "listed_for_other_component"
NOT_LISTED = "remote_does_not_list"

ENABLED_VARIABLE = "MOSA_FEED_COMPARISON"

# Reads what the cache manager holds of a version, by the client of the request and the version's UUID.
ReadBom = Callable[[Any, str], Awaitable[dict[str, Any] | None]]
ReadFindings = Callable[[Any, str], Awaitable[list[dict[str, Any]]]]


def comparison_enabled_from_env() -> bool:
    """MOSA_FEED_COMPARISON: whether the feeds are matched against the projects
    of other systems. On unless it is set to ``0``, ``false``, ``no`` or ``off``."""
    return os.getenv(ENABLED_VARIABLE, "").strip().lower() not in {"0", "false", "no", "off"}


@dataclass(frozen=True)
class _Listed:
    """One finding of either side, reduced to what the comparison needs."""

    component: Component | None  # None: the component cannot be compared
    uncomparable: str | None  # why not, when it cannot
    identifiers: frozenset[str]
    finding: Mapping[str, Any]

    @property
    def vulnerability(self) -> str:
        return str((self.finding.get("vulnerability") or {}).get("vulnId") or "")

    def entry(self, reason: str) -> dict[str, Any]:
        """The finding as a list of the comparison names it."""
        component = self.finding.get("component") or {}
        vulnerability = self.finding.get("vulnerability") or {}
        return {
            "name": str(component.get("name") or ""),
            "version": str(component.get("version") or ""),
            "purl": component.get("purl") if isinstance(component.get("purl"), str) else None,
            "vulnerability": self.vulnerability,
            "severity": vulnerability.get("severity") if isinstance(vulnerability.get("severity"), str) else None,
            "reason": reason,
        }


def _feed_findings(matched: Mapping[str, Any]) -> list[_Listed]:
    """The matcher's findings, one per package version and vulnerability. Two
    entries of the BOM with the same package URL give the same findings."""
    listed: dict[tuple[Component, str], _Listed] = {}
    for finding in matched.get("findings") or []:
        matching = finding["matching"]
        component = Component(matching["ecosystem"], matching["package"], matching["version"])
        item = _Listed(component, None, _identifiers(finding), finding)
        listed.setdefault((component, item.vulnerability.upper()), item)
    return list(listed.values())


def _remote_findings(
    findings: Iterable[Mapping[str, Any]], inventory: Mapping[str, Component],
) -> list[_Listed]:
    """The other system's findings, one per component and vulnerability. A
    finding without a vulnerability id names nothing to compare and is left out."""
    listed: dict[tuple[Any, str], _Listed] = {}
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        identifiers = _identifiers(finding)
        if not identifiers:
            continue
        component = finding.get("component") if isinstance(finding.get("component"), Mapping) else {}
        purl = component.get("purl") if isinstance(component.get("purl"), str) else None
        comparable, reason = (inventory[purl], None) if purl in inventory else read_purl(purl)
        identity = comparable or (purl or f"{component.get('name')}@{component.get('version')}")
        item = _Listed(comparable, reason, identifiers, finding)
        listed.setdefault((identity, item.vulnerability.upper()), item)
    return list(listed.values())


def _names(advisory: Advisory) -> set[str]:
    return {advisory.advisory_id.upper(), *(alias.upper() for alias in advisory.aliases)}


class _Mirror:
    """What the mirror knows about the findings only the other system gives:
    the advisories of their packages and the records of their ids, read once."""

    def __init__(self, advisories: MirrorStore, remote_only: list[_Listed]) -> None:
        comparable = [item for item in remote_only if item.component is not None]
        packages = {(item.component.ecosystem, item.component.name) for item in comparable}
        self._by_package: dict[tuple[str, str], list[Advisory]] = {}
        for advisory in advisories.advisories_for(packages) if packages else []:
            for package in {(entry.package.ecosystem, entry.package.name) for entry in advisory.affected}:
                self._by_package.setdefault(package, []).append(advisory)
        identifiers = {identifier for item in comparable for identifier in item.identifiers}
        self._by_identifier: dict[str, list[Advisory]] = {}
        for advisory in advisories.named(identifiers) if identifiers else []:
            for name in _names(advisory):
                self._by_identifier.setdefault(name, []).append(advisory)
        # The NVD route of the matcher (ADR 0030): the products the map gives each package.
        self._mapped = advisories.mapped_products(packages) if packages else {}

    def _allowed(self, component: Component) -> Mapping[tuple[str, str], tuple[int, int]]:
        return self._mapped.get((component.ecosystem, component.name), {})

    def verdicts(self, item: _Listed) -> set[Verdict]:
        """What the advisories that name both the package and the vulnerability say of the version: the
        OSV and GHSA records of the package, and the NVD records of the products the map gives it."""
        component = item.component
        results = [
            match_component(advisory, component)
            for advisory in self._by_package.get((component.ecosystem, component.name), [])
            if _names(advisory) & item.identifiers
        ]
        verdicts = {result.verdict for result in results if result is not None}
        allowed = self._allowed(component)
        if allowed:
            for record in self.records(item):
                if record.source == NVD_STORE:
                    result = cpe_verdict(record, component, allowed)
                    if result is not None:
                        verdicts.add(result.verdict)
        return verdicts

    def nvd_mapped(self, item: _Listed) -> bool:
        """Whether an NVD record names the vulnerability for a product the map gives the package."""
        allowed = self._allowed(item.component)
        if not allowed:
            return False
        return any(
            record.source == NVD_STORE
            and {pair for pair in (cpe_vendor_product(cpe.criteria) for cpe in record.cpes) if pair} & set(allowed)
            for record in self.records(item)
        )

    def records(self, item: _Listed) -> list[Advisory]:
        """Every record that names the vulnerability, whatever package it is about."""
        found = {
            (advisory.source, advisory.advisory_id): advisory
            for identifier in item.identifiers
            for advisory in self._by_identifier.get(identifier, [])
        }
        return list(found.values())


def _remote_only_reason(item: _Listed, in_bom: set[Component], synced: set[str], mirror: _Mirror) -> str:
    """Why the matcher gives no finding for a finding of the other system."""
    if item.component is None:
        return str(item.uncomparable)
    if item.component not in in_bom:
        return COMPONENT_NOT_IN_BOM
    verdicts = mirror.verdicts(item)
    if Verdict.AFFECTED in verdicts:
        # An advisory matches under an id the matcher's finding does not carry.
        return OTHER_IDENTIFIER
    if Verdict.UNKNOWN in verdicts:
        return UNDECIDED
    if verdicts:
        return VERSION_NOT_AFFECTED
    if item.component.ecosystem not in synced:
        return ECOSYSTEM_NOT_SYNCED
    records = mirror.records(item)
    if not records:
        return NOT_IN_FEEDS
    if all(record.withdrawn for record in records):
        return ADVISORY_WITHDRAWN
    if mirror.nvd_mapped(item):
        return NVD_VERSION_NOT_COVERED
    return PACKAGE_NOT_NAMED


def _in_order(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(entries, key=lambda entry: (entry["name"], entry["version"], entry["vulnerability"]))


def compare(
    advisories: MirrorStore,
    bom: dict[str, Any] | None,
    matched: Mapping[str, Any],
    remote_findings: Iterable[Mapping[str, Any]],
    *,
    system: str | None,
) -> dict[str, Any]:
    """Where the matcher's findings of a version (``version_findings``) and
    the other system's findings agree and differ.

    Two findings are the same when they name the same package version and
    share an id: the vulnerability's own or an alias. A finding counts once
    per package version and vulnerability on either side.

    - ``agreement``: findings of the other system the feeds give as well;
    - ``feed_only``: findings only the feeds give, with ``rule`` (how the
      advisory matched) and ``sources``;
    - ``remote_only``: findings only the other system gives.

    Each listed finding has a ``reason``. The lists name at most
    ``COMPARISON_LISTED`` findings; the counts and the counts per reason are
    complete.
    """
    feeds = _feed_findings(matched)
    inventory = {item.purl: item.component for item in read_bom(bom).components}
    remote = _remote_findings(remote_findings, inventory)
    feeds_by_component: dict[Component, list[_Listed]] = {}
    for item in feeds:
        feeds_by_component.setdefault(item.component, []).append(item)
    confirmed: set[int] = set()  # positions in ``feeds`` that have a counterpart
    position = {id(item): index for index, item in enumerate(feeds)}
    agreement = 0
    remote_only: list[_Listed] = []
    for item in remote:
        counterparts = [
            other for other in feeds_by_component.get(item.component, []) if other.identifiers & item.identifiers
        ] if item.component is not None else []
        if counterparts:
            agreement += 1
            confirmed.update(position[id(other)] for other in counterparts)
        else:
            remote_only.append(item)
    feed_only = [item for index, item in enumerate(feeds) if index not in confirmed]

    listed_by_remote = {identifier for item in remote for identifier in item.identifiers}
    feed_entries = _in_order([
        {
            **item.entry(LISTED_FOR_OTHER_COMPONENT if item.identifiers & listed_by_remote else NOT_LISTED),
            "rule": item.finding.get("matchedBy"),
            "sources": list((item.finding.get("vulnerability") or {}).get("advisory_sources") or []),
            "fixed_in": item.finding.get("fixedIn"),
        }
        for item in feed_only
    ])
    in_bom = set(inventory.values())
    synced = set((matched.get("coverage") or {}).get("checked") or [])
    mirror = _Mirror(advisories, remote_only)
    remote_entries = _in_order([
        item.entry(_remote_only_reason(item, in_bom, synced, mirror)) for item in remote_only
    ])
    return {
        "system": system,
        "remote": len(remote),
        "feeds": len(feeds),
        "agreement": agreement,
        "feed_only_count": len(feed_entries),
        "feed_only_reasons": dict(Counter(entry["reason"] for entry in feed_entries)),
        "feed_only": feed_entries[:COMPARISON_LISTED],
        "remote_only_count": len(remote_entries),
        "remote_only_reasons": dict(Counter(entry["reason"] for entry in remote_entries)),
        "remote_only": remote_entries[:COMPARISON_LISTED],
        "listed": COMPARISON_LISTED,
    }


class FeedComparison:
    """Compare the persisted match with current backend rows, including severity."""

    def __init__(
        self,
        advisories: MirrorStore,
        *,
        read_bom: ReadBom,
        read_findings: ReadFindings,
        knows: Callable[[str], bool],
        enabled: bool = True,
        matches: FeedFindings,
    ) -> None:
        """``read_bom`` and ``read_findings`` give what mosa holds of a
        version. ``knows`` says whether a project list has named the version:
        a UUID nobody holds must cost the other system no request."""
        self._advisories = advisories
        self._read_bom = read_bom
        self._read_findings = read_findings
        self._knows = knows
        self.enabled = enabled
        self._matches = matches

    def _report(
        self, project_uuid: str, bom: dict | None, findings: list[dict], system: str | None, revision: str | None,
    ) -> dict | None:
        if bom is None:
            return None
        matched = self._matches.read(project_uuid, revision)
        if matched is None:
            return None
        comparison = compare(self._advisories, bom, matched, findings, system=system)
        if matched["revision"] != self._matches.current_revision(project_uuid):
            return None
        return {**{part: matched[part] for part in CHECK_REPORT_PARTS}, "comparison": comparison}

    async def report(self, client: Any, project_uuid: str, *, system: str | None) -> dict[str, Any] | None:
        if not self.enabled or not await asyncio.to_thread(self._knows, project_uuid):
            return None
        revision = await asyncio.to_thread(self._matches.current_revision, project_uuid)
        if revision is None:
            return None
        bom = await self._read_bom(client, project_uuid)
        findings = await self._read_findings(client, project_uuid)
        if findings is None:
            return None
        return await asyncio.to_thread(self._report, project_uuid, bom, findings, system, revision)
