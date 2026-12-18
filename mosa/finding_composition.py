"""Finding identity and provenance shared by comparison and review."""

import re
from collections import defaultdict
from collections.abc import Mapping
from enum import StrEnum
from typing import Any

from .matcher.evaluate import read_purl
from .matcher.findings import bom_components

# The source of each finding: ``dependency-track``, ``feeds`` or both. Set on
# every finding a project version is read with (ADR 0023, decision 15).
FOUND_BY = "mosaFoundBy"
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class ProjectOwner(StrEnum):
    DIRECT = "direct"
    DEPENDENCY_TRACK = "dependency-track"


class FindingOrigin(StrEnum):
    DEPENDENCY_TRACK = "dependency-track"
    FEEDS = "feeds"


def is_direct(finding: dict[str, Any]) -> bool:
    """A finding of a direct project: the feeds give it (ADR 0023, decision 15)."""
    return (finding.get("vulnerability") or {}).get("mosaSource") == ProjectOwner.DIRECT


def origin_of(finding: dict[str, Any]) -> list[str]:
    """The source of a finding that the other system or the feeds give alone."""
    return [FindingOrigin.FEEDS] if is_direct(finding) else [FindingOrigin.DEPENDENCY_TRACK]


def identifiers(finding: Mapping[str, Any]) -> frozenset[str]:
    """Every id the finding's vulnerability is known by: its own and its aliases, in upper case.

    An alias is an object that names each id by its kind (``cveId``,
    ``ghsaId``, ...), in Dependency-Track's findings and in the matcher's.
    """
    vulnerability = finding.get("vulnerability") or {}
    names: list[Any] = [vulnerability.get("vulnId")]
    for alias in vulnerability.get("aliases") or []:
        if isinstance(alias, Mapping):
            names += [value for kind, value in alias.items() if str(kind).endswith("Id")]
    return frozenset(name.strip().upper() for name in names if isinstance(name, str) and name.strip())


def compose(findings: list[dict], feeds: list[dict], bom: dict | None) -> list[dict]:
    """Join by normalized package and alias. Place new rows on an exact or unique component."""
    marked = [{**finding, FOUND_BY: origin_of(finding)} for finding in findings]
    if not feeds:
        return marked

    by_alias = defaultdict(list)
    exact = defaultdict(set)
    normalized = defaultdict(set)

    def index_component(purl, uuid):
        if not isinstance(purl, str) or not purl:
            return None
        component, _ = read_purl(purl)
        if uuid:
            exact[purl].add(uuid)
            if component:
                normalized[component].add(uuid)
        return component

    for index, finding in enumerate(marked):
        entry = finding.get("component") or {}
        component = index_component(entry.get("purl"), entry.get("uuid"))
        if component:
            for name in identifiers(finding):
                by_alias[component, name].append(index)
    refs = {}
    for item in bom_components(bom):
        if _UUID.fullmatch(item.ref):
            refs[item.ref] = item.component
            index_component(item.purl, item.ref)

    for feed in feeds:
        purl = feed["component"].get("purl")
        component, _ = read_purl(purl)
        if not component:
            continue
        ref = feed["component"].get("bom-ref")
        candidates = exact.get(purl) or normalized.get(component, set())
        if refs.get(ref) == component:
            uuid = ref
        elif len(candidates) == 1:
            uuid = next(iter(candidates))
        else:
            uuid = None
        counterparts = {i for name in identifiers(feed) for i in by_alias[component, name]}
        if uuid:
            counterparts = {i for i in counterparts if marked[i]["component"].get("uuid") == uuid}
        if counterparts:
            for index in counterparts:
                marked[index][FOUND_BY] = [FindingOrigin.DEPENDENCY_TRACK, FindingOrigin.FEEDS]
            continue
        if not uuid:
            continue
        marked.append({
            **feed,
            "vulnerability": {**feed["vulnerability"], "mosaSource": ProjectOwner.DEPENDENCY_TRACK},
            "component": {**feed["component"], "uuid": uuid},
            FOUND_BY: [FindingOrigin.FEEDS],
        })
    return marked
