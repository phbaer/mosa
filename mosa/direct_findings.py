"""Findings of a direct project in Dependency-Track's shape (ADR 0009, ADR 0024).

The view reads findings and vulnerabilities in the shape Dependency-Track
serves, so a direct version's findings pass through the same code. Every UUID
is derived from the project version and the advisory, so it is stable across
uploads and needs no table. The matcher knows no assessments, so each finding
is built as not yet analysed; ``DirectProjectBackend`` adds the assessment
mosa's record holds for it (ADR 0024).

A CVE id is the identity of a vulnerability: two CVE ids are never one
vulnerability. The matched records name the package; the related records (NVD,
EUVD, WID) add severities, aliases and links. A record that names one CVE
belongs to that CVE. A record that names several CVEs is shared: it is listed
with each of them and joins none of them together (``_Families``). Every
severity statement is listed; the primary one comes from the vulnerability's
own records, and from shared records only when it has none.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from .logic import DisjointSet
from .matcher.advisory import Advisory, CpeMatch
from .matcher.cvss import base_score, severity_of, valid_score, version_of
from .matcher.evaluate import TOO_MANY_RESULTS
from .matcher.findings import (
    Finding,
    evaluate_components,
    read_bom,
    unmatched_count,
)
from .matcher.mirror import MirrorStore
from .ports import COMPONENT_UUID_PROPERTY

# Fixed namespace for the UUIDs of matched findings. Changing it changes every UUID.
FINDING_NAMESPACE = uuid.UUID("0b7d2f4e-8a1c-5d3e-9f60-4c2b8e1a7d93")
SOURCE_LABELS = {"osv": "OSV", "nvd": "NVD", "euvd": "EUVD", "csaf": "BSI WID", "test": "Test data"}
# Newest CVSS version first; the rank orders statements of different versions.
VERSION_RANK = {"4.0": 4, "3.1": 3, "3.0": 2, "2.0": 1}
SYSTEM_BY_VERSION = {"4.0": "CVSSv4", "3.1": "CVSSv3", "3.0": "CVSSv3", "2.0": "CVSSv2"}
# Feeds whose statements are preferred when two of the same version disagree.
FEED_RANK = {"nvd": 0, "euvd": 1, "osv": 2, "csaf": 3}
# The ratings from mildest to worst, to pick the worst of several.
RATING_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# A record in the mirror: its source and its id.
RecordKey = tuple[str, str]
Statement = dict[str, Any]


def _uuid(*parts: str) -> str:
    return str(uuid.uuid5(FINDING_NAMESPACE, "\x00".join(parts)))


def _source_label(source: str) -> str:
    prefix = source.split(":", 1)[0]
    return SOURCE_LABELS.get(prefix, source)


def _feed_rank(source: str) -> int:
    return FEED_RANK.get(source.split(":", 1)[0], len(FEED_RANK))


def canonical_rank(identifier: str) -> tuple[int, str]:
    """Order of the identifiers a finding can be shown under (ADR 0009, decision 8):
    CVE, then GHSA, then other OSV ids, then EUVD. Ties sort by text, so the choice is deterministic."""
    upper = identifier.upper()
    if upper.startswith("CVE-"):
        return (0, upper)
    if upper.startswith("GHSA-"):
        return (1, upper)
    if upper.startswith("EUVD-"):
        return (3, upper)
    return (2, upper)


def reference_url(identifier: str) -> str:
    """The public page of an identifier: NVD for CVE, GitHub for GHSA, ENISA for EUVD, OSV for the other OSV ids."""
    upper = identifier.upper()
    if upper.startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{identifier}"
    if upper.startswith("GHSA-"):
        return f"https://github.com/advisories/{identifier}"
    if upper.startswith("EUVD-"):
        return f"https://euvd.enisa.europa.eu/vulnerability/{identifier}"
    return f"https://osv.dev/vulnerability/{identifier}"


# -- which records are one vulnerability ---------------------------------------

def _record_key(advisory: Advisory) -> RecordKey:
    return (advisory.source, advisory.advisory_id)


def _is_cve(identifier: str) -> bool:
    return identifier.upper().startswith("CVE-")


def _names(advisory: Advisory) -> list[str]:
    """The identifiers a record answers to, in upper case: its own id, then its aliases."""
    return list(dict.fromkeys(name.upper() for name in (advisory.advisory_id, *advisory.aliases)))


def _cves(advisory: Advisory) -> list[str]:
    return [name for name in _names(advisory) if _is_cve(name)]


def _other_names(advisory: Advisory) -> list[str]:
    return [name for name in _names(advisory) if not _is_cve(name)]


def _in_feed_order(records: Iterable[Advisory]) -> tuple[Advisory, ...]:
    return tuple(sorted(records, key=lambda a: (_feed_rank(a.source), a.advisory_id, a.source)))


class _Families:
    """Decides which vulnerabilities a record belongs to.

    A CVE id is the identity of a vulnerability, so CVE ids are never joined.
    The other identifiers (GHSA, PYSEC, EUVD ids) are: records that share one
    of them form a family, and a family knows every CVE id its records name.
    """

    def __init__(self, records: Iterable[Advisory]) -> None:
        records = list(records)
        self._members = DisjointSet()
        self._cves: dict[str, set[str]] = {}
        for record in records:
            others = _other_names(record)
            for name in others:
                self._members.union(others[0], name)
        for record in records:
            family = self._family(record)
            if family is not None:
                self._cves.setdefault(family, set()).update(_cves(record))

    def _family(self, record: Advisory) -> str | None:
        """The key of the record's family. None for a record with CVE ids only (an NVD record)."""
        others = _other_names(record)
        return self._members.find(others[0]) if others else None

    def linked_cves(self, record: Advisory) -> set[str]:
        """Every CVE id the record names itself or reaches through its family."""
        family = self._family(record)
        return {*_cves(record), *(self._cves[family] if family is not None else ())}

    def homes(self, record: Advisory) -> tuple[str, ...]:
        """The keys of the vulnerabilities the record belongs to.

        One key: the record describes that vulnerability alone. Several keys:
        the record is shared between those CVEs.

        - A record that names CVE ids belongs to exactly those.
        - A record that names none belongs to the CVEs of its family: an EUVD
          record that only names a GHSA id joins the CVE that GHSA names.
        - A family without any CVE is a vulnerability of its own; its key is
          the family's.
        """
        named = _cves(record)
        if named:
            return tuple(sorted(named))
        return tuple(sorted(self.linked_cves(record))) or (self._family(record),)


@dataclass(frozen=True)
class _Vulnerability:
    """One vulnerability and the records that describe it."""

    canonical: str  # the identifier it is shown under
    aliases: tuple[str, ...]  # the other identifiers that mean this vulnerability alone
    own: tuple[Advisory, ...]  # records of this vulnerability alone, preferred feed first
    shared: tuple[Advisory, ...]  # records that belong to other CVEs as well
    shared_with: tuple[str, ...]  # the other CVE ids its records name or reach

    @property
    def records(self) -> tuple[Advisory, ...]:
        """Its own records first, so its own description and links lead."""
        return (*self.own, *self.shared)


def _owned_identifiers(
    records: list[Advisory], homes: dict[RecordKey, tuple[str, ...]],
) -> dict[str, list[str]]:
    """Per vulnerability key, the identifiers that mean this vulnerability alone, as the feeds spell them.

    The record an identifier is the id of decides whose it is. An identifier
    no stored record has as its id belongs to a vulnerability when every
    record that lists it as an alias does. The card groups findings by their
    aliases (``logic.group_vulnerabilities``), so an identifier given to two
    vulnerabilities would merge them there.
    """
    as_id: dict[str, set[tuple[str, ...]]] = {}
    as_alias: dict[str, set[tuple[str, ...]]] = {}
    spelling: dict[str, str] = {}
    for record in records:
        home = homes[_record_key(record)]
        as_id.setdefault(record.advisory_id.upper(), set()).add(home)
        spelling.setdefault(record.advisory_id.upper(), record.advisory_id)
        for alias in record.aliases:
            as_alias.setdefault(alias.upper(), set()).add(home)
            spelling.setdefault(alias.upper(), alias)
    owned: dict[str, list[str]] = {}
    for name, spelled in spelling.items():
        claims = as_id.get(name) or as_alias[name]
        if len(claims) == 1 and len(next(iter(claims))) == 1:
            owned.setdefault(next(iter(claims))[0], []).append(spelled)
    return owned


def _vulnerability(
    key: str, identifiers: list[str], own: list[Advisory], shared: list[Advisory], linked_cves: set[str],
) -> _Vulnerability:
    ordered = sorted(identifiers, key=canonical_rank)
    if _is_cve(key) and (not ordered or ordered[0].upper() != key):
        # Only shared records name this CVE: it is still the id of its vulnerability.
        ordered.insert(0, key)
    return _Vulnerability(
        canonical=ordered[0],
        aliases=tuple(ordered[1:]),
        own=_in_feed_order(own),
        shared=_in_feed_order(shared),
        shared_with=tuple(sorted(linked_cves - {key})),
    )


def _vulnerabilities(records: Iterable[Advisory]) -> dict[RecordKey, list[_Vulnerability]]:
    """The vulnerabilities each record belongs to (``_Families.homes``).

    The records are taken in a fixed order, so the result does not depend on
    the order the mirror returns its rows in.
    """
    unique = {_record_key(record): record for record in records}
    records = [unique[key] for key in sorted(unique)]
    families = _Families(records)
    homes = {_record_key(record): families.homes(record) for record in records}
    own: dict[str, list[Advisory]] = {}
    shared: dict[str, list[Advisory]] = {}
    linked_cves: dict[str, set[str]] = {}
    for record in records:
        keys = homes[_record_key(record)]
        members = own if len(keys) == 1 else shared
        for key in keys:
            members.setdefault(key, []).append(record)
            linked_cves.setdefault(key, set()).update(families.linked_cves(record))
    identifiers = _owned_identifiers(records, homes)
    built = {
        key: _vulnerability(key, identifiers.get(key, []), own.get(key, []), shared.get(key, []), cves)
        for key, cves in linked_cves.items()
    }
    return {record_key: [built[key] for key in keys] for record_key, keys in homes.items()}


# -- what the records say about a vulnerability --------------------------------

def _source_labels(records: Iterable[Advisory]) -> list[str]:
    return sorted({_source_label(advisory.source) for advisory in records})


def _alias(identifier: str) -> dict[str, str]:
    """One alias under the key Dependency-Track names its kind by, which ``logic`` groups on.

    A CVE id is never an alias here: it is the id its vulnerability is shown under.
    """
    upper = identifier.upper()
    if upper.startswith("GHSA-"):
        return {"ghsaId": identifier}
    if upper.startswith("EUVD-"):
        return {"euvdId": identifier}
    return {"osvId": identifier}


def _references(vulnerability: _Vulnerability) -> list[dict[str, Any]]:
    """Every identifier the vulnerability's records name, with its public page and the feeds that name it.

    The other CVE ids of shared records are left out: they are other
    vulnerabilities, listed under ``sharedWith``.
    """
    feeds: dict[str, set[str]] = {}
    spelling: dict[str, str] = {vulnerability.canonical.upper(): vulnerability.canonical}
    for advisory in vulnerability.records:
        label = _source_label(advisory.source)
        for identifier in (advisory.advisory_id, *advisory.aliases):
            if identifier.upper() in vulnerability.shared_with:
                continue
            feeds.setdefault(identifier.upper(), set()).add(label)
            spelling.setdefault(identifier.upper(), identifier)
    return [
        {"id": identifier, "url": reference_url(identifier), "feeds": sorted(feeds.get(identifier.upper(), ()))}
        for identifier in sorted(spelling.values(), key=canonical_rank)
    ]


def _statements(records: Iterable[Advisory]) -> list[Statement]:
    """Every severity statement of the records, each with its CVSS version and score.

    The score is the feed's when it states a valid one, otherwise computed
    from the vector. A score without a vector is kept: it still gives a band.
    Statements of the same feed, vector and score are listed once; a text-only
    rating the same feed already gives through a vector is not listed again.
    """
    seen: set[tuple[Any, ...]] = set()
    statements: list[Statement] = []
    for advisory in records:
        label = _source_label(advisory.source)
        for severity in advisory.severities:
            vector = severity.vector.strip() if severity.vector else None
            version = version_of(vector) if vector else None
            score = valid_score(severity.score)
            if score is None and vector:
                score = base_score(vector)
            text = severity.text
            key = (label, vector, score, text, severity.designated)
            if key in seen or (vector is None and score is None and text is None):
                continue
            seen.add(key)
            statements.append({
                "system": SYSTEM_BY_VERSION.get(version) if version else None,
                "version": version,
                "vector": vector,
                "score": score,
                "severity": severity_of(score, version) or (text or None),
                "text": text,
                "source": label,
                "designated": severity.designated,
                "feedRank": _feed_rank(advisory.source),
                "primary": False,
                "shared": False,
            })
    # A source often states its rating as text next to the vector it rates by: the same
    # rating then appears twice. Keep the vectored statement, drop the repeat.
    vectored_ratings = {(s["source"], s["severity"]) for s in statements if s["vector"]}
    return [
        s for s in statements
        if s["vector"] or s["score"] is not None or (s["source"], s["severity"]) not in vectored_ratings
    ]


def _all_statements(vulnerability: _Vulnerability) -> list[Statement]:
    """The statements of the own records, then those only shared records make, marked ``shared``."""
    own = _statements(vulnerability.own)
    stated = {(s["source"], s["vector"], s["score"], s["text"]) for s in own}
    shared = [
        {**statement, "shared": True}
        for statement in _statements(vulnerability.shared)
        if (statement["source"], statement["vector"], statement["score"], statement["text"]) not in stated
    ]
    return own + shared


def _precedence(statement: Statement) -> tuple[int, int, int, float]:
    """Newest CVSS version first, then the feed's designated rating, then the preferred feed, then the higher score."""
    return (
        VERSION_RANK.get(statement["version"] or "", 0),
        1 if statement["designated"] else 0,
        -statement["feedRank"],
        statement["score"] or 0.0,
    )


def _worst(statement: Statement) -> tuple[int, float]:
    """The worse rating first, then the higher score. A rating no scale knows ranks below all."""
    return (RATING_RANK.get(statement["severity"], -1), statement["score"] or 0.0)


def _scored(statements: list[Statement]) -> list[Statement]:
    """The statements with a readable vector: a CVSS version and a score."""
    return [s for s in statements if s["version"] and s["score"] is not None]


def _deciding(statements: list[Statement]) -> tuple[list[Statement], Callable[[Statement], Any]]:
    """The statements the severity is chosen from, and the order that chooses.

    The vulnerability's own statements decide, by ``_precedence``. Statements
    of shared records may belong to another CVE, so they decide only when the
    vulnerability has none of its own, and then the worst of them is assumed.
    """
    own = [s for s in statements if not s["shared"] and s["severity"]]
    if own:
        return own, _precedence
    return [s for s in statements if s["shared"] and s["severity"]], _worst


def _severity_fields(vulnerability: _Vulnerability) -> dict[str, Any]:
    """The DT severity fields of a vulnerability, and every statement under ``severities``.

    The primary statement is the best one with a readable vector. Without one
    (a score alone, or ratings in words), the worst rating is taken.
    """
    statements = _all_statements(vulnerability)
    deciding, order = _deciding(statements)
    scored = _scored(deciding)
    primary = max(scored, key=order, default=None) or max(deciding, key=_worst, default=None)
    if primary is not None:
        primary["primary"] = True

    def best(*versions: str) -> Statement | None:
        return max((s for s in scored if s["version"] in versions), key=order, default=None)

    v4, v3, v2 = best("4.0"), best("3.1", "3.0"), best("2.0")
    statements.sort(key=lambda s: (not s["primary"], s["shared"], -VERSION_RANK.get(s["version"] or "", 0),
                                   not s["designated"], s["feedRank"], s["vector"] or "", s["source"]))
    return {
        "severity": primary["severity"] if primary else "UNASSIGNED",
        "cvssV4Vector": v4 and v4["vector"],
        "cvssV4BaseScore": v4 and v4["score"],
        "cvssV3Vector": v3 and v3["vector"],
        "cvssV3BaseScore": v3 and v3["score"],
        "cvssV2Vector": v2 and v2["vector"],
        "cvssV2BaseScore": v2 and v2["score"],
        "severities": [
            {key: value for key, value in s.items() if key != "feedRank"} for s in statements
        ],
    }


def _descriptions(records: Iterable[Advisory]) -> list[dict[str, str]]:
    """Each distinct description of the records with the feed that states it, in the records' order."""
    seen: dict[str, dict[str, str]] = {}
    for advisory in records:
        if advisory.description and advisory.description not in seen:
            seen[advisory.description] = {"source": _source_label(advisory.source), "text": advisory.description}
    return list(seen.values())


def _cwes(records: Iterable[Advisory]) -> list[dict[str, Any]]:
    """The CWEs the records name, in Dependency-Track's shape. Names are not in the feeds, so they are None."""
    ids: list[int] = []
    for advisory in records:
        for weakness in advisory.weaknesses:
            match = re.fullmatch(r"CWE-(\d+)", weakness.strip(), re.IGNORECASE)
            if match:
                ids.append(int(match.group(1)))
    return [{"cweId": cwe_id, "name": None} for cwe_id in dict.fromkeys(ids)]


def _range_text(cpe: CpeMatch) -> str | None:
    parts = []
    if cpe.start is not None:
        parts.append(f"{'>=' if cpe.start_inclusive else '>'} {cpe.start}")
    if cpe.end is not None:
        parts.append(f"{'<=' if cpe.end_inclusive else '<'} {cpe.end}")
    return ", ".join(parts) or None


def _cpes(records: Iterable[Advisory]) -> list[dict[str, Any]]:
    """The CPE criteria NVD names in the records, with the versions each covers. Shown for reference:
    the matcher compares packages, not CPEs."""
    seen: dict[tuple[str, str | None], dict[str, Any]] = {}
    for advisory in records:
        for cpe in advisory.cpes:
            key = (cpe.criteria, _range_text(cpe))
            seen.setdefault(key, {"criteria": cpe.criteria, "range": _range_text(cpe),
                                  "source": _source_label(advisory.source)})
    return list(seen.values())


def _links(records: Iterable[Advisory]) -> list[dict[str, str]]:
    """Each record's public page (NVD, GHSA, EUVD or OSV) first, then the references its feed names."""
    seen: dict[str, dict[str, str]] = {}
    for advisory in records:
        source = _source_label(advisory.source)
        page = reference_url(advisory.advisory_id)
        seen.setdefault(page, {"url": page, "source": source})
        for url in advisory.references:
            seen.setdefault(url, {"url": url, "source": source})
    return list(seen.values())


def _mitigations(records: Iterable[Advisory]) -> list[dict[str, Any]]:
    seen: dict[tuple[str, str | None, str | None], dict[str, Any]] = {}
    for advisory in records:
        for mitigation in advisory.mitigations:
            key = (mitigation.kind, mitigation.text, mitigation.url)
            seen.setdefault(key, {"kind": mitigation.kind, "text": mitigation.text, "url": mitigation.url,
                                  "source": _source_label(advisory.source)})
    return list(seen.values())


def _products(records: Iterable[Advisory]) -> list[str]:
    return list(dict.fromkeys(product for advisory in records for product in advisory.products))


# -- findings ------------------------------------------------------------------

def _matching(finding: Finding, fixed: str | None) -> dict[str, Any]:
    """The parameters the verdict rests on: the package and the version compared, the rule, and the
    versions and ranges of the advisory's entry that gave the verdict."""
    component = finding.bom_component.component
    entry = finding.result.entry
    return {
        "ecosystem": component.ecosystem,
        "package": component.name,
        "purl": finding.bom_component.purl,
        # The version of the package URL: the one the verdict compared.
        "version": component.version,
        "reason": finding.result.reason,
        "evidence": list(finding.result.evidence),
        "fixedIn": fixed,
        "versions": list(entry.versions) if entry else [],
        "ranges": [
            {"kind": version_range.kind, "events": [f"{event.kind} {event.version}" for event in version_range.events]}
            for version_range in (entry.ranges if entry else ())
        ],
    }


def _by_preference(vulnerability: _Vulnerability, matches: Sequence[Finding]) -> list[Finding]:
    """The matches that speak for the vulnerability, the best-ranked advisory first.

    A shared record may give another CVE's fix. So the matches of the
    vulnerability's own records are taken alone when there are any; a shared
    record's match is the only one known otherwise.
    """
    own = [match for match in matches if match.advisory in vulnerability.own]
    return sorted(own or matches, key=lambda match: canonical_rank(match.advisory.advisory_id))


def _facts(vulnerability: _Vulnerability) -> dict[str, Any]:
    """What the records say about a vulnerability, the same for every component it affects."""
    records = vulnerability.records
    descriptions = _descriptions(records)
    return {
        "aliases": [_alias(alias) for alias in vulnerability.aliases],
        # Other CVEs that a record of this vulnerability names as well: to be reviewed
        # as possibly the same issue, never merged (ADR 0009, decision 8).
        "sharedWith": list(vulnerability.shared_with),
        "description": descriptions[0]["text"] if descriptions else "",
        "descriptions": descriptions,
        "cwes": _cwes(records),
        "cpes": _cpes(records),
        "products": _products(records),
        "links": _links(records),
        "mitigations": _mitigations(records),
        **_severity_fields(vulnerability),
    }


def _finding(
    project_uuid: str, vulnerability: _Vulnerability, matches: Sequence[Finding], facts: dict[str, Any],
    references: list[dict[str, Any]],
) -> dict[str, Any]:
    """One finding: a component of the version and a vulnerability at least one advisory matched it to.

    ``facts`` and ``references`` are shared by the findings of the vulnerability: thousands of
    components can have it, and a copy for each would fill the memory.
    """
    preferred = _by_preference(vulnerability, matches)
    representative = preferred[0]
    fixed = next((match.result.fixed_in for match in preferred if match.result.fixed_in), None)
    item = representative.bom_component
    canonical = vulnerability.canonical
    sources = _source_labels(vulnerability.records)
    return {
        "uuid": _uuid("finding", project_uuid, item.ref, canonical),
        "component": {
            "uuid": _uuid("component", project_uuid, item.ref),
            "bom-ref": item.ref,
            "name": item.name,
            "version": item.version,
            "purl": item.purl,
        },
        "vulnerability": {
            "uuid": _uuid("vulnerability", canonical),
            "vulnId": canonical,
            # Dependency-Track names one source here; the list is for code that wants each label.
            "source": ", ".join(sources),
            "advisory_sources": sources,
            "title": canonical,
            "published": representative.advisory.published,
            "updated": representative.advisory.modified,
            **facts,
        },
        "references": references,
        "analysis": {"state": "NOT_SET", "isSuppressed": False},
        "matchedBy": representative.result.reason,
        "fixedIn": fixed,
        "matching": _matching(representative, fixed),
    }


def findings_of(project_uuid: str, findings: list[Finding], related: Iterable[Advisory] = ()) -> list[dict[str, Any]]:
    """Dependency-Track shaped findings for the AFFECTED matches of one version.

    One finding per component and vulnerability, listed under the best
    identifier of the vulnerability (``canonical_rank``). A matched advisory
    that covers several CVEs gives one finding per CVE. ``related`` are the
    enrichment records of the matched advisories (``MirrorStore.related``):
    they add severities, aliases and links, but no finding of their own.
    """
    vulnerabilities = _vulnerabilities([*(finding.advisory for finding in findings), *related])
    matches: dict[tuple[str, str], list[Finding]] = {}
    by_canonical: dict[str, _Vulnerability] = {}
    for finding in findings:
        for vulnerability in vulnerabilities[_record_key(finding.advisory)]:
            matches.setdefault((finding.bom_component.ref, vulnerability.canonical), []).append(finding)
            by_canonical[vulnerability.canonical] = vulnerability
    in_order = sorted(matches, key=lambda key: (key[0], canonical_rank(key[1])))
    shared = {
        canonical: (_facts(vulnerability), _references(vulnerability))
        for canonical, vulnerability in by_canonical.items()
    }
    return [
        _finding(project_uuid, by_canonical[canonical], matches[ref, canonical], *shared[canonical])
        for ref, canonical in in_order
    ]


def _component_ref(entry: dict[str, Any]) -> str:
    """What the matcher knows a BOM entry by (``matcher.findings.read_bom``):
    its bom-ref, else its package URL."""
    purl = entry.get("purl") if isinstance(entry.get("purl"), str) else None
    return str(entry.get("bom-ref") or purl or "")


def _with_component_uuid(project_uuid: str, entry: Any) -> Any:
    if not isinstance(entry, dict):
        return entry
    stated = dict(entry)
    ref = _component_ref(entry)
    if ref:
        others = [item for item in entry.get("properties") or []
                  if not (isinstance(item, dict) and item.get("name") == COMPONENT_UUID_PROPERTY)]
        stated["properties"] = [
            *others, {"name": COMPONENT_UUID_PROPERTY, "value": _uuid("component", project_uuid, ref)},
        ]
    if isinstance(entry.get("components"), list):
        stated["components"] = [_with_component_uuid(project_uuid, nested) for nested in entry["components"]]
    return stated


def with_component_uuids(project_uuid: str, bom: dict[str, Any]) -> dict[str, Any]:
    """A copy of the BOM in which every component states the UUID its findings
    name it by, in the property ``ports.COMPONENT_UUID_PROPERTY``.

    The bom-refs of an uploaded BOM are not UUIDs. Code that follows findings
    looks a finding's component up in the BOM by that UUID: to tell a
    component that left the BOM from one that is still there and only lost a
    finding (``finding_lifecycle_services.classify_gone``).
    """
    stated = dict(bom)
    if isinstance(bom.get("components"), list):
        stated["components"] = [_with_component_uuid(project_uuid, entry) for entry in bom["components"]]
    metadata = bom.get("metadata")
    if isinstance(metadata, dict) and isinstance(metadata.get("component"), dict):
        stated["metadata"] = {**metadata, "component": _with_component_uuid(project_uuid, metadata["component"])}
    return stated


def unique_vulnerabilities(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for finding in findings:
        vulnerability = finding["vulnerability"]
        seen.setdefault(vulnerability["uuid"], vulnerability)
    return list(seen.values())


def _unknown_verdicts(unknown: list[Finding]) -> list[dict[str, Any]]:
    """The component and advisory pairs the matcher could not judge, each once, with the reason
    and what the reason rests on (a commit range's repository and commits, ADR 0028)."""
    listed: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in unknown:
        item = finding.bom_component
        listed.setdefault((item.ref, finding.advisory.advisory_id.upper()), {
            "ref": item.ref,
            "name": item.name,
            "version": item.version,
            "purl": item.purl,
            "advisory": finding.advisory.advisory_id,
            "reason": finding.result.reason,
            "evidence": list(finding.result.evidence),
        })
    return list(listed.values())


def version_findings(
    advisories: MirrorStore,
    project_uuid: str,
    bom: dict[str, Any] | None,
) -> dict[str, Any]:
    """The matched findings of one version, with what the check could not cover.

    Nothing the matcher cannot judge is left out silently:

    - ``unknown`` lists each component and advisory whose verdict is unknown,
      with the reason code.
    - ``uncomparable`` counts the BOM entries the matcher cannot compare at
      all, by reason: ``no_purl``, ``unsupported_ecosystem``, ``no_version``.
      ``too_many_results`` is there only when the limit of one check left
      components out (``matcher.findings.MAX_PAIRS``).
      ``unmatched`` is the older single count of those that have a package URL.
    - ``coverage.checked`` lists the ecosystems whose OSV feed has a successful
      sync; ``coverage.unchecked`` lists the ecosystems of the BOM's components
      that have none, so an empty findings list there means "not checked", not
      "clean".
    """
    reading = read_bom(bom)
    evaluation = evaluate_components(advisories, reading.components)
    states = advisories.states()
    ecosystems = sorted({item.component.ecosystem for item in reading.components})
    checked = [e for e in ecosystems if states.get(f"osv:{e}") and states[f"osv:{e}"].status == "ok"]
    matched = list({_record_key(m.advisory): m.advisory for m in evaluation.affected}.values())
    return {
        "findings": findings_of(project_uuid, evaluation.affected, advisories.related(matched) if matched else []),
        "unknown": _unknown_verdicts(evaluation.unknown),
        "coverage": {"checked": checked, "unchecked": [e for e in ecosystems if e not in checked]},
        "unmatched": unmatched_count(bom, reading.components),
        "uncomparable": {
            **reading.uncomparable,
            **({TOO_MANY_RESULTS: evaluation.skipped} if evaluation.skipped else {}),
        },
    }
