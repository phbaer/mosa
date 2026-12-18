"""The NVD CVE 2.0 yearly feed (ADR 0009, phase 1e and 4b).

The ``.meta`` file lists the ``sha256`` of the uncompressed JSON. The adapter
hashes the file while it reads the records one at a time, and raises an
integrity error after the last one when the hash differs. Records are stored in
one transaction, so a truncated or altered download stores nothing.

The adapter reads what describes the vulnerability: the CVE id, dates,
``vulnStatus``, severities, the English description, CWEs, references and the
vulnerable CPE criteria. The criteria support package matching when the
product map identifies the package and no platform condition is unverified.
A record NVD marks
``Rejected`` becomes withdrawn (ADR 0009, decision 9).
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator

from .advisory import (
    Advisory,
    CpeMatch,
    Mitigation,
    Rejection,
    Severity,
    SourceDescription,
    safe_url,
)
from .feeds import FeedSource, IntegrityError, gunzip_chunks, iter_json_array

NVD_HOST = "nvd.nist.gov"
# Every NVD unit (yearly and modified) stores under one name, so a CVE in both
# feeds is one advisory and the newer record wins.
NVD_STORE = "nvd"


# NVD's metric keys, newest first. NVD marks one entry per key as "Primary".
NVD_METRICS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def nvd_severities(metrics: object) -> tuple[Severity, ...]:
    """The CVSS statements of an NVD record (its ``metrics``)."""
    found: list[Severity] = []
    if not isinstance(metrics, dict):
        return ()
    for key in NVD_METRICS:
        for entry in metrics.get(key) or []:
            data = entry.get("cvssData") if isinstance(entry, dict) else None
            if not isinstance(data, dict) or not isinstance(data.get("vectorString"), str):
                continue
            score = data.get("baseScore")
            found.append(Severity(
                vector=data["vectorString"].strip(),
                score=float(score) if isinstance(score, (int, float)) else None,
                designated=entry.get("type") == "Primary",
            ))
    return tuple(found)


# Keep the supporting conditions for a conditional platform configuration bounded.
NVD_CONDITION_CPE_LIMIT = 100


def nvd_description(descriptions: object) -> str | None:
    """NVD's English description of the CVE."""
    for entry in descriptions or []:
        if isinstance(entry, dict) and entry.get("lang") == "en" and isinstance(entry.get("value"), str):
            text = entry["value"].strip()
            if text:
                return text
    return None


def nvd_weaknesses(weaknesses: object) -> tuple[str, ...]:
    """The CWE ids NVD names; NVD's placeholders (NVD-CWE-Other, NVD-CWE-noinfo) are not CWEs."""
    found: list[str] = []
    for weakness in weaknesses or []:
        for entry in (weakness.get("description") if isinstance(weakness, dict) else None) or []:
            value = entry.get("value") if isinstance(entry, dict) else None
            if isinstance(value, str) and value.startswith("CWE-"):
                found.append(value.strip())
    return tuple(dict.fromkeys(found))


def nvd_cpes(configurations: object) -> tuple[CpeMatch, ...]:
    """The vulnerable CPE criteria of NVD's configurations, with the versions each covers."""
    found: list[CpeMatch] = []
    if not isinstance(configurations, list):
        return ()
    for configuration in configurations:
        if not isinstance(configuration, dict):
            continue
        nodes = configuration.get("nodes")
        if not isinstance(nodes, list):
            continue
        for node in nodes:
            if not isinstance(node, dict):
                continue
            matches = node.get("cpeMatch")
            if not isinstance(matches, list):
                continue
            # A package version alone cannot satisfy conjunctions, negations,
            # or platform criteria. Keep those conditions as review evidence.
            conditional = (
                configuration.get("negate") or node.get("negate")
                or configuration.get("operator", "OR" if len(nodes) == 1 else None) != "OR"
                or node.get("operator", "OR") != "OR"
                or bool(node.get("children"))
            )
            conditions = ()
            if conditional:
                conditions = ("NVD requires the full platform configuration", *[
                    child["criteria"]
                    for sibling in nodes[:NVD_CONDITION_CPE_LIMIT] if isinstance(sibling, dict)
                    if isinstance(sibling.get("cpeMatch"), list)
                    for child in sibling["cpeMatch"][:NVD_CONDITION_CPE_LIMIT]
                    if isinstance(child, dict) and isinstance(child.get("criteria"), str)
                ][:NVD_CONDITION_CPE_LIMIT])
            for match in matches:
                if not isinstance(match, dict) or match.get("vulnerable") is not True:
                    continue
                criteria = match.get("criteria")
                if not isinstance(criteria, str) or not criteria.startswith("cpe:2.3:"):
                    continue
                start = match.get("versionStartIncluding") or match.get("versionStartExcluding")
                end = match.get("versionEndExcluding") or match.get("versionEndIncluding")
                found.append(CpeMatch(
                    criteria=criteria,
                    start=start if isinstance(start, str) else None,
                    start_inclusive="versionStartExcluding" not in match,
                    end=end if isinstance(end, str) else None,
                    end_inclusive="versionEndIncluding" in match,
                    conditions=conditions,
                ))
    return tuple(dict.fromkeys(found))


def _nvd_references(references: object) -> tuple[tuple[str, ...], tuple[Mitigation, ...]]:
    """Every reference URL, and the references NVD tags as mitigations."""
    urls: list[str] = []
    mitigations: list[Mitigation] = []
    for entry in references or []:
        url = safe_url(entry.get("url")) if isinstance(entry, dict) else None
        if url is None:
            continue
        urls.append(url)
        if "Mitigation" in (entry.get("tags") or []):
            mitigations.append(Mitigation(kind="mitigation", url=url))
    return tuple(dict.fromkeys(urls)), tuple(dict.fromkeys(mitigations))


def parse_meta(text: str) -> dict[str, str]:
    """``key:value`` lines of an NVD ``.meta`` file."""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip():
            fields[key.strip().lower()] = value.strip()
    return fields


class NvdFeedSource(FeedSource):
    """One file of NVD's JSON 2.0 feeds: a year or the modified feed."""

    hosts = frozenset({NVD_HOST})

    def __init__(self, feed: str, fetch=None) -> None:
        super().__init__(fetch)
        self.base = f"https://{NVD_HOST}/feeds/json/cve/2.0/nvdcve-2.0-{feed}"
        self.description = SourceDescription(
            name=f"nvd:{feed}",
            store=NVD_STORE,
            licence="NVD data is public domain (United States government work); attribution requested",
            attribution="National Vulnerability Database (NIST), https://nvd.nist.gov",
            role="enrichment",
        )

    def meta_sha(self) -> str:
        """The sha256 of the feed's uncompressed JSON, as its meta file names it."""
        meta_body, _ = self._get(f"{self.base}.meta")
        meta = parse_meta(meta_body.decode("utf-8", errors="replace"))
        expected = meta.get("sha256", "").lower()
        if not expected:
            raise IntegrityError("the NVD meta file names no sha256")
        return expected

    def sync(self, cursor: str | None) -> tuple[str | None, Iterator[Advisory | Rejection]]:
        expected = self.meta_sha()
        if expected == cursor:
            return cursor, iter(())
        compressed, _ = self._get(f"{self.base}.json.gz")
        return expected, self._records(compressed, expected)

    def _records(self, compressed: bytes, expected: str) -> Iterator[Advisory | Rejection]:
        """The records of the feed, read one at a time while the file is hashed.

        The hash covers the whole decompressed file, so it is known only after
        the last record. A mismatch raises then: the caller stores a unit's
        records in one transaction (or reads them all first, for a delta), so
        nothing of a file that fails the check is kept.
        """
        digest = hashlib.sha256()

        def hashed_chunks() -> Iterator[bytes]:
            for chunk in gunzip_chunks(compressed):
                digest.update(chunk)
                yield chunk

        for entry in iter_json_array(hashed_chunks(), "vulnerabilities"):
            yield self._record(entry)
        if digest.hexdigest() != expected:
            raise IntegrityError("the NVD feed does not match the sha256 in its meta file")

    def _record(self, entry: object) -> Advisory | Rejection:
        cve = entry.get("cve") if isinstance(entry, dict) else None
        cve_id = cve.get("id") if isinstance(cve, dict) else None
        if not isinstance(cve_id, str) or not cve_id.strip():
            return Rejection("vulnerabilities[]", "entry without a CVE id")
        modified = cve.get("lastModified")
        rejected = cve.get("vulnStatus") == "Rejected"
        withdrawn = (modified or "Rejected") if rejected else None
        references, mitigations = _nvd_references(cve.get("references"))
        return Advisory(
            source=self.description.stored_as,
            advisory_id=cve_id.strip(),
            published=cve.get("published"),
            modified=modified,
            withdrawn=withdrawn,
            severities=nvd_severities(cve.get("metrics")),
            description=nvd_description(cve.get("descriptions")),
            weaknesses=nvd_weaknesses(cve.get("weaknesses")),
            cpes=nvd_cpes(cve.get("configurations")),
            references=references,
            mitigations=mitigations,
        )


class NvdYearSource(NvdFeedSource):
    """The CVE records NVD published in one year."""

    def __init__(self, year: int, fetch=None) -> None:
        super().__init__(str(year), fetch)


class NvdModifiedSource(NvdFeedSource):
    """NVD's modified feed: the records changed in the last eight days (ADR 0009).

    It is a delta only while the previous sync is recent enough to be covered
    by it. Otherwise the yearly feeds, read in the same pass, are the baseline.
    """

    def __init__(self, fetch=None) -> None:
        super().__init__("modified", fetch)
