import base64
import json
import os
import re
import threading
from array import array
from collections import Counter
from concurrent.futures import Future
from functools import cache
from typing import Any

from .epss_services import get_service as get_epss_service
from .epss_services import group_epss as epss_group_score
from .epss_services import group_epss_rank as epss_group_rank
from .evidence_services import evidence_counts, evidence_sources
from .first_seen import (
    BASIS_ATTRIBUTED,
    CUTOFF_BASES,
    CUTOFF_MODE_BEFORE,
    DEFAULT_CUTOFF_BASIS,
    annotate_first_seen,
    cutoff_match,
    cutoff_range_match,
    resolve_cutoff,
)
from .first_seen import cutoff_end_ms as _cutoff_end_ms
from .first_seen import cutoff_range_end_ms as _cutoff_range_end_ms
from .first_seen import cutoff_range_start_ms as _cutoff_range_start_ms
from .inconsistency import INCONSISTENCY_REASONS
from .logic import STATE_PRIORITY, _parse_assessment_blocks
from .project_version_ranges import (
    parse_project_version_ranges,
    project_versions_in_ranges,
)
from .severity_services import SEVERITIES, group_original_severity
from .ssvc_enrichment_services import get_service as get_ssvc_enrichment_service
from .ssvc_services import FILTER_VALUES as SSVC_FILTER_VALUES

DAY_MS = 24 * 60 * 60 * 1000
TASK_GROUP_QUERY_INDEX_VERSION = 23
TASK_GROUP_QUERY_CACHE_LIMIT = 32
TASK_GROUP_QUERY_CACHE_MAX_BYTES = 8 * 1024 * 1024
TASK_GROUP_CURSOR_VERSION = 1
ANALYSIS_STATE_ORDER = {
    **STATE_PRIORITY,
    # Unassessed findings remain ahead of completed decisions in work lists.
    "NOT_SET": 1.5,
}


def encode_task_group_cursor(offset: int) -> str | None:
    if offset <= 0:
        return None
    payload = {"v": TASK_GROUP_CURSOR_VERSION, "o": int(offset)}
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_task_group_cursor(cursor: str) -> int:
    token = str(cursor or "").strip()
    if not token:
        return 0
    try:
        padded = token + "=" * (-len(token) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if payload.get("v") != TASK_GROUP_CURSOR_VERSION:
            raise ValueError
        offset = int(payload.get("o", 0))
        if offset < 0:
            raise ValueError
    except Exception as exc:
        raise ValueError("Invalid task group cursor") from exc
    return offset


def split_query_values(values: list[str] | None) -> list[str]:
    if not values:
        return []

    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        for part in str(value or "").split(","):
            text = part.strip()
            if not text or text in seen:
                continue
            result.append(text)
            seen.add(text)
    return result


def _lower(value: Any) -> str:
    return str(value or "").strip().lower()


def _string_list(values: Any) -> list[str]:
    if not isinstance(values, list):
        return []
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        result.append(text)
        seen.add(text)
    return result


def _components_for_group(group: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        component
        for affected_version in group.get("affected_versions") or []
        for component in affected_version.get("components", []) or []
    ]


def _component_names_for_group(group: dict[str, Any]) -> list[str]:
    metadata = group.get("list_metadata") or {}
    metadata_names = _string_list(metadata.get("component_names"))
    if metadata_names:
        return metadata_names
    return _string_list(
        [component.get("component_name") for component in _components_for_group(group)]
    )


def _versions_for_group(group: dict[str, Any]) -> list[str]:
    metadata = group.get("list_metadata") or {}
    metadata_versions = _string_list(metadata.get("versions"))
    if metadata_versions:
        return metadata_versions
    return _string_list(
        [
            affected_version.get("project_version") or affected_version.get("version")
            for affected_version in group.get("affected_versions") or []
        ]
    )


def _team_tags_by_version(group: dict[str, Any]) -> dict[str, set[str]] | None:
    """Retain release ownership instead of joining independent group unions."""
    by_version: dict[str, set[str]] = {}
    has_ownership = False
    for version in group.get("affected_versions") or []:
        label = _lower(version.get("project_version") or version.get("version"))
        if not label:
            continue
        tags = by_version.setdefault(label, set())
        for component in version.get("components") or []:
            if "tags" in component:
                has_ownership = True
            tags.update(_lower(tag) for tag in _string_list(component.get("tags")))
    # Older summaries may contain only group ownership; preserve their fallback.
    return by_version if has_ownership else None


def _attributed_on_ms_values(group: dict[str, Any]) -> list[int]:
    metadata = group.get("list_metadata") or {}
    values = metadata.get("attributed_on_ms_values")
    if isinstance(values, list):
        result: list[int] = []
        seen: set[int] = set()
        for value in values:
            try:
                number = int(value)
            except (TypeError, ValueError):
                continue
            if number in seen:
                continue
            result.append(number)
            seen.add(number)
        return result
    return []


def _first_seen_fields(
    group: dict[str, Any],
) -> dict[str, tuple[dict[str, tuple[Any, ...]], set[str]]]:
    """Per cutoff basis, the date bounds per version and the versions with an
    undated finding (ADR 0015)."""
    metadata = group.get("list_metadata") or {}
    dates = metadata.get("cutoff_dates")
    if not isinstance(dates, dict):
        dates = annotate_first_seen(group)["cutoff_dates"]
        attributed = _attributed_on_ms_values(group)
        for basis in (BASIS_ATTRIBUTED,):
            entry = dates[basis]
            if not entry["by_version"] and not entry["unknown"] and attributed:
                # A summary without its findings: the attribution dates of
                # the group stand for each of its versions.
                entry["by_version"] = {
                    label: [min(attributed), max(attributed)]
                    for label in (_versions_for_group(group) or [""])
                }
    result: dict[str, tuple[dict[str, tuple[Any, ...]], set[str]]] = {}
    for basis in CUTOFF_BASES:
        entry = dates.get(basis) if isinstance(dates.get(basis), dict) else {}
        by_version: dict[str, tuple[Any, ...]] = {}
        for label, bounds in (entry.get("by_version") or {}).items():
            try:
                normalized_bounds: tuple[Any, ...] = (int(bounds[0]), int(bounds[1]))
                if len(bounds) > 2 and isinstance(bounds[2], (list, tuple)):
                    normalized_bounds += (tuple(int(value) for value in bounds[2]),)
                by_version[_lower(label)] = normalized_bounds
            except (TypeError, ValueError, IndexError):
                continue
        result[basis] = (by_version, {_lower(label) for label in entry.get("unknown") or []})
    return result


def _dependency_relationship_for_group(group: dict[str, Any]) -> str:
    metadata = group.get("list_metadata") or {}
    relationship = str(metadata.get("dependency_relationship") or "").upper()
    if relationship in {"DIRECT", "TRANSITIVE", "UNKNOWN"}:
        return relationship

    direct_flags = [
        component.get("is_direct_dependency")
        for component in _components_for_group(group)
        if isinstance(component.get("is_direct_dependency"), bool)
    ]
    if True in direct_flags:
        return "DIRECT"
    if False in direct_flags:
        return "TRANSITIVE"
    return "UNKNOWN"


def _score_severity_rank(score: Any) -> int:
    try:
        value = float(score)
    except (TypeError, ValueError):
        value = 0.0
    if value >= 9.0:
        return 0
    if value >= 7.0:
        return 1
    if value >= 4.0:
        return 2
    if value >= 0.1:
        return 3
    return 4


def _score_value(score: Any) -> float:
    try:
        return float(score)
    except (TypeError, ValueError):
        return 0.0


def _group_list_fields(group: dict[str, Any]) -> dict[str, Any]:
    metadata = group.get("list_metadata") or {}
    assessed_teams = metadata.get("assessed_teams")
    if not isinstance(assessed_teams, list):
        assessed_teams = [
            block["team"]
            for component in _components_for_group(group)
            for block in _parse_assessment_blocks(
                component.get("analysis_details") or component.get("analysisDetails") or ""
            )[1]
            if block.get("team") and _lower(block["team"]) != "general"
            and not block.get("historical")
            and block.get("state") and block["state"] != "NOT_SET"
        ]
    tags = _string_list(group.get("tags") or [])
    aliases = _string_list(group.get("aliases") or [])
    aliases_lower = [_lower(value) for value in aliases]
    assignees = _string_list(group.get("assignees") or [])
    product_components = _string_list(metadata.get("product_components")) or _string_list([
        name for component in _components_for_group(group)
        for name in component.get("product_components", [])
    ])
    component_names = _component_names_for_group(group)
    versions = _versions_for_group(group)
    versions_lower = [_lower(value) for value in versions]
    id_lower = _lower(group.get("id"))
    base_score = group.get("cvss_score")
    if base_score is None:
        base_score = group.get("cvss", 0)
    rescored_score = group.get("rescored_cvss")
    if rescored_score is None:
        rescored_score = base_score
    assessment_restore_count = int(
        metadata.get("assessment_restore_count")
        or group.get("assessment_restore_count")
        or 0
    )
    assessment_restore_recoverable_count = int(
        metadata.get("assessment_restore_recoverable_count")
        or group.get("assessment_restore_recoverable_count")
        or 0
    )
    assessment_restore_status = str(
        metadata.get("assessment_restore_status")
        or group.get("assessment_restore_status")
        or ""
    )
    inconsistency_reasons = _string_list(metadata.get("inconsistency_reasons"))
    cutoff_dates = _first_seen_fields(group)

    searchable_text = " ".join(
        value
        for value in [
            _lower(group.get("id")),
            _lower(group.get("title")),
            _lower(group.get("description")),
            *[_lower(value) for value in aliases],
            *[_lower(value) for value in tags],
            *[_lower(value) for value in assignees],
            *[_lower(value) for value in component_names],
            *[_lower(value) for value in versions],
            _lower(metadata.get("lifecycle")),
            _lower(metadata.get("technical_state")),
            _lower(_dependency_relationship_for_group(group)),
            _lower(assessment_restore_status),
            *[_lower(value) for value in inconsistency_reasons],
        ]
        if value
    )

    return {
        "id": str(group.get("id") or ""),
        "id_lower": id_lower,
        "aliases": aliases,
        "aliases_lower": aliases_lower,
        "candidate_ids_lower": {
            value for value in [id_lower, *aliases_lower] if value
        },
        "tags": tags,
        "tags_lower": [_lower(value) for value in tags],
        "first_tag": tags[0] if tags else "",
        "product_components_lower": [_lower(value) for value in product_components],
        "component_names": component_names,
        "component_names_lower": [_lower(value) for value in component_names],
        "assignees": assignees,
        "assignees_lower": [_lower(value) for value in assignees],
        "assessed_teams_lower": {
            _lower(value) for value in _string_list(assessed_teams)
        },
        "non_compliant": bool(group.get("non_compliant_assessment_teams")),
        "mcp_assessment_teams_lower": {
            _lower(value) for value in _string_list(metadata.get("mcp_assessment_teams"))
        },
        "changes_requested_teams_lower": {
            _lower(value) for value in _string_list(metadata.get("changes_requested_teams"))
        },
        "versions": versions,
        "versions_lower": versions_lower,
        "versions_lower_set": set(versions_lower),
        "team_tags_by_version": _team_tags_by_version(group),
        "searchable_text": searchable_text,
        "lifecycle": str(metadata.get("lifecycle") or "OPEN"),
        "inconsistency_reasons": inconsistency_reasons,
        "inconsistency_reason_set": {
            value.upper() for value in inconsistency_reasons
        },
        # The sources that give the group's findings (ADR 0038, decision 15).
        "found_by_set": set(_string_list(group.get("mosaFoundBy"))),
        "is_open": bool(metadata.get("is_open")),
        "reopen_reasons": metadata.get("reopen_reasons") or [],
        "reopened": bool(metadata.get("reopened")),
        "is_pending": bool(metadata.get("is_pending")),
        "is_approval_ready": bool(metadata.get("is_approval_ready")),
        "covers_all_teams": bool(metadata.get(
            "covers_all_teams",
            # Metadata from before the flag: a closed vulnerability.
            str(metadata.get("lifecycle") or "") in {"ASSESSED", "ASSESSED_LEGACY"}
            and not metadata.get("is_pending"),
        )),
        "technical_state": str(metadata.get("technical_state") or "NOT_SET"),
        "dependency_relationship": _dependency_relationship_for_group(group),
        "cvss_version_mismatch": bool(metadata.get("cvss_version_mismatch")),
        "not_rescored": (
            group.get("rescored_cvss") is None
            and not str(group.get("rescored_vector") or "").strip()
        ),
        "has_new_findings": int(metadata.get("new_finding_count") or 0) > 0,
        "attributed_on_ms_values": _attributed_on_ms_values(group),
        "cutoff_dates": cutoff_dates,
        "base_score": _score_value(base_score),
        "rescored_score": _score_value(rescored_score),
        "base_severity_rank": _score_severity_rank(base_score),
        "original_severity": group_original_severity(group),
        "ssvc": (group.get("ssvc_summary") or {}).get("status", "UNASSESSED"),
        "rescored_severity_rank": _score_severity_rank(rescored_score),
        "assessment_restore_count": assessment_restore_count,
        "assessment_restore_recoverable_count": assessment_restore_recoverable_count,
        "assessment_restore_status": assessment_restore_status,
    }


def _selected_group_teams(
    fields: dict[str, Any], selected: set[str], aliases: dict[str, str],
) -> set[str]:
    def canonical(name: str) -> str:
        return _lower(aliases.get(_lower(name), name))

    return {canonical(tag) for tag in fields["tags"]}.intersection(
        canonical(team) for team in selected
    )


def _team_assessment_status(
    fields: dict[str, Any],
    selected: set[str],
    team_aliases: dict[str, str] | None = None,
) -> str | None:
    aliases = team_aliases or {}
    relevant = _selected_group_teams(fields, selected, aliases) - {"unassigned"}
    if not relevant:
        return None
    # The same rule as the team counters (_canonical_assessed_teams).
    assessed = _canonical_assessed_teams(fields, aliases)
    return "MISSING" if relevant - assessed else "DOCUMENTED"


def _matches_lifecycle(
    fields: dict[str, Any],
    filters: set[str],
) -> bool:
    if not filters:
        return True
    lifecycle = fields["lifecycle"]
    return (
        ("OPEN" in filters and lifecycle == "OPEN")
        or ("ASSESSED" in filters and lifecycle in {"ASSESSED", "ASSESSED_LEGACY"})
        or ("ASSESSED_LEGACY" in filters and lifecycle == "ASSESSED_LEGACY")
        or ("INCOMPLETE" in filters and lifecycle == "INCOMPLETE")
        or ("INCONSISTENT" in filters and lifecycle == "INCONSISTENT")
        or ("NEEDS_APPROVAL" in filters and fields["is_pending"])
        or ("READY_FOR_APPROVAL" in filters and fields["is_approval_ready"])
    )


def _matches_found_by(fields: dict[str, Any], filters: set[str]) -> bool:
    """A group with a finding from each chosen source: ``dependency-track``,
    ``feeds``, or ``both`` (a finding that both give)."""
    if not filters:
        return True
    sources = fields["found_by_set"]
    return any(
        {"dependency-track", "feeds"} <= sources if value == "both" else value in sources
        for value in filters
    )


def _matches_inconsistency_reason(
    fields: dict[str, Any],
    filters: set[str],
) -> bool:
    if not filters:
        return True
    return not fields["inconsistency_reason_set"].isdisjoint(filters)


def _cutoff_status(
    fields: dict[str, Any],
    end_ms: int | None,
    mode: str,
    versions: set[str] | None,
    basis: str = DEFAULT_CUTOFF_BASIS,
    range_start_ms: int | None = None,
    range_end_ms: int | None = None,
) -> str | None:
    """``"known"``/``"unknown"`` when the group passes the cutoff (ADR 0015),
    ``None`` when it does not; ``"known"`` without a cutoff."""
    if range_start_ms is not None and range_end_ms is not None:
        by_version, unknown = fields["cutoff_dates"][basis]
        return cutoff_range_match(
            by_version, unknown, start_ms=range_start_ms, end_ms=range_end_ms,
            versions=versions,
        )
    if end_ms is None:
        return "known"
    by_version, unknown = fields["cutoff_dates"][basis]
    return cutoff_match(
        by_version,
        unknown,
        end_ms=end_ms,
        mode=mode,
        versions=versions,
    )


def _search_terms(value: str) -> tuple[str, ...]:
    # The search bar quotes multi-word values as JSON strings.
    terms = []
    for token in re.findall(r'"(?:\\.|[^"\\])*"|\S+', value or ""):
        if token.startswith('"') and token.endswith('"'):
            try:
                token = json.loads(token)
            except ValueError:
                pass
        if token:
            terms.append(token.lower())
    return tuple(terms)


def _matches_any_term(values: list[str], terms: tuple[str, ...]) -> bool:
    return any(term in value for term in terms for value in values)


def _card_flags(fields, evidence_snapshot):
    flags = set()
    if fields["mcp_assessment_teams_lower"]:
        flags.add("MCP_ASSESSMENTS")
    if fields["non_compliant"]:
        flags.add("NON_COMPLIANT")
    if "KEV" in evidence_sources(fields, evidence_snapshot):
        flags.add("KEV")
    if fields["changes_requested_teams_lower"]:
        flags.add("CHANGES_REQUESTED")
    elif fields["lifecycle"] not in {"INCONSISTENT", "ASSESSED", "ASSESSED_LEGACY", "NEEDS_APPROVAL"}:
        if fields["is_pending"] or fields["technical_state"] != "NOT_SET":
            flags.add("REVIEW_NEEDED")
        elif not any(tag != "automation" for tag in fields["tags_lower"]):
            flags.add("NEEDS_MAPPING")
        else:
            flags.add("NEEDS_ANALYSIS")
    return flags








def _index_totals(index, snapshot):
    """Share one scan across filters. A replacement index starts empty."""
    # Keep the query cache lock available to window requests during a scan.
    with index.setdefault("_totals_lock", threading.Lock()):
        cached = index.get("_totals")
        if cached is None or cached[0] != snapshot["revision"]:
            rows = index["rows"]
            flags = Counter(flag for row in rows for flag in _card_flags(row["fields"], snapshot))
            cached = (snapshot["revision"], dict(flags), evidence_counts(rows, snapshot))
            index["_totals"] = cached
        return cached[1].copy(), cached[2].copy()


def _matches_task_group_fields(
    fields: dict[str, Any],
    *,
    q_terms: tuple[str, ...],
    lifecycle: set[str],
    inconsistency_reason: set[str],
    found_by: set[str] = frozenset(),
    analysis: set[str],
    original_severity: set[str],
    ssvc: set[str],
    tag_terms: tuple[str, ...],
    team: str,
    vuln_id_terms: tuple[str, ...],
    component_terms: tuple[str, ...],
    product_component_terms: tuple[str, ...] = (),
    assignee_terms: tuple[str, ...],
    dependency: set[str],
    versions: set[str] | None,
    cvss_mismatch: bool,
    not_rescored: bool = False,
    new_findings: bool = False,
    reopen_reason: str = "",
    reopened: bool = False,
    awaiting_review: bool = False,
    changes_requested: bool = False,
    mcp_assessments: bool = False,
    non_compliant: bool = False,
    cutoff_end_ms: int | None = None,
    cutoff_mode: str = CUTOFF_MODE_BEFORE,
    cutoff_basis: str = DEFAULT_CUTOFF_BASIS,
    cutoff_range_start_ms: int | None = None,
    cutoff_range_end_ms: int | None = None,
    now_ms: int = 0,
    team_aliases: dict[str, str] | None = None,
    selected_teams: set[str] | None = None,
    team_assessment: str = "ANY",
) -> bool:
    if q_terms and not any(term in fields["searchable_text"] for term in q_terms):
        return False
    scope = selected_teams or ({team} if team else set())
    if scope and team_assessment != "ANY" and _team_assessment_status(
        fields, scope, team_aliases,
    ) != team_assessment:
        return False
    if not _matches_lifecycle(fields, lifecycle):
        return False
    if not _matches_inconsistency_reason(fields, inconsistency_reason):
        return False
    if not _matches_found_by(fields, found_by):
        return False
    if analysis and fields["technical_state"] not in analysis:
        return False
    if original_severity and fields["original_severity"] not in original_severity:
        return False
    if ssvc and fields["ssvc"] not in ssvc:
        return False
    if tag_terms and not _matches_any_term(fields["tags_lower"], tag_terms):
        return False
    if scope and not _selected_group_teams(fields, scope, team_aliases or {}):
        return False
    if vuln_id_terms and not any(
        term in fields["id_lower"] or any(term in alias for alias in fields["aliases_lower"])
        for term in vuln_id_terms
    ):
        return False
    if product_component_terms and not all(
        any(term in value for value in fields["product_components_lower"])
        for term in product_component_terms
    ):
        return False
    if component_terms and not _matches_any_term(
        fields["component_names_lower"], component_terms
    ):
        return False
    if assignee_terms and not _matches_any_term(
        fields["assignees_lower"], assignee_terms
    ):
        return False
    if dependency and fields["dependency_relationship"] not in dependency:
        return False
    if versions is not None and fields["versions_lower_set"].isdisjoint(versions):
        return False
    if scope and versions and fields["team_tags_by_version"] is not None:
        version_tags = set().union(*(
            fields["team_tags_by_version"].get(version, set()) for version in versions
        ))
        if not _selected_group_teams({"tags": version_tags}, scope, team_aliases or {}):
            return False
    if cvss_mismatch and not fields["cvss_version_mismatch"]:
        return False
    if not_rescored and not fields["not_rescored"]:
        return False
    if new_findings and not fields["has_new_findings"]:
        return False
    # Awaiting review: a finding of the vulnerability holds an assessment
    # submitted for review and not yet approved ([Status: Pending Review]),
    # whatever the lifecycle: Ready for approval, a team's submission while
    # other teams are still open (Incomplete), or a conflicting one.
    if non_compliant and not fields["non_compliant"]:
        return False
    if mcp_assessments and not fields["mcp_assessment_teams_lower"]:
        return False
    if changes_requested and not fields["changes_requested_teams_lower"]:
        return False
    if reopen_reason and reopen_reason not in fields.get("reopen_reasons", []):
        return False
    if reopened and not fields.get("reopened"):
        return False
    if awaiting_review and not fields["is_pending"]:
        return False
    if _cutoff_status(
        fields, cutoff_end_ms, cutoff_mode, versions, cutoff_basis,
        cutoff_range_start_ms, cutoff_range_end_ms,
    ) is None:
        return False
    return True


# Without an EPSS score a finding sorts at 0.05, the same as mCVAF DEC-03.
EPSS_WITHOUT_SCORE = 0.05


def _exploitation_context() -> dict[str, Any]:
    """KEV and EPSS as they are now. The revision keys cached sort orders."""
    evidence = get_ssvc_enrichment_service().filter_snapshot()
    epss = get_epss_service().snapshot()
    return {
        "evidence": evidence,
        "epss": epss["scores"],
        "epss_percentiles": epss["percentiles"],
        "revision": (evidence["revision"], epss["revision"]),
    }


def group_epss(fields: dict[str, Any], scores: dict[str, float]) -> float | None:
    """The highest EPSS of the group's CVE identifiers, or None when none has a score."""
    return epss_group_score([fields["id"], *fields["aliases"]], scores)


def group_epss_percentile(
    fields: dict[str, Any], scores: dict[str, float], percentiles: dict[str, float]
) -> float | None:
    """The percentile of the CVE that sets the group's EPSS, or None when unscored."""
    rank = epss_group_rank([fields["id"], *fields["aliases"]], scores, percentiles)
    return rank[1] if rank else None


def _exploitation_primary(fields: dict[str, Any], exploitation: dict[str, Any]) -> tuple[int, float, float]:
    """KEV listed first, then the highest EPSS of the group's CVEs, then rescored CVSS."""
    kev = 1 if "KEV" in evidence_sources(fields, exploitation["evidence"]) else 0
    epss = group_epss(fields, exploitation["epss"])
    return kev, EPSS_WITHOUT_SCORE if epss is None else epss, fields["rescored_score"]


def _task_group_sort_key(
    row: dict[str, Any], sort_by: str, exploitation: dict[str, Any] | None = None,
) -> tuple[Any, str]:
    fields = row["fields"]
    if sort_by == "exploitation":
        primary: Any = _exploitation_primary(fields, exploitation or _exploitation_context())
    elif sort_by == "analysis":
        primary: Any = ANALYSIS_STATE_ORDER.get(fields["technical_state"], 99)
    elif sort_by == "component":
        primary = min(fields["component_names_lower"], default="")
    elif sort_by == "tags":
        primary = fields["first_tag"]
    elif sort_by == "severity":
        primary = -fields["base_severity_rank"]
    elif sort_by == "rescored-severity":
        primary = -fields["rescored_severity_rank"]
    elif sort_by == "score":
        primary = fields["base_score"]
    elif sort_by == "rescored":
        primary = fields["rescored_score"]
    elif sort_by == "id":
        primary = fields["id"]
    else:
        primary = ""
    return primary, fields["id"]


def _empty_lifecycle_counts() -> dict[str, int]:
    return {
        "OPEN": 0,
        "ASSESSED": 0,
        "ASSESSED_LEGACY": 0,
        "INCOMPLETE": 0,
        "INCONSISTENT": 0,
        "NEEDS_APPROVAL": 0,
        "READY_FOR_APPROVAL": 0,
    }


def _empty_analysis_counts() -> dict[str, int]:
    return {
        "EXPLOITABLE": 0,
        "IN_TRIAGE": 0,
        "NOT_SET": 0,
        "RESOLVED": 0,
        "FALSE_POSITIVE": 0,
        "NOT_AFFECTED": 0,
    }


def _empty_dependency_counts() -> dict[str, int]:
    return {"direct": 0, "transitive": 0, "unknown": 0}










def _empty_assessment_restore_counts() -> dict[str, int]:
    return {
        "WITH_RESTORE": 0,
        "RECOVERABLE": 0,
        "AMBIGUOUS": 0,
        "NO_HISTORY": 0,
    }


def _empty_inconsistency_reason_counts() -> dict[str, int]:
    return {reason: 0 for reason in INCONSISTENCY_REASONS}


def _increment(counts: dict[str, int], key: str) -> None:
    counts[key] = counts.get(key, 0) + 1


def _normalized_upper_tuple(values: list[str]) -> tuple[str, ...]:
    return tuple(
        sorted(
            str(value or "").strip().upper()
            for value in values
            if str(value or "").strip()
        )
    )


def _normalized_lower_tuple(values: list[str]) -> tuple[str, ...]:
    return tuple(sorted(_lower(value) for value in values if _lower(value)))


def _normalized_upper_set(values: list[str]) -> set[str]:
    return {
        str(value or "").strip().upper()
        for value in values
        if str(value or "").strip()
    }


def _normalized_lower_set(values: list[str]) -> set[str]:
    return {_lower(value) for value in values if _lower(value)}




def _normalized_team_aliases(
    values: dict[str, str] | None,
) -> dict[str, str]:
    result: dict[str, str] = {}
    for alias, raw_primary in (values or {}).items():
        normalized_alias = _lower(alias)
        primary = str(raw_primary or "").strip()
        if normalized_alias and primary:
            result[normalized_alias] = primary
    return result


def _normalized_team_groups(
    values: dict[str, list[str]] | None,
) -> dict[str, tuple[str, ...]]:
    result: dict[str, tuple[str, ...]] = {}
    for raw_group, raw_members in (values or {}).items():
        group = str(raw_group or "").strip()
        if not group or not isinstance(raw_members, list):
            continue
        members = tuple(
            sorted({_lower(member) for member in raw_members if _lower(member)})
        )
        if members:
            result[group] = members
    return result


def _normalized_team_group_structure(
    values: dict[str, dict[str, list[str]]] | None,
) -> dict[str, dict[str, tuple[str, ...]]]:
    result: dict[str, dict[str, tuple[str, ...]]] = {}
    for raw_group, raw_definition in (values or {}).items():
        group = str(raw_group or "").strip()
        if not group or not isinstance(raw_definition, dict):
            continue
        result[group] = {
            "teams": tuple(
                str(team or "").strip()
                for team in raw_definition.get("teams") or []
                if str(team or "").strip()
            ),
            "groups": tuple(
                str(child or "").strip()
                for child in raw_definition.get("groups") or []
                if str(child or "").strip()
            ),
        }
    return result


def _team_group_structure_cache_key(
    values: dict[str, dict[str, list[str]]] | None,
) -> tuple[Any, ...]:
    normalized = _normalized_team_group_structure(values)
    return tuple(
        sorted(
            (
                group,
                definition["teams"],
                definition["groups"],
            )
            for group, definition in normalized.items()
        )
    )




def _build_counts(rows: list[dict[str, Any]]) -> dict[str, Any]:
    original_severity_counts = dict.fromkeys(SEVERITIES, 0)
    ssvc_counts = dict.fromkeys(SSVC_FILTER_VALUES, 0)
    lifecycle_counts = _empty_lifecycle_counts()
    analysis_counts = _empty_analysis_counts()
    dependency_counts = _empty_dependency_counts()
    ids: dict[str, int] = {}
    versions: dict[str, int] = {}
    tags: dict[str, int] = {}
    assignees: dict[str, int] = {}
    components: dict[str, int] = {}
    cvss_version_mismatch = 0
    not_rescored = 0
    new_findings = 0
    awaiting_review = 0
    changes_requested = 0
    mcp_assessments = 0
    non_compliant = 0
    assessment_restore_counts = _empty_assessment_restore_counts()
    inconsistency_reason_counts = _empty_inconsistency_reason_counts()

    for row in rows:
        fields = row["fields"]
        _increment(original_severity_counts, fields["original_severity"])
        _increment(ssvc_counts, fields["ssvc"])
        if fields["lifecycle"] == "OPEN":
            lifecycle_counts["OPEN"] += 1
        if fields["lifecycle"] in lifecycle_counts and fields["lifecycle"] not in {
            "OPEN",
            "NEEDS_APPROVAL",
        }:
            lifecycle_counts[fields["lifecycle"]] += 1
        if fields["lifecycle"] == "ASSESSED_LEGACY":
            lifecycle_counts["ASSESSED"] += 1
        if fields["is_pending"]:
            lifecycle_counts["NEEDS_APPROVAL"] += 1
        if fields["is_approval_ready"]:
            lifecycle_counts["READY_FOR_APPROVAL"] += 1

        _increment(analysis_counts, fields["technical_state"])
        relationship_key = fields["dependency_relationship"].lower()
        if relationship_key in dependency_counts:
            dependency_counts[relationship_key] += 1
        if fields["cvss_version_mismatch"]:
            cvss_version_mismatch += 1
        if fields["not_rescored"]:
            not_rescored += 1
        if fields["non_compliant"]:
            non_compliant += 1
        if fields["mcp_assessment_teams_lower"]:
            mcp_assessments += 1
        if fields["changes_requested_teams_lower"]:
            changes_requested += 1
        if fields["has_new_findings"]:
            new_findings += 1
        if fields["is_pending"]:
            awaiting_review += 1
        if fields["assessment_restore_count"] > 0:
            assessment_restore_counts["WITH_RESTORE"] += 1
            status = str(fields.get("assessment_restore_status") or "").upper()
            if status == "RECOVERABLE":
                assessment_restore_counts["RECOVERABLE"] += 1
            elif status == "AMBIGUOUS":
                assessment_restore_counts["AMBIGUOUS"] += 1
            elif status == "NO_HISTORY":
                assessment_restore_counts["NO_HISTORY"] += 1
        for reason in fields["inconsistency_reasons"]:
            _increment(inconsistency_reason_counts, reason)

        seen_ids = set()
        for identifier in [fields["id"], *fields["aliases"]]:
            key = str(identifier or "").strip()
            normalized = _lower(key)
            if not key or normalized in seen_ids:
                continue
            seen_ids.add(normalized)
            _increment(ids, key)
        for version in fields["versions"]:
            _increment(versions, version)
        for tag in fields["tags"]:
            _increment(tags, tag)
        for assignee in fields["assignees"]:
            _increment(assignees, assignee)
        for component in fields["component_names"]:
            _increment(components, component)

    return {
        "total": len(rows),
        "original_severity": original_severity_counts,
        "ssvc": ssvc_counts,
        "lifecycle": lifecycle_counts,
        "analysis": analysis_counts,
        "dependency_relationship": dependency_counts,
        "cvss_version_mismatch": cvss_version_mismatch,
        "not_rescored": not_rescored,
        "new_findings": new_findings,
        "reopen_reason": {code: sum(code in row["fields"].get("reopen_reasons", []) for row in rows)
                          for code in ("assessment_changed", "assessment_cleared", "team_removed", "changes_requested", "resubmitted", "unknown")},
        "reopened": sum(bool(row["fields"].get("reopened")) for row in rows),
        "awaiting_review": awaiting_review,
        "changes_requested": changes_requested,
        "mcp_assessments": mcp_assessments,
        "non_compliant": non_compliant,
        "ids": ids,
        "versions": versions,
        "tags": tags,
        "assignees": assignees,
        "components": components,
        "team_tags": _team_tag_counts(rows),
        "assessment_restore": assessment_restore_counts,
        "inconsistency_reason": inconsistency_reason_counts,
    }


def _canonical_assessed_teams(
    fields: dict[str, Any], team_aliases: dict[str, str],
) -> set[str]:
    # A recorded General decision, or a closed vulnerability, stands for
    # every owner without a block of its own
    # (docs/assessment-model.md#per-team-status).
    teams = set(fields["assessed_teams_lower"])
    if fields["covers_all_teams"]:
        teams.update(_lower(team) for team in fields["tags"])
    requested = {
        _lower(team_aliases.get(team, team))
        for team in fields.get("changes_requested_teams_lower", ())
    }
    return {
        _lower(team_aliases.get(team, team))
        for team in teams
    } - requested


def _team_count_rows(
    rows: list[dict[str, Any]], versions: set[str],
    selected: set[str], aliases: dict[str, str],
) -> list[dict[str, Any]]:
    selected = {_lower(aliases.get(team, team)) for team in selected}
    scoped = []
    for row in rows:
        fields = row["fields"]
        ownership = fields["team_tags_by_version"]
        tags = (
            set().union(*(ownership.get(version, set()) for version in versions))
            if versions and ownership is not None else set(fields["tags_lower"])
        )
        scoped.append({**row, "fields": {
            **fields, "tags": [
                tag for tag in fields["tags"] if _lower(tag) in tags
                and (not selected or _lower(aliases.get(_lower(tag), tag)) in selected)
            ],
        }})
    return scoped


def _team_tag_counts(
    rows: list[dict[str, Any]],
    team_aliases: dict[str, str] | None = None,
    *,
    canonical: bool = False,
) -> dict[str, dict[str, int]]:
    aliases = team_aliases or {}
    counts: dict[str, dict[str, int]] = {}
    for row in rows:
        fields = row["fields"]
        assessed = _canonical_assessed_teams(fields, aliases)
        seen: set[str] = set()
        for team in fields["tags"]:
            canonical_team = aliases.get(_lower(team), team)
            key = canonical_team if canonical else team
            if not key or _lower(key) in seen:
                continue
            seen.add(_lower(key))
            team_counts = counts.setdefault(
                key,
                {"open": 0, "assessed": 0},
            )
            count_key = "assessed" if _lower(canonical_team) in assessed else "open"
            team_counts[count_key] += 1
    return counts


def _team_group_counts(
    rows: list[dict[str, Any]],
    team_aliases: dict[str, str],
    team_groups: dict[str, tuple[str, ...]],
) -> dict[str, dict[str, int]]:
    counts = {
        group: {"open": 0, "assessed": 0}
        for group in team_groups
    }
    if not counts:
        return counts

    member_sets = {
        group: set(members)
        for group, members in team_groups.items()
    }
    for row in rows:
        fields = row["fields"]
        canonical_teams = {
            _lower(team_aliases.get(_lower(team), team))
            for team in fields["tags"]
            if _lower(team_aliases.get(_lower(team), team))
        }
        if not canonical_teams:
            continue
        assessed = _canonical_assessed_teams(fields, team_aliases)
        for group, members in member_sets.items():
            responsible = canonical_teams.intersection(members)
            if responsible:
                count_key = "open" if responsible - assessed else "assessed"
                counts[group][count_key] += 1
    return counts


def _copy_counts(counts: dict[str, Any]) -> dict[str, Any]:
    return {
        **counts,
        "reopen_reason": dict(counts.get("reopen_reason", {})),
        "original_severity": dict(counts.get("original_severity", {})),
        "ssvc": dict(counts.get("ssvc", {})),
        "lifecycle": dict(counts.get("lifecycle", {})),
        "inconsistency_reason": dict(counts.get("inconsistency_reason", {})),
        "analysis": dict(counts.get("analysis", {})),
        "dependency_relationship": dict(counts.get("dependency_relationship", {})),
        "ids": dict(counts.get("ids", {})),
        "versions": dict(counts.get("versions", {})),
        "tags": dict(counts.get("tags", {})),
        "assignees": dict(counts.get("assignees", {})),
        "components": dict(counts.get("components", {})),
        "team_tags": {
            team: dict(values)
            for team, values in (counts.get("team_tags") or {}).items()
            if isinstance(values, dict)
        },
        "assessment_restore": dict(counts.get("assessment_restore", {})),
    }






def _add_dynamic_counts(
    counts: dict[str, Any],
    rows: list[dict[str, Any]],
    *,
    team_aliases: dict[str, str],
    team_groups: dict[str, tuple[str, ...]],
    team_group_structure: dict[str, dict[str, tuple[str, ...]]],
    cutoff_end_ms: int | None = None,
    cutoff_mode: str = CUTOFF_MODE_BEFORE,
    cutoff_basis: str = DEFAULT_CUTOFF_BASIS,
    cutoff_range_start_ms: int | None = None,
    cutoff_range_end_ms: int | None = None,
    cutoff_versions: set[str] | None = None,
    team_versions: set[str] | None = None,
    selected_teams: set[str] | None = None,
) -> dict[str, Any]:
    result = _copy_counts(counts)
    cutoff_count = 0
    cutoff_unknown_count = 0
    team_rows = (
        _team_count_rows(rows, team_versions or set(), selected_teams or set(), team_aliases)
        if team_versions or selected_teams else rows
    )
    if team_aliases or team_versions or selected_teams:
        result["team_tags"] = _team_tag_counts(team_rows, team_aliases)
    result["canonical_team_tags"] = (
        {
            team: dict(values)
            for team, values in (result.get("team_tags") or {}).items()
        }
        if not team_aliases
        else _team_tag_counts(team_rows, team_aliases, canonical=True)
    )
    result["team_groups"] = _team_group_counts(
        team_rows,
        team_aliases,
        team_groups,
    )
    selected_canonical = {_lower(team_aliases.get(team, team)) for team in selected_teams or set()}
    visible_groups = {
        group for group, members in team_groups.items()
        if not selected_canonical or selected_canonical.intersection(members)
    }
    if selected_canonical:
        result["team_groups"] = {
            group: values for group, values in result["team_groups"].items()
            if group in visible_groups
        }
    result["team_group_structure"] = {
        group: {
            "teams": [team for team in definition["teams"]
                      if not selected_canonical or _lower(team_aliases.get(_lower(team), team)) in selected_canonical],
            "groups": [child for child in definition["groups"]
                       if not selected_canonical or child in visible_groups],
        }
        for group, definition in team_group_structure.items()
        if not selected_canonical or group in visible_groups
    }

    if (
        cutoff_end_ms is None
        and cutoff_range_start_ms is None
        and cutoff_range_end_ms is None
    ):
        result["cutoff"] = cutoff_count
        result["cutoff_unknown"] = cutoff_unknown_count
        return result

    for row in rows:
        fields = row["fields"]
        if cutoff_end_ms is not None or (cutoff_range_start_ms is not None and cutoff_range_end_ms is not None):
            status = _cutoff_status(
                fields, cutoff_end_ms, cutoff_mode, cutoff_versions, cutoff_basis,
                cutoff_range_start_ms, cutoff_range_end_ms,
            )
            if status is not None:
                cutoff_count += 1
            if status == "unknown":
                cutoff_unknown_count += 1

    result["cutoff"] = cutoff_count
    result["cutoff_unknown"] = cutoff_unknown_count
    return result


# Serialize snapshot publication and capture with assessment patches. Expensive
# field extraction and counting run outside this shared critical section.
TASK_SNAPSHOT_REFRESH_LOCK = threading.RLock()


def build_task_group_query_index(
    groups: list[dict[str, Any]], *, previous_rows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    previous = previous_rows or []
    rows = []
    for i, group in enumerate(groups):
        # Reopening fields are replaced when the request context loads.
        # Keep a separate fields dict for readers of each index generation.
        if i < len(previous) and previous[i].get("source", previous[i]["group"]) is group:
            fields = previous[i]["fields"].copy()
        else:
            fields = _group_list_fields(group)
        rows.append({"group": group, "fields": fields})
    team_indices: dict[str, array] = {}
    for row_index, row in enumerate(rows):
        for team in set(row["fields"]["tags_lower"]):
            team_indices.setdefault(team, array("I")).append(row_index)
    return {
        "_context_token": object(),
        "version": TASK_GROUP_QUERY_INDEX_VERSION,
        "rows": rows,
        "total": len(groups),
        "counts": _build_counts(rows),
        "team_indices": team_indices,
        "query_cache": {},
        "sort_cache": {},
        "_query_inflight": {},
        "_sort_inflight": {},
        "_cache_lock": threading.RLock(),
    }


def _is_task_group_query_index(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and value.get("version") == TASK_GROUP_QUERY_INDEX_VERSION
        and isinstance(value.get("rows"), list)
        and isinstance(value.get("total"), int)
        and isinstance(value.get("counts"), dict)
    )


def invalidate_patched_index(task: dict[str, Any]) -> None:
    """Assessment patches replace whole groups under TASK_SNAPSHOT_REFRESH_LOCK."""
    previous = task.pop("_group_query_index", None)
    if task.get("status") == "completed" and _is_task_group_query_index(previous):
        task["_previous_query_rows"] = previous["rows"]
    task["_query_generation"] = task.get("_query_generation", 0) + 1


def get_or_build_task_group_query_index(
    task: dict[str, Any], *, cache_only: bool = False,
) -> dict[str, Any] | None:
    existing = task.get("_group_query_index")
    if _is_task_group_query_index(existing):
        return existing
    if cache_only:
        return None

    # Only one reader rebuilds this task. A save can still proceed while
    # readers work with the consistent list captured before that save.
    with task.setdefault("_index_build_lock", threading.Lock()):
        with TASK_SNAPSHOT_REFRESH_LOCK:
            existing = task.get("_group_query_index")
            if _is_task_group_query_index(existing):
                return existing
            source = task.get("result")
            groups = list(source) if isinstance(source, list) else []
            generation = task.get("_query_generation", 0)
            previous = task.get("_previous_query_rows")
        index = build_task_group_query_index(groups, previous_rows=previous)
        with TASK_SNAPSHOT_REFRESH_LOCK:
            if task.get("result") is source and task.get("_query_generation", 0) == generation:
                task.pop("_previous_query_rows", None)
                task.setdefault("_group_query_index", index)
        return index


def _query_cache_key(
    *,
    q: str,
    lifecycle: list[str],
    inconsistency_reason: list[str],
    found_by: list[str],
    analysis: list[str],
    original_severity: list[str],
    ssvc: list[str],
    tag: str,
    team: str,
    vuln_id: str,
    component: str,
    product_component: str = "",
    assignee: str,
    dependency: list[str],
    versions: list[str],
    cvss_mismatch: bool,
    not_rescored: bool = False,
    new_findings: bool = False,
    reopen_reason: str = "",
    reopened: bool = False,
    awaiting_review: bool = False,
    changes_requested: bool = False,
    mcp_assessments: bool = False,
    non_compliant: bool = False,
    cutoff_end_ms: int | None = None,
    cutoff_mode: str = CUTOFF_MODE_BEFORE,
    cutoff_basis: str = DEFAULT_CUTOFF_BASIS,
    cutoff_range_start_ms: int | None = None,
    cutoff_range_end_ms: int | None = None,
    team_aliases: dict[str, str],
    team_groups: dict[str, list[str]],
    team_group_structure: dict[str, dict[str, list[str]]],
    dynamic_context_key: str,
    sort_by: str,
    sort_order: str,
) -> tuple[Any, ...]:
    dynamic_parts: tuple[Any, ...] = (
        ("context", dynamic_context_key)
        if dynamic_context_key
        else (
            tuple(sorted(_normalized_team_aliases(team_aliases).items())),
            tuple(sorted(_normalized_team_groups(team_groups).items())),
            _team_group_structure_cache_key(team_group_structure),
        )
    )
    return (
        _lower(q),
        _normalized_upper_tuple(lifecycle),
        _normalized_upper_tuple(inconsistency_reason),
        _normalized_lower_tuple(found_by),
        _normalized_upper_tuple(analysis),
        _normalized_upper_tuple(original_severity),
        _normalized_upper_tuple(ssvc),
        _lower(tag),
        _lower(team),
        _lower(vuln_id),
        _lower(component),
        _lower(product_component),
        _lower(assignee),
        _normalized_upper_tuple(dependency),
        _normalized_lower_tuple(versions),
        bool(cvss_mismatch),
        bool(not_rescored),
        bool(new_findings),
        reopen_reason,
        bool(reopened),
        bool(awaiting_review),
        bool(changes_requested),
        bool(mcp_assessments),
        bool(non_compliant),
        cutoff_end_ms,
        cutoff_mode if cutoff_end_ms is not None or cutoff_range_start_ms is not None else None,
        cutoff_basis if cutoff_end_ms is not None or cutoff_range_start_ms is not None else None,
        cutoff_range_start_ms,
        cutoff_range_end_ms,
        *dynamic_parts,
        sort_by,
        sort_order,
    )


def _get_query_cache(index: dict[str, Any]) -> dict[tuple[Any, ...], dict[str, Any]]:
    cache = index.setdefault("query_cache", {})
    return cache if isinstance(cache, dict) else {}


def _get_cache_lock(index: dict[str, Any]) -> threading.RLock:
    lock = index.get("_cache_lock")
    if lock is not None:
        return lock
    return index.setdefault("_cache_lock", threading.RLock())


def _reserve_query_cache_entry(
    index: dict[str, Any],
    key: tuple[Any, ...],
    *,
    require_counts: bool,
    cache_only: bool = False,
) -> tuple[dict[str, Any] | None, Future[dict[str, Any]], bool] | None:
    lock = _get_cache_lock(index)
    with lock:
        cache = _get_query_cache(index)
        cached = cache.get(key)
        if cache_only and (cached is None or (require_counts and cached.get("counts") is None)):
            return None
        cache.pop(key, None)
        if cached is not None:
            if not require_counts or cached.get("counts") is not None:
                cache[key] = cached
                completed: Future[dict[str, Any]] = Future()
                completed.set_result(cached)
                return cached, completed, False

        inflight = index.setdefault("_query_inflight", {})
        pending = inflight.get(key)
        if pending is not None:
            return None, pending, False

        pending = Future()
        inflight[key] = pending
        # A count-less page already contains the expensive filtered/sorted
        # indices. Let the owner reuse those indices while it adds the facets.
        return cached, pending, True


def _complete_query_cache_entry(
    index: dict[str, Any],
    key: tuple[Any, ...],
    pending: Future[dict[str, Any]],
    entry: dict[str, Any],
) -> None:
    lock = _get_cache_lock(index)
    with lock:
        cache = _get_query_cache(index)
        _remember_query_cache_entry(cache, key, entry)
        index.get("_query_inflight", {}).pop(key, None)
        pending.set_result(entry)


def _fail_query_cache_entry(
    index: dict[str, Any],
    key: tuple[Any, ...],
    pending: Future[dict[str, Any]],
    exc: BaseException,
) -> None:
    lock = _get_cache_lock(index)
    with lock:
        index.get("_query_inflight", {}).pop(key, None)
        pending.set_exception(exc)


def _sorted_row_indices(
    index: dict[str, Any],
    sort_by: str,
    sort_order: str,
    exploitation: dict[str, Any] | None = None,
) -> array:
    # KEV and EPSS change without changing the index, so their order is keyed by
    # revision; only the current revision is kept.
    key = (sort_by, sort_order, exploitation["revision"]) if sort_by == "exploitation" else (sort_by, sort_order)
    lock = _get_cache_lock(index)
    with lock:
        sort_cache = index.setdefault("sort_cache", {})
        cached = sort_cache.get(key)
        if cached is not None:
            return cached
        sort_inflight = index.setdefault("_sort_inflight", {})
        pending = sort_inflight.get(key)
        owns_reservation = pending is None
        if owns_reservation:
            pending = Future()
            sort_inflight[key] = pending

    if not owns_reservation:
        return pending.result()

    try:
        rows = index["rows"]
        sorted_indices = array(
            "I",
            sorted(
                range(len(rows)),
                key=lambda row_index: _task_group_sort_key(rows[row_index], sort_by, exploitation),
                reverse=sort_order != "asc",
            ),
        )
        with lock:
            if sort_by == "exploitation":
                for stale in [k for k in sort_cache if k[0] == "exploitation" and k != key]:
                    del sort_cache[stale]
            existing = sort_cache.setdefault(key, sorted_indices)
            sort_inflight.pop(key, None)
            pending.set_result(existing)
        return existing
    except BaseException as exc:
        with lock:
            sort_inflight.pop(key, None)
            pending.set_exception(exc)
        raise


def _remember_query_cache_entry(
    cache: dict[tuple[Any, ...], dict[str, Any]],
    key: tuple[Any, ...],
    entry: dict[str, Any],
) -> None:
    indices = entry.get("indices")
    if not isinstance(indices, array):
        indices = array("I", indices or [])
        entry["indices"] = indices
    entry["_weight"] = (
        len(indices) * indices.itemsize
        + len(
            json.dumps(
                entry.get("counts") or {},
                separators=(",", ":"),
                default=str,
            ).encode("utf-8")
        )
    )
    if key in cache:
        cache.pop(key, None)
    cache[key] = entry

    try:
        entry_limit = max(
            1,
            int(
                os.getenv(
                    "MOSA_GROUP_QUERY_CACHE_ENTRIES",
                    str(TASK_GROUP_QUERY_CACHE_LIMIT),
                )
            ),
        )
    except (TypeError, ValueError):
        entry_limit = TASK_GROUP_QUERY_CACHE_LIMIT
    try:
        byte_limit = max(
            1,
            int(
                os.getenv(
                    "MOSA_GROUP_QUERY_CACHE_BYTES",
                    str(TASK_GROUP_QUERY_CACHE_MAX_BYTES),
                )
            ),
        )
    except (TypeError, ValueError):
        byte_limit = TASK_GROUP_QUERY_CACHE_MAX_BYTES

    total_weight = sum(int(value.get("_weight") or 0) for value in cache.values())
    while len(cache) > 1 and (
        len(cache) > entry_limit or total_weight > byte_limit
    ):
        oldest = cache.pop(next(iter(cache)))
        total_weight -= int(oldest.get("_weight") or 0)


def query_task_groups(
    groups_or_index: list[dict[str, Any]] | dict[str, Any],
    *,
    q: str,
    lifecycle: list[str],
    analysis: list[str],
    tag: str,
    vuln_id: str,
    component: str,
    product_component: str = "",
    assignee: str,
    dependency: list[str],
    versions: list[str],
    version_ranges: list[str] | None = None,
    cvss_mismatch: bool,
    not_rescored: bool = False,
    new_findings: bool = False,
    reopen_reason: str = "",
    reopened: bool = False,
    awaiting_review: bool = False,
    changes_requested: bool = False,
    mcp_assessments: bool = False,
    non_compliant: bool = False,
    cutoff: str = "",
    cutoff_mode: str = CUTOFF_MODE_BEFORE,
    # Empty: published (attributed for the retired parameters).
    cutoff_basis: str = "",
    cutoff_start: str = "",
    cutoff_end: str = "",
    # Retired (ADR 0015): read as ``cutoff=<N>d`` when no cutoff is given.
    attributed_before_days: int | None = None,
    attribution_mode: str = "older",
    sort_by: str,
    sort_order: str,
    offset: int,
    limit: int,
    cursor: str = "",
    team_aliases: dict[str, str] | None = None,
    team_groups: dict[str, list[str]] | None = None,
    team_group_structure: dict[str, dict[str, list[str]]] | None = None,
    inconsistency_reason: list[str] | None = None,
    found_by: list[str] | None = None,
    original_severity: list[str] | None = None,
    ssvc: list[str] | None = None,
    evidence: list[str] | None = None,
    flags: list[str] | None = None,
    team: str = "",
    teams: list[str] | None = None,
    team_assessment: str = "ANY",
    include_counts: bool = True,
    dynamic_context_key: str = "",
    cache_only: bool = False,
) -> dict[str, Any] | None:
    ranges = parse_project_version_ranges(version_ranges or [])
    effective_offset = decode_task_group_cursor(cursor) if cursor else offset
    cutoff, normalized_mode, basis = resolve_cutoff(
        cutoff, cutoff_mode, attributed_before_days, attribution_mode,
        cutoff_basis,
    )
    end_ms = _cutoff_end_ms(cutoff)
    range_start_ms = _cutoff_range_start_ms(cutoff_start)
    range_end_ms = _cutoff_range_end_ms(cutoff_end)
    if (range_start_ms is None) != (range_end_ms is None):
        raise ValueError("cutoff_start and cutoff_end must be supplied together")
    if range_start_ms is not None and range_end_ms is not None and range_end_ms <= range_start_ms:
        raise ValueError("cutoff_end must be on or after cutoff_start")
    if range_start_ms is not None:
        if normalized_mode != "between":
            raise ValueError("cutoff_mode must be 'between' when cutoff_start and cutoff_end are supplied")
        if cutoff:
            raise ValueError("cutoff cannot be combined with cutoff_start and cutoff_end")
        cutoff = ""
        end_ms = None
    elif normalized_mode == "between":
        raise ValueError("cutoff_start and cutoff_end are required for cutoff_mode 'between'")
    if _is_task_group_query_index(groups_or_index):
        index = groups_or_index
    elif cache_only:
        return None
    else:
        groups = groups_or_index if isinstance(groups_or_index, list) else []
        index = build_task_group_query_index(groups)
    rows = index["rows"]
    evidence_snapshot = get_ssvc_enrichment_service().filter_snapshot()
    exploitation = _exploitation_context()
    evidence_set = _normalized_upper_set(evidence or [])
    flag_set = _normalized_upper_set(flags or [])

    @cache
    def flags_for(index):
        return _card_flags(rows[index]["fields"], evidence_snapshot)

    cache_key = _query_cache_key(
        q=q,
        lifecycle=lifecycle,
        inconsistency_reason=inconsistency_reason or [],
        found_by=found_by or [],
        analysis=analysis,
        original_severity=original_severity or [],
        ssvc=ssvc or [],
        tag=tag,
        team=team,
        vuln_id=vuln_id,
        component=component,
        product_component=product_component,
        assignee=assignee,
        dependency=dependency,
        versions=versions,
        cvss_mismatch=cvss_mismatch,
        not_rescored=not_rescored,
        new_findings=new_findings,
        reopen_reason=reopen_reason,
        reopened=reopened,
        awaiting_review=awaiting_review,
        changes_requested=changes_requested,
        mcp_assessments=mcp_assessments,
        non_compliant=non_compliant,
        cutoff_end_ms=end_ms,
        cutoff_mode=normalized_mode,
        cutoff_basis=basis,
        cutoff_range_start_ms=range_start_ms,
        cutoff_range_end_ms=range_end_ms,
        team_aliases=team_aliases or {},
        team_groups=team_groups or {},
        team_group_structure=team_group_structure or {},
        dynamic_context_key=dynamic_context_key,
        sort_by=sort_by,
        sort_order=sort_order,
    )
    selected_teams = _normalized_lower_set([*(teams or []), *([team] if team else [])])
    team_assessment = str(team_assessment or "ANY").upper() if selected_teams else "ANY"
    cache_key += (tuple(sorted(flag_set)),)
    cache_key += (tuple(sorted(set(ranges))),)
    cache_key += (tuple(sorted(evidence_set)), evidence_snapshot["revision"], exploitation["revision"], team_assessment, tuple(sorted(selected_teams)))
    while True:
        reservation = _reserve_query_cache_entry(
            index,
            cache_key,
            require_counts=include_counts,
            cache_only=cache_only,
        )
        if reservation is None:
            return None
        cached, pending, owns_reservation = reservation
        if cached is not None or owns_reservation:
            break
        completed = pending.result()
        if not include_counts or completed.get("counts") is not None:
            cached = completed
            break

    if cached and not owns_reservation:
        filtered_indices = cached["indices"]
        counts = cached["counts"]
    else:
        try:
            q_terms = _search_terms(q)
            lifecycle_set = _normalized_upper_set(lifecycle)
            inconsistency_reason_set = _normalized_upper_set(
                inconsistency_reason or []
            )
            found_by_set = _normalized_lower_set(found_by or [])
            analysis_set = _normalized_upper_set(analysis)
            original_severity_set = _normalized_upper_set(original_severity or [])
            ssvc_set = _normalized_upper_set(ssvc or [])
            tag_terms = _search_terms(tag)
            team_filter = _lower(team)
            vuln_id_terms = _search_terms(vuln_id)
            product_component_terms = tuple(_lower(product_component).split())
            component_terms = _search_terms(component)
            assignee_terms = _search_terms(assignee)
            dependency_set = _normalized_upper_set(dependency)
            exact_versions = _normalized_lower_set(versions)
            version_set = exact_versions or None
            if ranges:
                version_set = exact_versions | project_versions_in_ranges(index["counts"]["versions"], ranges)
            normalized_team_aliases = _normalized_team_aliases(team_aliases)
            normalized_team_groups = _normalized_team_groups(team_groups)
            normalized_team_group_structure = (
                _normalized_team_group_structure(team_group_structure)
            )
            has_filter_predicates = bool(
                q_terms
                or lifecycle_set
                or inconsistency_reason_set
                or found_by_set
                or analysis_set
                or original_severity_set
                or ssvc_set
                or flag_set
                or evidence_set
                or tag_terms
                or selected_teams
                or team_assessment != "ANY"
                or vuln_id_terms
                or product_component_terms
                or component_terms
                or assignee_terms
                or dependency_set
                or version_set is not None
                or cvss_mismatch
                or not_rescored
                or new_findings
                or reopen_reason
                or reopened
                or awaiting_review
                or changes_requested
                or mcp_assessments
                or non_compliant
                or end_ms is not None
                or range_start_ms is not None
            )
            match_options = dict(
                team_aliases=normalized_team_aliases,
                selected_teams=selected_teams,
                team_assessment=team_assessment,
                q_terms=q_terms,
                lifecycle=lifecycle_set,
                inconsistency_reason=inconsistency_reason_set,
                found_by=found_by_set,
                analysis=analysis_set,
                original_severity=original_severity_set,
                ssvc=ssvc_set,
                tag_terms=tag_terms,
                team=team_filter,
                vuln_id_terms=vuln_id_terms,
                component_terms=component_terms,
                product_component_terms=product_component_terms,
                assignee_terms=assignee_terms,
                dependency=dependency_set,
                versions=version_set,
                cvss_mismatch=cvss_mismatch,
                not_rescored=not_rescored,
                new_findings=new_findings,
                reopen_reason=reopen_reason,
                reopened=reopened,
                awaiting_review=awaiting_review,
                changes_requested=changes_requested,
                mcp_assessments=mcp_assessments,
                non_compliant=non_compliant,
                cutoff_end_ms=end_ms,
                cutoff_mode=normalized_mode,
                cutoff_basis=basis,
                cutoff_range_start_ms=range_start_ms,
                cutoff_range_end_ms=range_end_ms,
            )
            candidate_indices = range(len(rows))
            if selected_teams:
                canonical_teams = {
                    _lower(normalized_team_aliases.get(team, team))
                    for team in selected_teams
                }
                candidate_indices = sorted({
                    row_index
                    for tag, indices in index.get("team_indices", {}).items()
                    if _lower(normalized_team_aliases.get(tag, tag)) in canonical_teams
                    for row_index in indices
                })
            if cached is not None:
                filtered_indices = cached["indices"]
            elif has_filter_predicates:
                matching_indices = [
                    row_index
                    for row_index in candidate_indices
                    if (not evidence_set or evidence_set.intersection(evidence_sources(rows[row_index]["fields"], evidence_snapshot)))
                    and (not flag_set or flag_set.intersection(flags_for(row_index)))
                    and _matches_task_group_fields(rows[row_index]["fields"], **match_options)
                ]
                matching_indices.sort(
                    key=lambda row_index: _task_group_sort_key(
                        rows[row_index],
                        sort_by,
                        exploitation,
                    ),
                    reverse=sort_order != "asc",
                )
                filtered_indices = array("I", matching_indices)
            else:
                filtered_indices = _sorted_row_indices(
                    index,
                    sort_by,
                    sort_order,
                    exploitation,
                )
            counts = None
            if include_counts:
                all_counts = _add_dynamic_counts(
                    index["counts"],
                    rows,
                    team_aliases=normalized_team_aliases,
                    team_groups=normalized_team_groups,
                    team_group_structure=normalized_team_group_structure,
                    cutoff_end_ms=end_ms,
                    cutoff_mode=normalized_mode,
                    cutoff_basis=basis,
                    cutoff_range_start_ms=range_start_ms,
                    cutoff_range_end_ms=range_end_ms,
                )
                if len(filtered_indices) == len(rows) and not version_set and not selected_teams:
                    filtered_counts = all_counts
                else:
                    filtered_rows = [rows[index] for index in filtered_indices]
                    filtered_counts = _add_dynamic_counts(
                        _build_counts(filtered_rows),
                        filtered_rows,
                        team_aliases=normalized_team_aliases,
                        team_groups=normalized_team_groups,
                        team_group_structure=normalized_team_group_structure,
                        cutoff_end_ms=end_ms,
                        cutoff_mode=normalized_mode,
                        cutoff_basis=basis,
                        cutoff_range_start_ms=range_start_ms,
                        cutoff_range_end_ms=range_end_ms,
                        cutoff_versions=version_set,
                        team_versions=version_set,
                        selected_teams=selected_teams,
                    )
                for target, count_rows in [
                    (all_counts, rows),
                    (filtered_counts, [rows[i] for i in filtered_indices]),
                ]:
                    coverage_counts = {"MISSING": 0, "DOCUMENTED": 0}
                    for row in count_rows if selected_teams else ():
                        status = _team_assessment_status(
                            row["fields"], selected_teams, normalized_team_aliases,
                        )
                        if status:
                            coverage_counts[status] += 1
                    target["team_assessment"] = coverage_counts
                def flag_counts(indices):
                    return dict(Counter(flag for i in indices for flag in flags_for(i)))

                all_counts["flags"], all_counts["evidence"] = _index_totals(index, evidence_snapshot)
                if filtered_counts is not all_counts:
                    filtered_counts["flags"] = flag_counts(filtered_indices)
                    filtered_counts["evidence"] = evidence_counts(filtered_rows, evidence_snapshot)
                facet_counts = dict(filtered_counts)
                facet_definitions = {
                    "lifecycle": ("lifecycle", set()),
                    "team_assessment": ("team_assessment", "ANY"),
                    "analysis": ("analysis", set()),
                    "inconsistency_reason": ("inconsistency_reason", set()),
                    "original_severity": ("original_severity", set()),
                    "ssvc": ("ssvc", set()),
                    "dependency_relationship": ("dependency", set()),
                    "cvss_version_mismatch": ("cvss_mismatch", False),
                    "not_rescored": ("not_rescored", False),
                    "new_findings": ("new_findings", False),
                    "reopen_reason": ("reopen_reason", ""),
                    "reopened": ("reopened", False),
                    "awaiting_review": ("awaiting_review", False),
                    "changes_requested": ("changes_requested", False),
                    "mcp_assessments": ("mcp_assessments", False),
                    "non_compliant": ("non_compliant", False),
                    "cutoff": ("cutoff_end_ms", None),
                    "flags": (None, None),
                    "evidence": (None, None),
                }
                for facet, (option, unrestricted) in facet_definitions.items():
                    if facet == "cutoff":
                        if end_ms is None and range_start_ms is None:
                            continue
                    elif option and match_options[option] == unrestricted:
                        continue
                    if facet == "flags" and not flag_set:
                        continue
                    if facet == "evidence" and not evidence_set:
                        continue
                    options = {**match_options, **({option: unrestricted} if option else {})}
                    if facet == "cutoff":
                        options.update(cutoff_end_ms=None, cutoff_range_start_ms=None, cutoff_range_end_ms=None)
                    facet_indices = [
                        i for i in candidate_indices
                        if (facet == "evidence" or not evidence_set or evidence_set.intersection(evidence_sources(rows[i]["fields"], evidence_snapshot)))
                        and (facet == "flags" or not flag_set or flag_set.intersection(flags_for(i)))
                        and _matches_task_group_fields(rows[i]["fields"], **options)
                    ]
                    if facet == "flags":
                        facet_counts[facet] = flag_counts(facet_indices)
                        continue
                    facet_rows = [rows[i] for i in facet_indices]
                    if facet == "team_assessment":
                        facet_counts[facet] = {
                            status: sum(_team_assessment_status(row["fields"], selected_teams, normalized_team_aliases) == status for row in facet_rows)
                            for status in ("MISSING", "DOCUMENTED")
                        }
                    elif facet == "evidence":
                        facet_counts[facet] = evidence_counts(facet_rows, evidence_snapshot)
                    else:
                        values = _add_dynamic_counts(
                            _build_counts(facet_rows), facet_rows,
                            team_aliases=normalized_team_aliases,
                            team_groups=normalized_team_groups,
                            team_group_structure=normalized_team_group_structure,
                            cutoff_end_ms=end_ms,
                            cutoff_mode=normalized_mode,
                            cutoff_basis=basis,
                            cutoff_range_start_ms=range_start_ms,
                            cutoff_range_end_ms=range_end_ms,
                            cutoff_versions=version_set,
                        )
                        facet_counts[facet] = values[facet]
                counts = {
                    "facets": facet_counts,
                    "all": all_counts,
                    "filtered": filtered_counts,
                }
            entry = {
                "indices": filtered_indices,
                "counts": counts,
            }
            _complete_query_cache_entry(
                index,
                cache_key,
                pending,
                entry,
            )
        except BaseException as exc:
            _fail_query_cache_entry(
                index,
                cache_key,
                pending,
                exc,
            )
            raise

    filtered_count = len(filtered_indices)
    window_indices = filtered_indices[effective_offset : effective_offset + limit]
    window = [rows[index] for index in window_indices]
    next_offset = effective_offset + len(window_indices)
    next_cursor = (
        encode_task_group_cursor(next_offset)
        if window_indices and next_offset < filtered_count
        else None
    )
    response = {
        "items": [
            {
                **row["group"],
                "evidence_sources": evidence_sources(row["fields"], evidence_snapshot),
                # The highest EPSS of the group's CVEs; null when none is scored.
                "epss": group_epss(row["fields"], exploitation["epss"]),
                "epss_percentile": group_epss_percentile(
                    row["fields"], exploitation["epss"], exploitation["epss_percentiles"]
                ),
            }
            for row in window
        ],
        "total": index["total"],
        "filtered": filtered_count,
        "offset": effective_offset,
        "limit": limit,
        "cursor": cursor or None,
        "next_cursor": next_cursor,
        "has_more": bool(next_cursor),
        "sort": sort_by,
        "order": sort_order,
        # The basis the cutoff used (ADR 0015).
        "cutoff_basis": basis,
        "cutoff_mode": normalized_mode,
        "cutoff_start": cutoff_start or None,
        "cutoff_end": cutoff_end or None,
    }
    if include_counts:
        response["counts"] = counts
    return response
