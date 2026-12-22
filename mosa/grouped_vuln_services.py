import asyncio
import functools
import inspect
import math
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .assessment_model import RESPONSE_TAG_PATTERN, analysis_response
from .assessment_restore_services import refresh_group_restore_metadata
from .assessment_scopes import (
    ScopeView,
    assessment_scopes,
    combine_lifecycles,
    has_pending_review_marker,
    is_untouched,
    scoped_group,
)
from .assessment_scopes import finding_key as scope_finding_key
from .assessment_snapshot_services import build_assessment_group_index
from .dt_client import DTClient
from .evidence_services import advisory_ssvc
from .first_seen import annotate_first_seen, parse_timestamp_ms
from .grouped_vuln_summary_index_services import (
    build_grouped_vuln_summary_cache_key,
)
from .inconsistency import (
    INCONSISTENCY_REASON_ANALYSIS_STATE_MISMATCH,
    INCONSISTENCY_REASON_ASSESSMENT_DETAILS_MISMATCH,
    INCONSISTENCY_REASON_MISSING_RESCORING_VECTOR,
    INCONSISTENCY_REASON_TEAM_ASSESSMENT_MISMATCH,
)
from .logic import (
    STATE_PRIORITY,
    _assessment_blocks_for_read,
    assessment_compliance_fields,
    blocks_in_team_order,
    global_decision,
    without_historical_blocks,
)
from .project_backends import with_direct_versions
from .request_diagnostics import trace_operation
from .ssvc_enrichment_services import get_service as get_ssvc_enrichment_service
from .task_group_query_services import build_task_group_query_index


@dataclass(frozen=True)
class GroupedVulnServiceDeps:
    cache_manager: Any
    logger: Any
    tasks: dict[str, Any]
    bom_analysis_cache_cls: type
    get_version_fetch_concurrency: Callable[[], int]
    merge_vulnerability_details: Callable[
        [list[dict[str, Any]], list[dict[str, Any]]], dict[str, int]
    ]
    sort_projects_by_version: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]
    load_team_mapping: Callable[[], dict[str, Any]]
    group_vulnerabilities: Callable[..., list[dict[str, Any]]]
    summary_index: Any = None
    summary_index_cache_revision: Callable[..., Any] = lambda **_kwargs: None
    notify_task_update: Callable[[str], None] = lambda _task_id: None
    run_cpu_bound: Callable[..., Awaitable[Any]] = asyncio.to_thread


GROUPED_TASK_LOG_LIMIT = 100


def _append_task_log(task: dict[str, Any], message: str) -> None:
    log = task.setdefault("log", [])
    log.append(message)
    if len(log) > GROUPED_TASK_LOG_LIMIT:
        del log[: len(log) - GROUPED_TASK_LOG_LIMIT]


def _instance_state(instance: dict[str, Any]) -> str:
    return instance.get("analysis_state") or instance.get("analysisState") or "NOT_SET"


def _instance_details(instance: dict[str, Any]) -> str:
    return instance.get("analysis_details") or instance.get("analysisDetails") or ""


def _normalize_group_tags(
    tags: list[Any] | None,
    team_mapping: dict[str, Any],
) -> list[str]:
    if not tags:
        return []

    normalized: list[str] = []
    seen: set[str] = set()
    for tag in tags:
        tag_text = str(tag or "").strip()
        if not tag_text:
            continue

        primary = tag_text
        for mapping_value in team_mapping.values():
            if (
                isinstance(mapping_value, list)
                and len(mapping_value) > 1
                and tag_text in mapping_value[1:]
            ):
                primary = str(mapping_value[0])
                break

        if primary and primary not in seen:
            normalized.append(primary)
            seen.add(primary)

    return normalized


def _unique_non_empty_strings(values: list[Any]) -> list[str]:
    unique: list[str] = []
    seen: set[str] = set()
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        unique.append(text)
        seen.add(text)
    return unique


_parse_attribution_timestamp_ms = parse_timestamp_ms


def _cvss_major_version(vector: Any) -> str | None:
    raw = str(vector or "").strip()
    if raw.startswith("CVSS:4."):
        return "4"
    if raw.startswith("CVSS:3."):
        return "3"
    if raw.startswith("CVSS:2.") or re.match(r"^\(?AV:[NAL]", raw):
        return "2"
    return None


def _has_cvss_version_mismatch(group: dict[str, Any]) -> bool:
    original_version = _cvss_major_version(group.get("cvss_vector"))
    rescored_version = _cvss_major_version(group.get("rescored_vector"))
    return bool(
        original_version
        and rescored_version
        and original_version != rescored_version
    )


def _dependency_relationship(components: list[dict[str, Any]]) -> str:
    direct_flags = [
        component.get("is_direct_dependency")
        for component in components
        if isinstance(component.get("is_direct_dependency"), bool)
    ]
    if True in direct_flags:
        return "DIRECT"
    if False in direct_flags:
        return "TRANSITIVE"
    return "UNKNOWN"


def _sort_states_by_priority(states: list[str]) -> list[str]:
    # The name breaks ties, so that the result does not depend on the order
    # the states were collected in.
    return sorted(states, key=lambda state: (STATE_PRIORITY.get(state, 10), str(state)))


def _finding_order_key(instance: dict[str, Any]) -> tuple[str, str, str]:
    return tuple(  # type: ignore[return-value]
        str(instance.get(name) or "")
        for name in ("project_uuid", "component_uuid", "vulnerability_uuid")
    )


_RESPONSE_TAG = re.compile(RESPONSE_TAG_PATTERN, re.IGNORECASE)

_COMPARISON_IGNORED_TAGS = [
    r"\[(?:Date|Reviewed At):\s*[^\]]*\]",
    r"\[Assessed By:\s*[^\]]*\]",
    r"\[Rescored:\s*[\d\.]+\]",
    r"\[Rescored Vector:\s*[^\]]+\]",
    r"\[Status: Pending Review\]",
    # Which versions a team looked at is a note on its review, not part of
    # the decision the findings must agree on.
    r"\[Version Coverage:\s*[^\]]*\]",
]


def _without_optional_decisions(details: str) -> str:
    """``details`` without the SSVC record (tag, summary and details) and
    the response: both are optional, so a finding without one does not
    differ from one with it. Two different ones do; see
    ``ssvc_comparison_key`` and ``analysis_response``."""
    from .ssvc_services import DETAILS as SSVC_DETAILS
    from .ssvc_services import SUMMARY as SSVC_SUMMARY
    from .ssvc_services import TAG as SSVC_TAG

    text = str(details or "")
    if "[SSVC" in text:
        text = SSVC_SUMMARY.sub("", SSVC_DETAILS.sub("", text))
        text = SSVC_TAG.sub("", text)
    return _RESPONSE_TAG.sub("", text)


def ssvc_comparison_key(details: str) -> str | None:
    """The SSVC record of a text as compared between findings (its tag and
    its details, whitespace aside); ``None`` when the text has none."""
    from .ssvc_services import DETAILS as SSVC_DETAILS
    from .ssvc_services import GENERAL_HEADER, mask_details
    from .ssvc_services import TAG as SSVC_TAG

    text = str(details or "")
    if "[SSVC" not in text:
        return None
    header = GENERAL_HEADER.search(mask_details(text))
    tags = [tag.strip() for tag in SSVC_TAG.findall(header[0])] if header else []
    blocks = [" ".join(block.split()) for block in SSVC_DETAILS.findall(text)]
    if not tags and not blocks:
        return None
    return "|".join(tags) + "||" + "||".join(blocks)


@functools.lru_cache(maxsize=8192)
def comparable_assessment_text(details: str) -> str:
    """The part of an assessment text that the findings of a vulnerability
    must agree on.

    Historical blocks are records that belong to one finding (a former
    team's assessment, a team assessment restored from an export): they are
    left out, as are the tags that say who assessed when, the rescoring, the
    pending status and the version coverage. The order of the team blocks
    does not count either, nor the optional SSVC record and response, which
    are compared on their own: missing is no difference, two different ones
    are. The web client compares the same way (``comparableAssessmentText``
    in assessment-helpers.ts); both are tested against
    ``assessment_scope_cases.json``.
    """
    cleaned = blocks_in_team_order(
        without_historical_blocks(_without_optional_decisions(details))
    )
    for pattern in _COMPARISON_IGNORED_TAGS:
        cleaned = re.sub(pattern, "", cleaned)
    return " ".join(cleaned.split()).strip()


@functools.lru_cache(maxsize=8192)
def assessment_comparison_parts(details: str) -> tuple[str, tuple[tuple[str, str], ...]]:
    """What findings are compared on, part by part: the text ahead of the
    blocks (as ``comparable_assessment_text`` compares it), and per current
    block its team and signature (state, justification, text).

    Findings agree when the parts they have are the same: a block that one
    finding lacks is a gap for Synchronize, not a difference, and so is a
    missing SSVC record or response. The web client compares the same way
    (``assessmentComparisonParts``)."""
    cleaned = without_historical_blocks(_without_optional_decisions(details))
    shared, blocks = _assessment_blocks_for_read(cleaned)
    lead = comparable_assessment_text(shared) if str(shared or "").strip() else ""
    signatures = tuple(
        (str(block.get("team") or "").strip().casefold(), _normalize_block_signature(block))
        for block in blocks
        if not block.get("historical")
    )
    return lead, signatures


def _normalize_block_signature(block: dict[str, Any]) -> str:
    details = " ".join(str(block.get("details") or "").split())
    justification = str(block.get("justification") or "")
    return "|".join(
        [
            str(block.get("team") or "").strip().casefold(),
            str(block.get("state") or ""),
            "" if justification == "NOT_SET" else justification,
            details,
        ]
    )


def _build_assessment_summary(group: dict[str, Any]) -> dict[str, Any]:
    from .assessment_review import changes_requests

    instances = [
        component
        for affected_version in group.get("affected_versions", [])
        for component in affected_version.get("components", [])
    ]
    component_states = [_instance_state(instance) for instance in instances]
    instance_blocks: list[list[dict[str, Any]]] = []
    blocks: list[dict[str, Any]] = []

    for instance in instances:
        _shared, parsed_blocks = _assessment_blocks_for_read(_instance_details(instance))
        active_blocks = [block for block in parsed_blocks if not block.get("historical")]
        instance_blocks.append(active_blocks)
        blocks.extend(active_blocks)

    assessed_teams = {
        block.get("team")
        for block in blocks
        if block.get("team")
        and block.get("team") != "General"
        and block.get("state")
        and block.get("state") != "NOT_SET"
    }
    team_states = _sort_states_by_priority(
        list({
            block.get("state")
            for block in blocks
            if block.get("team") != "General"
            and block.get("state")
            and block.get("state") != "NOT_SET"
        })
    )
    raw_states = _sort_states_by_priority(
        list({state for state in component_states if state != "NOT_SET"})
    )
    # The first General decision in the order of the findings' keys, so that
    # the value does not depend on the order the versions were collected in.
    ordered_instance_blocks = [
        active_blocks
        for _key, _index, active_blocks in sorted(
            (_finding_order_key(instance), index, active_blocks)
            for index, (instance, active_blocks) in enumerate(
                zip(instances, instance_blocks)
            )
        )
    ]
    global_state = next(
        (
            block.get("state")
            for active_blocks in ordered_instance_blocks
            for block in active_blocks
            if block.get("team") == "General" and block.get("state") != "NOT_SET"
        ),
        None,
    )

    return {
        "instances": instances,
        "component_states": component_states,
        "instance_blocks": instance_blocks,
        "blocks": blocks,
        "assessed_teams": assessed_teams,
        "mcp_assessment_teams": {
            block["team"]
            for block in blocks
            if block.get("team") in assessed_teams
            and block.get("state") != "NOT_SET"
            and re.search(r" \(via [A-Za-z0-9 ._-]+\)$", str(block.get("user") or ""))
        },
        "changes_requested_teams": {
            request["team"]
            for instance in instances
            for request in changes_requests(_instance_details(instance))
        },
        "has_any_assessment": any(state != "NOT_SET" for state in component_states),
        "has_missing_component": "NOT_SET" in component_states,
        "has_global_assessment": bool(global_state),
        # The reviewer's General decision (first by finding key), else the
        # worst team decision (logic.global_decision).
        "global_decision": global_decision(
            [block for active_blocks in ordered_instance_blocks for block in active_blocks]
        ),
        "is_pending_review": any(
            has_pending_review_marker(_instance_details(instance))
            for instance in instances
        ),
        "technical_state": global_state or (team_states[0] if team_states else None)
        or (raw_states[0] if raw_states else None)
        or "NOT_SET",
    }


def _derive_group_inconsistency_reasons(
    group: dict[str, Any],
    summary: dict[str, Any],
) -> list[str]:
    instances = summary["instances"]
    component_states = summary["component_states"]
    blocks = summary["blocks"]
    has_any = summary["has_any_assessment"]
    has_global = summary["has_global_assessment"]
    reasons: list[str] = []

    if not instances:
        return reasons

    if int(group.get("assessment_restore_count") or 0) > 0:
        reasons.append(INCONSISTENCY_REASON_MISSING_RESCORING_VECTOR)

    distinct_non_missing = {state for state in component_states if state != "NOT_SET"}
    if len(distinct_non_missing) > 1:
        reasons.append(INCONSISTENCY_REASON_ANALYSIS_STATE_MISMATCH)

    is_legacy = (not blocks and has_any) or (
        len(blocks) == 1
        and blocks[0].get("team") == "General"
        and blocks[0].get("state") == "NOT_SET"
        and has_any
    )

    if not has_global:
        # A team contradicts itself: its current blocks differ, in one
        # finding or across the findings of the scope (each version override
        # scope is judged on its own). Teams may disagree with each other: a
        # vulnerability affects components differently. A team's block that
        # some findings lack is a gap for Synchronize (Incomplete), not a
        # contradiction.
        by_team: dict[str, set[str]] = {}
        for instance_blocks in summary["instance_blocks"]:
            for block in instance_blocks:
                if block.get("state") == "NOT_SET" or block.get("team") == "General":
                    continue
                team = str(block.get("team") or "").strip().casefold()
                by_team.setdefault(team, set()).add(_normalize_block_signature(block))
        if any(len(signatures) > 1 for signatures in by_team.values()):
            reasons.append(INCONSISTENCY_REASON_TEAM_ASSESSMENT_MISMATCH)

    # The assessed findings agree when the parts they have are the same: the
    # text ahead of the blocks, each block (the Global one included) where
    # present, and the optional SSVC record and response where set. A part
    # that some findings lack is a gap, not a difference.
    assessed_texts = [
        _instance_details(instance)
        for instance in instances
        if _instance_state(instance) != "NOT_SET"
    ]
    seen: dict[tuple[str, str], str] = {}
    details_mismatch = False
    for text in assessed_texts:
        lead, signatures = assessment_comparison_parts(text)
        parts = [("team", team, value) for team, value in signatures]
        parts.extend([
            ("lead", "", lead),
            ("ssvc", "", ssvc_comparison_key(text)),
            ("response", "", analysis_response(text)),
        ])
        if any(value and seen.setdefault((kind, key), value) != value
               for kind, key, value in parts):
            details_mismatch = True
            break
    # Preserve the existing legacy-assessment classification: differing legacy
    # plaintext alone did not make a group inconsistent. Once another supported
    # inconsistency is present, retaining this diagnostic is still useful.
    if details_mismatch and (not is_legacy or reasons):
        reasons.append(INCONSISTENCY_REASON_ASSESSMENT_DETAILS_MISMATCH)

    return reasons


def _assessed_team_keys(
    assessed_teams: Any, team_mapping: dict[str, Any] | None
) -> set[str]:
    """The assessed teams as the required teams name them: a block under a
    team's alias (an earlier name in the team mapping) counts for the team,
    and names match regardless of case and surrounding space."""
    return {
        team.casefold()
        for team in _normalize_group_tags(list(assessed_teams), team_mapping or {})
    }


def _has_team_block_gap(summary: dict[str, Any]) -> bool:
    """Whether a team's current block (with a decision) is on some assessed
    findings and missing on others."""
    expected = None
    for state, blocks in zip(summary["component_states"], summary["instance_blocks"]):
        if state == "NOT_SET":
            continue
        teams = {
            str(block.get("team") or "").strip().casefold()
            for block in blocks
            if block.get("team") != "General" and block.get("state") != "NOT_SET"
        }
        if expected is None:
            expected = teams
        elif teams != expected:
            return True
    return False


def _derive_group_lifecycle(
    group: dict[str, Any],
    summary: dict[str, Any],
    required_teams: list[str],
    inconsistency_reasons: list[str] | None = None,
    team_mapping: dict[str, Any] | None = None,
) -> str:
    instances = summary["instances"]
    blocks = summary["blocks"]
    has_any = summary["has_any_assessment"]
    has_missing = summary["has_missing_component"]
    has_global = summary["has_global_assessment"]

    if not instances:
        return "OPEN"

    if (
        inconsistency_reasons
        if inconsistency_reasons is not None
        else _derive_group_inconsistency_reasons(group, summary)
    ):
        return "INCONSISTENT"

    if summary["changes_requested_teams"]:
        return "INCOMPLETE"

    assessed_keys = _assessed_team_keys(summary["assessed_teams"], team_mapping)
    missing_teams = [
        team
        for team in required_teams
        if team.strip().casefold() not in assessed_keys
    ]

    # Pending review always wins over legacy detection
    # (docs/assessment-model.md#lifecycle-decision-table, ADR 0014). A finding
    # without a state keeps it INCOMPLETE. Teams without a block of their own
    # do too, unless a General block decides: approving it completes the
    # vulnerability, as an approved one does below, so it awaits approval.
    if summary["is_pending_review"]:
        if not has_any:
            # Nothing decided yet: nothing to approve either.
            return "OPEN"
        if has_missing or (missing_teams and not has_global):
            return "INCOMPLETE"
        return "NEEDS_APPROVAL"

    # Finding coverage comes before every assessed classification: a legacy
    # or reviewer-approved General assessment that never reached some finding
    # instances (for example another project version) is still incomplete.
    if has_missing and has_any:
        return "INCOMPLETE"

    if not blocks and has_any:
        return "ASSESSED_LEGACY"

    if (
        len(blocks) == 1
        and blocks[0].get("team") == "General"
        and blocks[0].get("state") == "NOT_SET"
        and has_any
    ):
        return "ASSESSED_LEGACY"

    # A reviewer-approved General assessment that covers every finding is
    # terminal. It may have been approved before every team-specific block was
    # recorded, but it still means the vulnerability is done.
    if has_global:
        return "ASSESSED"

    # Without an approved General result, every required team must have an
    # assessment before the vulnerability can be considered complete.
    if missing_teams:
        return "INCOMPLETE" if has_any else "OPEN"

    # A team's block that some assessed findings have and others lack is a
    # gap for Synchronize, not a contradiction.
    if _has_team_block_gap(summary):
        return "INCOMPLETE"

    # Findings that disagree on the state were returned as INCONSISTENT
    # above (ANALYSIS_STATE_MISMATCH), whichever version they belong to.
    # Complete, consistent team coverage does not require a General block.
    return "ASSESSED" if has_any else "OPEN"


def refresh_new_finding_flags(group: dict[str, Any]) -> int:
    """Mark findings that were added after the vulnerability was assessed.

    Dependency-Track creates a new finding, with new identifiers and no
    analysis, when a new project version (or a re-imported BOM) contains a
    vulnerability again. Next to the assessed findings of the other versions
    that looks like an assessment that was lost. A finding is *new* when it has
    no assessment and was first reported after an assessment of the same
    vulnerability already existed. Findings that were merely skipped when the
    others were assessed are not new.

    Sets ``is_new_finding`` on each such finding, removes it from all others,
    and returns their number.
    """
    components = [
        component
        for affected_version in group.get("affected_versions") or []
        for component in affected_version.get("components") or []
        if isinstance(component, dict)
    ]
    assessed = [
        component
        for component in components
        if _instance_state(component) != "NOT_SET"
    ]

    reference_ms: int | None = None
    if assessed and len(assessed) < len(components):
        # The moment the first assessment existed: the oldest team block date.
        block_dates = [
            int(block["timestamp"])
            for component in assessed
            for block in _assessment_blocks_for_read(_instance_details(component))[1]
            if not block.get("historical")
            and isinstance(block.get("timestamp"), (int, float))
            and block["timestamp"] > 0
        ]
        if block_dates:
            reference_ms = min(block_dates)
        else:
            # Assessments without dated blocks: a finding is new when it was
            # reported after every assessed finding.
            reported = [
                _parse_attribution_timestamp_ms(component.get("attributed_on"))
                for component in assessed
            ]
            if reported and all(value is not None for value in reported):
                reference_ms = max(value for value in reported if value is not None)

    count = 0
    for component in components:
        is_new = False
        # Text without a state is work in progress and cannot be new.
        if reference_ms is not None and is_untouched(component):
            reported_ms = _parse_attribution_timestamp_ms(component.get("attributed_on"))
            is_new = reported_ms is not None and reported_ms > reference_ms
        if is_new:
            component["is_new_finding"] = True
            count += 1
        else:
            component.pop("is_new_finding", None)
    return count


def _build_group_list_metadata(
    group: dict[str, Any],
    team_mapping: dict[str, Any],
    view: ScopeView,
    compliance_lifecycle: str | None = None,
) -> dict[str, Any]:
    affected_versions = group.get("affected_versions") or []
    components = [
        component
        for affected_version in affected_versions
        for component in affected_version.get("components", [])
    ]
    attributed_on_ms_values = _unique_non_empty_strings(
        [
            _parse_attribution_timestamp_ms(component.get("attributed_on"))
            for component in components
        ]
    )
    attributed_on_ms_numbers = [int(value) for value in attributed_on_ms_values]
    normalized_tags = _normalize_group_tags(group.get("tags") or [], team_mapping)
    new_finding_count = refresh_new_finding_flags(group)
    first_seen = annotate_first_seen(group)
    summary = _build_assessment_summary(group)
    # The wildcard mapping uses Unassigned as an ownership fallback. It is a
    # reporting label, not a team that can provide an independent assessment.
    required_teams = [
        team for team in normalized_tags if team.casefold() != "unassigned"
    ]
    scopes_metadata: list[dict[str, Any]] | None = None
    if view.has_dedicated:
        lifecycle, inconsistency_reasons, scopes_metadata = _scoped_lifecycle(
            group, view, team_mapping, required_teams
        )
        summary = {**summary, "technical_state": _worst_scope_state(scopes_metadata)}
    else:
        inconsistency_reasons = _derive_group_inconsistency_reasons(group, summary)
        lifecycle = _derive_group_lifecycle(
            group,
            summary,
            required_teams,
            inconsistency_reasons,
            team_mapping,
        )
    assessment_complete = lifecycle in {"ASSESSED", "ASSESSED_LEGACY"}
    if compliance_lifecycle:
        lifecycle = compliance_lifecycle
    # Pending review is not done, even when all currently visible team blocks
    # are populated. Lifecycle filters still keep NEEDS_APPROVAL separate from
    # OPEN; team counters use assessed_teams independently of this flag.
    is_open = (
        lifecycle == "OPEN"
        or summary["is_pending_review"]
        or bool(summary["changes_requested_teams"])
    )
    is_approval_ready = (
        summary["is_pending_review"] and lifecycle == "NEEDS_APPROVAL"
    )

    # A General decision, recorded (pending or approved), is the decision of
    # every team without a block of its own; so is a closed vulnerability.
    # Team counters and the team assessment filter read this one flag
    # (docs/assessment-model.md#per-team-status).
    covers_all_teams = bool(summary["has_global_assessment"]) or (
        lifecycle in {"ASSESSED", "ASSESSED_LEGACY"} and not summary["is_pending_review"]
    )

    decision = summary["global_decision"]
    derived = decision["derived"] or {}
    metadata: dict[str, Any] = {
        "lifecycle": lifecycle,
        "covers_all_teams": covers_all_teams,
        # The effective Global decision: set by a reviewer (manual), the
        # worst team decision (derived), or none
        # (docs/assessment-model.md#the-global-decision).
        "global_decision_source": decision["source"],
        "global_decision_state": decision["state"],
        "global_decision_justification": decision["justification"],
        "global_decision_teams": list(decision["teams"]),
        # The worst team decision, to compare a manual one with.
        "derived_global_state": derived.get("state", "NOT_SET"),
        "derived_global_teams": list(derived.get("teams") or []),
        "inconsistency_reasons": inconsistency_reasons,
        "is_pending": summary["is_pending_review"],
        "is_approval_ready": is_approval_ready,
        "is_open": is_open,
        "assessment_complete": assessment_complete,
        "is_assessed": lifecycle in {"ASSESSED", "ASSESSED_LEGACY"},
        "technical_state": summary["technical_state"],
        "assessed_teams": sorted(summary["assessed_teams"]),
        "mcp_assessment_teams": sorted(
            _normalize_group_tags(list(summary["mcp_assessment_teams"]), team_mapping)
        ),
        "changes_requested_teams": sorted(
            _normalize_group_tags(list(summary["changes_requested_teams"]), team_mapping)
        ),
        "product_components": _unique_non_empty_strings(
            [name for component in components for name in component.get("product_components", [])]
        ),
        "component_names": _unique_non_empty_strings(
            [component.get("component_name") for component in components]
        ),
        "versions": _unique_non_empty_strings(
            [
                affected_version.get("project_version")
                or affected_version.get("version")
                for affected_version in affected_versions
            ]
        ),
        "attributed_on_ms_values": attributed_on_ms_numbers,
        "oldest_attributed_on_ms": (
            min(attributed_on_ms_numbers) if attributed_on_ms_numbers else None
        ),
        **first_seen,
        "instance_count": len(components),
        "dependency_relationship": _dependency_relationship(components),
        "cvss_version_mismatch": _has_cvss_version_mismatch(group),
        "new_finding_count": new_finding_count,
        "assessment_restore_count": int(group.get("assessment_restore_count") or 0),
        "assessment_restore_recoverable_count": int(
            group.get("assessment_restore_recoverable_count") or 0
        ),
        "assessment_restore_reasons": list(
            group.get("assessment_restore_reasons") or []
        ),
        "assessment_restore_status": group.get("assessment_restore_status"),
    }
    if scopes_metadata is not None:
        metadata["assessment_scopes"] = scopes_metadata
    return metadata


def _scope_required_teams(
    instances: list[dict[str, Any]],
    team_mapping: dict[str, Any],
    fallback: list[str],
) -> list[str]:
    """The teams owning the scope's findings, else the group's teams."""
    if not any("tags" in instance for instance in instances):
        return fallback
    tags = [tag for instance in instances for tag in instance.get("tags") or []]
    return [
        team for team in _normalize_group_tags(tags, team_mapping)
        if team.casefold() != "unassigned"
    ]


def _scoped_lifecycle(
    group: dict[str, Any],
    view: ScopeView,
    team_mapping: dict[str, Any],
    required_teams: list[str],
) -> tuple[str, list[str], list[dict[str, Any]]]:
    """Lifecycle and reasons with dedicated records: the rules run inside
    each scope, and the results are combined (ADR 0033)."""
    reasons: list[str] = []
    lifecycles: list[str] = []
    scopes: list[dict[str, Any]] = []

    def add(reason: str) -> None:
        if reason not in reasons:
            reasons.append(reason)

    for scope in view.scopes:
        if not scope.instances:
            continue
        part = scoped_group(group, scope.instances)
        summary = _build_assessment_summary(part)
        scope_reasons = _derive_group_inconsistency_reasons(part, summary)
        teams = _scope_required_teams(scope.instances, team_mapping, required_teams)
        lifecycle = _derive_group_lifecycle(
            part, summary, teams, scope_reasons, team_mapping
        )
        lifecycles.append(lifecycle)
        for reason in scope_reasons:
            add(reason)
        entry = {
            "name": scope.name,
            "label": scope.label,
            "reason": scope.reason,
            "versions": scope.versions,
            "finding_keys": [scope_finding_key(i) for i in scope.instances],
            "pending": scope.pending,
            "lifecycle": lifecycle,
            "required_teams": teams,
            "inconsistency_reasons": scope_reasons,
            "technical_state": summary["technical_state"],
        }
        scopes.append(entry)
    lifecycle = combine_lifecycles(lifecycles)
    return lifecycle, reasons, scopes


def _worst_scope_state(scopes: list[dict[str, Any]]) -> str:
    """The verdict of a vulnerability with dedicated records: the worst of its
    scopes' decisions (ADR 0033), so an affected version is never hidden."""
    decided = [
        scope["technical_state"] for scope in scopes if scope["technical_state"] != "NOT_SET"
    ]
    return min(
        decided,
        key=lambda state: (STATE_PRIORITY.get(state, 10), str(state)),
        default="NOT_SET",
    )


def _summarize_component(component: dict[str, Any]) -> dict[str, Any]:
    return {
        "project_uuid": component.get("project_uuid"),
        "project_name": component.get("project_name"),
        "project_version": component.get("project_version"),
        "component_name": component.get("component_name"),
        "component_version": component.get("component_version"),
        "matched_version": component.get("matched_version"),
        "component_uuid": component.get("component_uuid"),
        "vulnerability_uuid": component.get("vulnerability_uuid"),
        "finding_uuid": component.get("finding_uuid"),
        "attributed_on": component.get("attributed_on"),
        "first_seen_ms": component.get("first_seen_ms"),
        "published_ms": component.get("published_ms"),
        "analysis_state": component.get("analysis_state"),
        "justification": component.get("justification"),
        "is_suppressed": component.get("is_suppressed", False),
        "is_direct_dependency": component.get("is_direct_dependency"),
        "tags": component.get("tags", []),
        "product_components": component.get("product_components", []),
        "owner_mapping_keys": component.get("owner_mapping_keys", []),
        "assessment_restore": component.get("assessment_restore"),
        **({"is_new_finding": True} if component.get("is_new_finding") else {}),
        **(
            {"sync_status": component["sync_status"]}
            if component.get("sync_status")
            else {}
        ),
        # Present while an export waits and the source differs, so rows can show
        # the resolution without waiting for the full detail.
        **(
            {"source_assessment": component["source_assessment"]}
            if component.get("source_assessment")
            else {}
        ),
    }


def _ssvc_snapshot() -> dict[str, Any]:
    """The SSVC cache as one read-only snapshot. Unavailable cache means no advisory values, never a failure."""
    try:
        return get_ssvc_enrichment_service().filter_snapshot()
    except Exception:  # the summary must not fail on the optional enrichment cache
        return {"unavailable": True, "entries": {}}


def summarize_grouped_vulnerabilities(
    groups: list[dict[str, Any]],
    team_mapping: dict[str, Any],
    *,
    refresh_restore: bool = True,
) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    ssvc_snapshot = _ssvc_snapshot()
    for group in groups:
        # Freshly grouped findings already carry this metadata. Other callers
        # can pass a group edited in memory, so refresh by default.
        if refresh_restore:
            refresh_group_restore_metadata(group)
        summary = {
            key: group.get(key)
            for key in [
                "id",
                "title",
                "description",
                "cwes",
                "recommendation",
                # Advisory facts from the matcher's records (direct projects); absent for Dependency-Track.
                "descriptions",
                "severities",
                "cpes",
                "products",
                "links",
                "mitigations",
                "advisory_sources",
                "sharedWith",
                "mosaSource",
                "mosaFoundBy",
                "severity",
                "original_severity",
                "ssvc_summary",
                "cvss",
                "cvss_score",
                "cvss_vector",
                "rescored_cvss",
                "rescored_vector",
                "rescored_vector_adjusted",
                "tags",
                "assignees",
                "aliases",
                "assessment_restore_count",
                "assessment_restore_recoverable_count",
                "assessment_restore_reasons",
                "assessment_restore_status",
            ]
        }
        # CISA's SSVC exploitation values from the cache, for direct and Dependency-Track groups alike.
        summary["ssvc_advisories"] = advisory_ssvc(group, ssvc_snapshot)
        view = assessment_scopes(group)
        if "non_compliant_lifecycle" in group:
            summary["non_compliant_lifecycle"] = group["non_compliant_lifecycle"]
            summary["non_compliant_assessment_teams"] = group["non_compliant_assessment_teams"]
        else:
            compliance = assessment_compliance_fields(group, view=view)
            group.update(compliance)
            summary.update(compliance)
        summary["list_metadata"] = _build_group_list_metadata(
            group, team_mapping, view, summary["non_compliant_lifecycle"]
        )
        summary["affected_versions"] = [
            {
                "project_name": affected_version.get("project_name"),
                "project_version": affected_version.get("project_version"),
                "project_uuid": affected_version.get("project_uuid"),
                "components": [
                    _summarize_component(component)
                    for component in affected_version.get("components", [])
                ],
            }
            for affected_version in group.get("affected_versions", [])
        ]
        summaries.append(summary)
    return summaries


def build_grouped_vuln_statistics_rollup(
    versions: list[dict[str, Any]],
    combined_data: list[dict[str, Any]],
    version_counts: dict[str, int],
    version_severity_counts: dict[str, dict[str, int]],
) -> dict[str, Any]:
    major_version_counts: dict[str, int] = {}
    version_major_details: dict[str, dict[str, int]] = {}
    major_version_severity_counts: dict[str, dict[str, int]] = {}
    findings_by_version_uuid = {
        combined_entry["version"].get("uuid"): combined_entry.get("vulnerabilities")
        or []
        for combined_entry in combined_data
    }

    for version in versions:
        version_label = version.get("version", "unknown")
        major = (
            version_label.split(".")[0]
            if isinstance(version_label, str) and "." in version_label
            else version_label
        )
        major = major or "unknown"

        major_version_counts[major] = major_version_counts.get(major, 0) + (
            version_counts.get(version_label, 0)
        )
        version_major_details.setdefault(major, {})[version_label] = (
            version_counts.get(version_label, 0)
        )
        major_version_severity_counts.setdefault(major, {})

        findings = findings_by_version_uuid.get(version.get("uuid"), [])
        for finding in findings:
            severity = (
                finding.get("vulnerability", {}).get("severity") or "UNKNOWN"
            ).upper()
            major_version_severity_counts[major][severity] = (
                major_version_severity_counts[major].get(severity, 0) + 1
            )

    return {
        "version_counts": version_counts,
        "major_version_counts": major_version_counts,
        "major_version_details": version_major_details,
        "major_version_severity_counts": major_version_severity_counts,
        "version_severity_counts": version_severity_counts,
    }


def _build_grouped_vuln_task_artifacts(
    group_vulnerabilities: Callable[..., list[dict[str, Any]]],
    combined_data: list[dict[str, Any]],
    bom_cache_map: dict[str, Any],
    team_mapping: dict[str, Any],
    versions_for_rollup: list[dict[str, Any]],
    version_severity_counts: dict[str, dict[str, int]],
    response_mode: str,
) -> dict[str, Any]:
    findings = sum(len(entry["vulnerabilities"]) for entry in combined_data)
    components = sum(len((getattr(cache, "bom", None) or {}).get("components") or [])
                     for cache in bom_cache_map.values())
    with trace_operation("snapshot_group", count=findings):
        grouped_result = group_vulnerabilities(
            combined_data,
            project_boms={},
            processed_boms=bom_cache_map,
            include_dependency_paths=response_mode != "summary",
            defer_compliance=response_mode == "summary",
        )
    with trace_operation("snapshot_summary", count=len(grouped_result)):
        visible_result = (
            summarize_grouped_vulnerabilities(grouped_result, team_mapping, refresh_restore=False)
            if response_mode == "summary"
            else grouped_result
        )
    with trace_operation("snapshot_index", count=len(visible_result)):
        query_index = build_task_group_query_index(visible_result)
        assessment_index = build_assessment_group_index(grouped_result)
    version_counts = {
        entry["version"].get("version"): len(entry["vulnerabilities"])
        for entry in combined_data
    }
    return {
        "full_result": grouped_result,
        "visible_result": visible_result,
        "snapshot_rows": components + findings,
        "query_index": query_index,
        "assessment_group_index": assessment_index,
        "statistics_rollup": build_grouped_vuln_statistics_rollup(
            versions_for_rollup,
            combined_data,
            version_counts,
            version_severity_counts,
        ),
    }




async def fetch_version_snapshot(
    deps: GroupedVulnServiceDeps,
    client: DTClient,
    version_info: dict[str, Any],
    cve: str | None,
    team_mapping: dict[str, Any],
) -> tuple[dict[str, Any], Any, dict[str, int]]:
    findings_result, full_vulns_result, bom_result = await asyncio.gather(
        deps.cache_manager.get_vulnerabilities(client, version_info["uuid"], cve=cve),
        deps.cache_manager.get_project_vulnerabilities(client, version_info["uuid"]),
        deps.cache_manager.get_bom(client, version_info["uuid"]),
        return_exceptions=True,
    )

    if isinstance(findings_result, Exception):
        raise findings_result
    if isinstance(full_vulns_result, Exception):
        raise full_vulns_result

    def prepare_version():
        severity_counts = deps.merge_vulnerability_details(findings_result, full_vulns_result)
        bom = {} if isinstance(bom_result, Exception) else bom_result or {}
        bom_cache = deps.bom_analysis_cache_cls(bom, team_mapping, version_info.get("name"))
        return {"version": version_info, "vulnerabilities": findings_result}, bom_cache, severity_counts

    return await deps.run_cpu_bound(prepare_version)


async def collect_version_snapshots(
    deps: GroupedVulnServiceDeps,
    versions: list[dict[str, Any]],
    client: DTClient,
    cve: str | None,
    team_mapping: dict[str, Any],
    progress_callback: Callable[[int, int, dict[str, Any]], None] | None = None,
    partial_callback: (
        Callable[
            [list[dict[str, Any]], dict[str, Any], dict[str, dict[str, int]]],
            None | Awaitable[None],
        ]
        | None
    ) = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, dict[str, int]]]:
    concurrency = (
        min(deps.get_version_fetch_concurrency(), len(versions)) if versions else 1
    )
    results: list[tuple[dict[str, Any], Any, dict[str, int]] | None] = [None] * len(
        versions
    )
    # A worker claims the next version only after finishing its previous
    # one. Serialize publication even when a partial callback awaits I/O.
    publication = asyncio.Lock()
    remaining = iter(enumerate(versions))
    completed = 0
    last_partial_publish_completed = 0
    partial_publish_step = max(1, math.ceil(len(versions) / 3)) if versions else 1

    async def worker():
        nonlocal completed, last_partial_publish_completed
        for index, version_info in remaining:
            combined_entry, bom_cache, severity_counts = await fetch_version_snapshot(
                deps, client, version_info, cve, team_mapping,
            )
            async with publication:
                results[index] = (combined_entry, bom_cache, severity_counts)
                completed += 1
                if progress_callback:
                    progress_callback(completed, len(versions), version_info)
                should_publish_partial = (
                    partial_callback is not None
                    and (
                        completed == 1
                        or completed == len(versions)
                        or completed - last_partial_publish_completed
                        >= partial_publish_step
                    )
                )
                if should_publish_partial:
                    partial_combined_data: list[dict[str, Any]] = []
                    partial_bom_cache_map: dict[str, Any] = {}
                    partial_version_severity_counts: dict[str, dict[str, int]] = {}
                    for result in results:
                        if result is None:
                            continue
                        (
                            partial_combined_entry,
                            partial_bom_cache,
                            partial_severity_counts,
                        ) = result
                        partial_version_info = partial_combined_entry["version"]
                        partial_combined_data.append(partial_combined_entry)
                        partial_bom_cache_map[partial_version_info["uuid"]] = (
                            partial_bom_cache
                        )
                        partial_version_severity_counts[
                            partial_version_info.get("version")
                        ] = partial_severity_counts
                    maybe_awaitable = partial_callback(
                        partial_combined_data,
                        partial_bom_cache_map,
                        partial_version_severity_counts,
                    )
                    if inspect.isawaitable(maybe_awaitable):
                        await maybe_awaitable
                    last_partial_publish_completed = completed

    pending = [asyncio.create_task(worker()) for _ in range(concurrency)]
    try:
        await asyncio.gather(*pending)
    finally:
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    combined_data: list[dict[str, Any]] = []
    bom_cache_map: dict[str, Any] = {}
    version_severity_counts: dict[str, dict[str, int]] = {}
    for result in results:
        if result is None:
            continue
        combined_entry, bom_cache, severity_counts = result
        version_info = combined_entry["version"]
        combined_data.append(combined_entry)
        bom_cache_map[version_info["uuid"]] = bom_cache
        version_severity_counts[version_info.get("version")] = severity_counts

    return combined_data, bom_cache_map, version_severity_counts


async def process_grouped_vulns_task(
    deps: GroupedVulnServiceDeps,
    task_id: str,
    name: str,
    cve: str | None,
    client: DTClient,
    response_mode: str = "full",
) -> None:
    try:
        deps.tasks[task_id]["status"] = "running"
        deps.tasks[task_id]["message"] = "Fetching projects..."
        deps.tasks[task_id]["versions_completed"] = 0
        deps.tasks[task_id]["versions_total"] = 0
        deps.tasks[task_id]["partial_publish_in_progress"] = False
        _append_task_log(deps.tasks[task_id], "Fetching projects...")
        deps.notify_task_update(task_id)
        deps.logger.info("Task %s started for grouped vulnerabilities", task_id)

        projects = await with_direct_versions(
            client, name, await deps.cache_manager.get_projects(client, name)
        )
        if name:
            versions = [project for project in projects if project.get("name") == name]
        else:
            versions = projects

        versions = deps.sort_projects_by_version(versions)

        if not versions:
            now = datetime.now(UTC)
            deps.tasks[task_id]["status"] = "completed"
            deps.tasks[task_id]["progress"] = 100
            deps.tasks[task_id]["result"] = []
            deps.tasks[task_id]["result_mode"] = response_mode
            deps.tasks[task_id]["updated_at"] = now
            deps.tasks[task_id]["completed_at"] = now
            deps.tasks[task_id]["versions_completed"] = 0
            deps.tasks[task_id]["versions_total"] = 0
            empty_result: list[dict[str, Any]] = []
            deps.tasks[task_id]["_full_result"] = empty_result
            deps.tasks[task_id]["_full_result_by_id"] = {}
            deps.tasks[task_id]["_assessment_full_group_index"] = (
                build_assessment_group_index(empty_result)
            )
            deps.tasks[task_id]["_group_query_index"] = build_task_group_query_index([])
            deps.notify_task_update(task_id)
            return

        found_msg = f"Found {len(versions)} versions. Fetching vulnerabilities..."
        deps.tasks[task_id]["message"] = found_msg
        deps.tasks[task_id]["versions_total"] = len(versions)
        _append_task_log(deps.tasks[task_id], found_msg)
        deps.notify_task_update(task_id)

        team_mapping = await asyncio.to_thread(deps.load_team_mapping)
        summary_cache_key = None
        summary_cache_scope: dict[str, Any] | None = None

        if response_mode == "summary" and deps.summary_index is not None:
            cache_revision = deps.summary_index_cache_revision(
                name=name,
                versions=versions,
            )
            summary_cache_key = build_grouped_vuln_summary_cache_key(
                name=name,
                cve=cve,
                versions=versions,
                team_mapping=team_mapping,
                cache_revision=cache_revision,
            )
            summary_cache_scope = {
                "name": name or "",
                "cve": cve or "",
                "versions": [
                    {
                        "uuid": version.get("uuid"),
                        "name": version.get("name"),
                        "version": version.get("version"),
                    }
                    for version in versions
                ],
                "cache_revision": cache_revision,
            }
            cached_summary = await asyncio.to_thread(
                deps.summary_index.load,
                summary_cache_key,
            )
            if cached_summary and isinstance(cached_summary.get("result"), list):
                cached_result = cached_summary["result"]
                cached_index = await deps.run_cpu_bound(build_task_group_query_index, cached_result)
                deps.tasks[task_id]["result_mode"] = response_mode
                deps.tasks[task_id]["result"] = cached_result
                deps.tasks[task_id]["partial_result_available"] = True
                deps.tasks[task_id]["partial_source"] = "summary_index"
                deps.tasks[task_id]["partial_versions_completed"] = int(
                    cached_summary.get("total_versions") or len(versions)
                )
                deps.tasks[task_id]["partial_total_versions"] = len(versions)
                deps.tasks[task_id]["versions_total"] = len(versions)
                deps.tasks[task_id]["_group_query_index"] = cached_index
                deps.tasks[task_id]["_statistics_rollup"] = (
                    cached_summary.get("statistics_rollup") or {}
                )
                _append_task_log(
                    deps.tasks[task_id],
                    "Loaded cached vulnerability summary index."
                )
                deps.notify_task_update(task_id)

        def update_progress(
            completed: int, total: int, version_info: dict[str, Any]
        ) -> None:
            deps.tasks[task_id]["progress"] = int((completed / total) * 90)
            deps.tasks[task_id]["versions_completed"] = completed
            deps.tasks[task_id]["versions_total"] = total
            deps.tasks[task_id]["updated_at"] = datetime.now(UTC)
            msg = (
                "Fetched vulnerability data for project version "
                f"{version_info.get('version')} ({completed}/{total})..."
            )
            deps.tasks[task_id]["message"] = msg
            _append_task_log(deps.tasks[task_id], msg)
            deps.notify_task_update(task_id)

        complete_partial_artifacts: dict[str, Any] | None = None
        pending_partial_snapshot: tuple[
            list[dict[str, Any]],
            dict[str, Any],
            dict[str, dict[str, int]],
        ] | None = None
        partial_publisher_task: asyncio.Task[None] | None = None

        async def drain_partial_summaries() -> None:
            nonlocal complete_partial_artifacts, pending_partial_snapshot
            while pending_partial_snapshot is not None:
                (
                    partial_combined_data,
                    partial_bom_cache_map,
                    partial_version_severity_counts,
                ) = pending_partial_snapshot
                pending_partial_snapshot = None
                partial_versions = [
                    entry["version"] for entry in partial_combined_data
                ]
                partial_completed = len(partial_combined_data)
                now = datetime.now(UTC)
                deps.tasks[task_id]["message"] = (
                    "Preparing partial vulnerability window "
                    f"for {partial_completed}/{len(versions)} project versions..."
                )
                deps.tasks[task_id]["updated_at"] = now
                deps.tasks[task_id]["partial_publish_in_progress"] = True
                deps.notify_task_update(task_id)

                artifacts = await deps.run_cpu_bound(
                    _build_grouped_vuln_task_artifacts,
                    deps.group_vulnerabilities,
                    partial_combined_data,
                    partial_bom_cache_map,
                    team_mapping,
                    partial_versions,
                    partial_version_severity_counts,
                    response_mode,
                )

                # A newer window arrived while this build ran. Skip publishing
                # stale work and immediately build the newest available window.
                if pending_partial_snapshot is not None:
                    continue

                now = datetime.now(UTC)
                deps.tasks[task_id]["result_mode"] = response_mode
                deps.tasks[task_id]["result"] = artifacts["visible_result"]
                deps.tasks[task_id]["partial_result_available"] = True
                deps.tasks[task_id]["partial_versions_completed"] = partial_completed
                deps.tasks[task_id]["partial_total_versions"] = len(versions)
                deps.tasks[task_id]["partial_updated_at"] = now
                deps.tasks[task_id]["updated_at"] = now
                deps.tasks[task_id]["partial_publish_in_progress"] = False
                deps.tasks[task_id]["message"] = (
                    "Published partial vulnerability window "
                    f"for {partial_completed}/{len(versions)} project versions."
                )
                deps.tasks[task_id]["_snapshot_rows"] = artifacts["snapshot_rows"]
                deps.tasks[task_id]["_partial_full_result"] = artifacts[
                    "full_result"
                ]
                deps.tasks[task_id]["_assessment_partial_group_index"] = artifacts[
                    "assessment_group_index"
                ]
                deps.tasks[task_id]["_group_query_index"] = artifacts["query_index"]
                deps.tasks[task_id]["_statistics_rollup"] = artifacts[
                    "statistics_rollup"
                ]
                if partial_completed == len(versions):
                    complete_partial_artifacts = artifacts
                deps.notify_task_update(task_id)

        def queue_partial_summary(
            partial_combined_data: list[dict[str, Any]],
            partial_bom_cache_map: dict[str, Any],
            partial_version_severity_counts: dict[str, dict[str, int]],
        ) -> None:
            nonlocal pending_partial_snapshot, partial_publisher_task
            if response_mode != "summary" or not partial_combined_data:
                return
            if partial_publisher_task is not None and partial_publisher_task.done():
                partial_publisher_task.result()
                partial_publisher_task = None
            pending_partial_snapshot = (
                partial_combined_data,
                partial_bom_cache_map,
                partial_version_severity_counts,
            )
            if partial_publisher_task is None:
                partial_publisher_task = asyncio.create_task(
                    drain_partial_summaries()
                )

        try:
            (
                combined_data,
                bom_cache_map,
                version_severity_counts,
            ) = await collect_version_snapshots(
                deps,
                versions,
                client,
                cve,
                team_mapping,
                progress_callback=update_progress,
                partial_callback=queue_partial_summary,
            )
        except BaseException:
            if partial_publisher_task is not None:
                partial_publisher_task.cancel()
                await asyncio.gather(
                    partial_publisher_task,
                    return_exceptions=True,
                )
            raise
        if partial_publisher_task is not None:
            await partial_publisher_task
        now = datetime.now(UTC)
        deps.tasks[task_id]["message"] = (
            "Grouping vulnerabilities and preparing filtered result windows..."
        )
        deps.tasks[task_id]["progress"] = max(
            int(deps.tasks[task_id].get("progress") or 0),
            92,
        )
        deps.tasks[task_id]["updated_at"] = now
        _append_task_log(
            deps.tasks[task_id],
            "Grouping vulnerabilities and preparing filtered result windows..."
        )
        deps.notify_task_update(task_id)

        artifacts = complete_partial_artifacts
        if artifacts is None:
            artifacts = await deps.run_cpu_bound(
                _build_grouped_vuln_task_artifacts,
                deps.group_vulnerabilities,
                combined_data,
                bom_cache_map,
                team_mapping,
                versions,
                version_severity_counts,
                response_mode,
            )
        result = artifacts["full_result"]

        now = datetime.now(UTC)
        deps.tasks[task_id]["status"] = "completed"
        deps.tasks[task_id]["progress"] = 100
        deps.tasks[task_id]["result_mode"] = response_mode
        deps.tasks[task_id]["versions_completed"] = len(versions)
        deps.tasks[task_id]["versions_total"] = len(versions)
        deps.tasks[task_id]["updated_at"] = now
        deps.tasks[task_id]["completed_at"] = now
        deps.tasks[task_id]["_last_accessed_at"] = now
        deps.tasks[task_id]["partial_result_available"] = False
        deps.tasks[task_id]["partial_publish_in_progress"] = False
        deps.tasks[task_id].pop("_partial_full_result", None)
        deps.tasks[task_id].pop("_assessment_partial_group_index", None)
        deps.tasks[task_id]["_statistics_rollup"] = artifacts["statistics_rollup"]
        deps.tasks[task_id]["_snapshot_rows"] = artifacts["snapshot_rows"]
        deps.tasks[task_id]["_full_result"] = result
        deps.tasks[task_id]["_full_result_by_id"] = {
            item.get("id"): item for item in result if item.get("id")
        }
        deps.tasks[task_id]["_assessment_full_group_index"] = artifacts[
            "assessment_group_index"
        ]
        deps.tasks[task_id]["_bom_cache_map"] = bom_cache_map
        deps.tasks[task_id]["result"] = artifacts["visible_result"]
        deps.tasks[task_id]["_group_query_index"] = artifacts["query_index"]
        if (
            response_mode == "summary"
            and deps.summary_index is not None
            and summary_cache_scope is not None
        ):
            final_cache_revision = deps.summary_index_cache_revision(
                name=name,
                versions=versions,
            )
            summary_cache_key = build_grouped_vuln_summary_cache_key(
                name=name,
                cve=cve,
                versions=versions,
                team_mapping=team_mapping,
                cache_revision=final_cache_revision,
            )
            summary_cache_scope["cache_revision"] = final_cache_revision
            await asyncio.to_thread(
                deps.summary_index.save,
                summary_cache_key,
                scope=summary_cache_scope,
                summaries=deps.tasks[task_id]["result"],
                statistics_rollup=deps.tasks[task_id]["_statistics_rollup"],
                total_versions=len(versions),
            )

        deps.notify_task_update(task_id)
    except Exception as exc:
        now = datetime.now(UTC)
        deps.tasks[task_id]["status"] = "failed"
        deps.tasks[task_id]["message"] = str(exc)
        deps.tasks[task_id]["updated_at"] = now
        deps.tasks[task_id]["completed_at"] = now
        deps.tasks[task_id]["partial_publish_in_progress"] = False
        deps.notify_task_update(task_id)
        deps.logger.exception("Task %s failed", task_id)
