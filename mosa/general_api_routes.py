import asyncio
import copy
import hashlib
import inspect
import json
import os
import threading
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from .access_token_services import forwardable_bearer
from .assessment_emails import for_export
from .assessment_outbox_services import AssessmentRevisionConflictError, assessment_key
from .assessment_restore_services import (
    refresh_group_restore_metadata,
    update_component_restore_metadata,
)
from .assessment_review import MAX_REVIEW_RATIONALE
from .assessment_snapshot_services import (
    assessment_group_instances,
    assessment_identity_key,
    find_assessment_group_ids,
    get_or_build_assessment_group_index,
)
from .assessment_use_cases import (
    AssessmentConflictError,
    AssessmentPermissionError,
    AssessmentRequest,
    AssessmentUseCaseError,
    AssessmentValidationError,
    assessment_save_scope,
    clean_up_assessment,
    delete_assessment,
    request_assessment_changes,
    save_assessment,
)
from .assessment_use_cases import (
    accepted_assessment_results as _accepted_assessment_results,
)
from .bulk_workflow_routes import (
    BulkWorkflowFilters,
    BulkWorkflowRequest,
    register_bulk_workflow_routes,
)
from .bulk_workflows.assessment_restore import (
    build_assessment_restore_payloads as workflow_assessment_restore_payloads,
)
from .bulk_workflows.assessment_restore import (
    build_assessment_restore_preview as workflow_assessment_restore_preview,
)
from .bulk_workflows.base import CHANGED_SINCE_PREVIEW, BulkWorkflowContext
from .bulk_workflows.persistence import persist_bulk_changes
from .cyclonedx_export import (
    DEFAULT_ASSESSMENT_SOURCE,
    DEFAULT_PROPERTY_PREFIX,
    cyclonedx_download_header,
    valid_property_prefix,
    valid_ticket_prefix,
)
from .dt_client import DTClient
from .dt_text import export_text
from .event_routes import progress_stream
from .evidence_services import evidence_sources
from .exploitation_statistics import exploitation_statistics
from .feed_findings import MatchPending
from .finding_lifecycle_services import (
    ORIGIN_CARRIED_OVER_BY_ALIAS,
    ORIGIN_CARRIED_OVER_BY_SAME_ISSUE,
    alias_map,
    alias_proposal,
    describe_gone_findings,
    earlier_assessments,
    vuln_ids_by_uuid,
)
from .gone_component_names import resolve_gone_component_names
from .grouped_vuln_services import (
    build_grouped_vuln_statistics_rollup,
    summarize_grouped_vulnerabilities,
)
from .logic import (
    RE_SCORE,
    RE_VECTOR,
    assessment_compliance_fields,
    populate_group_dependency_chains,
    sanitize_rescored_vector,
    score_to_severity,
    without_historical_blocks,
)
from .project_archive_services import get_project_archive_path
from .project_backends import (
    ManagedBackends,
    live_project_versions,
    name_clash,
    project_list,
    with_direct_versions,
)
from .project_names import canonical_project_name, project_label
from .query_execution_services import (
    JobCapacity,
    QueryCapacityError,
    QuerySupersededError,
)
from .rescore_rule_services import (
    RescoreRuleError,
    build_rescore_rule_sync_payloads,
    build_rescore_rule_sync_preview,
)
from .same_issue import REASON_UNKNOWN_COMPONENT, SameIssueIndex, facts_by_uuid
from .sbom_hierarchy import build_hierarchy, finding_counts, hierarchy_to_dict
from .source_write_policy import EXPORT_MODE_DISABLED, get_export_mode
from .ssvc_enrichment_services import get_service as get_ssvc_enrichment_service
from .ssvc_services import get_models as get_ssvc_models
from .ssvc_services import summarize_group as summarize_ssvc_group
from .task_access import completed_task_full_groups as _completed_task_full_groups
from .task_access import task_for_user as _task_for_user
from .task_group_query_services import (
    TASK_SNAPSHOT_REFRESH_LOCK as _TASK_SNAPSHOT_REFRESH_LOCK,
)
from .task_group_query_services import (
    get_or_build_task_group_query_index,
    invalidate_patched_index,
    query_task_groups,
    split_query_values,
)
from .team_group_services import (
    canonical_team_group_structure,
    resolve_team_groups,
    team_values,
)
from .team_mapping import normalize_team_values
from .version import get_app_version


class AssessmentDetailsRequest(BaseModel):
    instances: list[dict]


class GoneFindingRef(BaseModel):
    component_uuid: str = Field(min_length=1, max_length=200)
    vulnerability_uuid: str = Field(min_length=1, max_length=200)


class GoneFindingsAcknowledgeRequest(BaseModel):
    project_uuid: str = Field(min_length=1, max_length=200)
    # One finding, or a whole group as the view shows it.
    findings: list[GoneFindingRef] = Field(min_length=1, max_length=20000)
    # False withdraws the acknowledgement.
    acknowledged: bool = True


class GoneFindingAliasRequest(BaseModel):
    project_uuid: str = Field(min_length=1, max_length=200)
    component_uuid: str = Field(min_length=1, max_length=200)
    # The gone finding, and its vulnerability under another id that is still
    # reported on the same component.
    vulnerability_uuid: str = Field(min_length=1, max_length=200)
    alias_vulnerability_uuid: str = Field(min_length=1, max_length=200)
    # The alias's component when the source recreated the component (same
    # identity and version, another UUID); the gone finding's otherwise.
    alias_component_uuid: str | None = Field(default=None, min_length=1, max_length=200)


class GoneFindingSameIssueRequest(BaseModel):
    project_uuid: str = Field(min_length=1, max_length=200)
    # A gone or reported finding, and the reported finding mosa proposed it
    # to be the same issue as (no source names either as the other's alias).
    component_uuid: str = Field(min_length=1, max_length=200)
    vulnerability_uuid: str = Field(min_length=1, max_length=200)
    other_component_uuid: str = Field(min_length=1, max_length=200)
    other_vulnerability_uuid: str = Field(min_length=1, max_length=200)
    # False withdraws the confirmation.
    confirmed: bool = True


class ExportDiscardRequest(BaseModel):
    update_ids: list[str]


class AssessmentDeletionRequest(BaseModel):
    instances: list[dict]
    # A team name, "General", or omitted/null for the whole assessment.
    team: str | None = None
    # With ``team``: the versions of the dedicated block to delete (ADR 0033).
    decides_versions: str | None = None


class AssessmentChangesRequest(BaseModel):
    task_id: str = Field(min_length=1, max_length=200)
    group_id: str = Field(min_length=1, max_length=200)
    team: str = Field(min_length=1, max_length=200)
    rationale: str | None = Field(default=None, max_length=MAX_REVIEW_RATIONALE)
    action: Literal["request", "withdraw"] = "request"
    revisions: dict[str, Annotated[int, Field(ge=0)]]


class AssessmentCleanupRequest(BaseModel):
    # The findings to change.
    instances: list[dict]
    # "apply": give them the assessment of ``source``; "clear": remove theirs.
    action: Literal["apply", "clear"]
    # A team name, "General", or omitted/null for the whole assessment.
    team: str | None = None
    # The finding whose stored assessment is kept (for "apply").
    source: dict | None = None
    # "project|component|vulnerability" to the revision a preview showed.
    revisions: dict[str, int] | None = None
    dry_run: bool = False


class ExportRequest(BaseModel):
    # Omit to export everything that is due.
    update_ids: list[str] | None = None


class AssessmentRestoreRequest(BaseModel):
    task_id: str
    group_ids: list[str] | None = None


@dataclass(frozen=True)
class GeneralApiRouteDeps:
    cache_manager: Any
    logger: Any
    tasks: dict[str, Any]
    dt_settings_cls: Callable[[], Any]
    get_dt_client_cls: Callable[[], type]
    create_tracked_task: Callable[[Any], Any]
    process_grouped_vulns_task: Callable[
        [str, str, str | None, DTClient, str], Awaitable[None]
    ]
    sort_projects_by_version: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]
    load_team_mapping: Callable[[], dict[str, Any]]
    load_team_groups: Callable[[], dict[str, Any]]
    load_rescore_rules: Callable[[], dict[str, Any] | None]
    collect_version_snapshots: Callable[
        ...,
        Awaitable[
            tuple[list[dict[str, Any]], dict[str, Any], dict[str, dict[str, int]]]
        ],
    ]
    group_vulnerabilities: Callable[..., list[dict[str, Any]]]
    calculate_statistics: Callable[[list[dict[str, Any]]], dict[str, Any]]
    get_user_role: Callable[[str], str]
    fetch_current_assessment_analyses: Callable[
        [Any, DTClient], Awaitable[list[Any]]
    ]
    collect_assessment_conflicts: Callable[
        [AssessmentRequest, list[Any]], list[dict[str, Any]]
    ]
    build_assessment_payloads: Callable[
        [AssessmentRequest, str, str], list[tuple[dict, dict]]
    ]
    get_bom_analysis_cache_cls: Callable[[], type]
    default_dependency_chain_limit: int
    service_unavailable_response: dict[int | str, dict[str, Any]]
    not_found_response: dict[int | str, dict[str, Any]]
    # Agent code evidence (see code_evidence_services); None disables it.
    code_evidence_store: Any = None
    # A user's read of a product renews its interest for the background sync
    # (``ProductInterest.touch``; ADR 0004, "Interest and leases").
    note_interest: Callable[[str, str | None], None] = lambda *_args: None
    get_grouped_vuln_cache_revision: Callable[..., Any] = lambda **_kwargs: None
    run_group_build: Callable[..., Awaitable[Any]] = asyncio.to_thread
    build_capacity: JobCapacity | None = None
    review_capacity: JobCapacity = field(default_factory=lambda: JobCapacity(4))
    # Wraps the client a grouped-findings task opens (the managed project
    # surface, see project_backends.ManagedBackends); identity by default.
    wrap_dt_client: Callable[[Any], Any] = lambda client: client
    group_query_executor: Any = None
    detail_executor: Any = None
    task_event_hub: Any = None
    publish_local_save: Callable[[list[tuple[str, str, str]]], None] | None = None
    # The team mapping as stored (``logic.load_team_mapping_document``): it
    # lists every team, also one without entries, for team groups and
    # aliases. ``None`` reads them from ``load_team_mapping``.
    load_team_mapping_document: Callable[[], dict[str, Any]] | None = None


def _team_document(deps: Any, team_mapping: dict[str, Any]) -> dict[str, Any]:
    """The mapping that names every team: the stored document, or the
    selector mapping where the deps do not offer it."""
    load = getattr(deps, "load_team_mapping_document", None)
    return load() if callable(load) else team_mapping


TASK_EVENT_LOG_TAIL = 20


def _public_task_status(
    task: dict[str, Any],
    *,
    include_result: bool,
    log_limit: int | None = None,
) -> dict[str, Any]:
    payload = {
        key: value
        for key, value in task.items()
        if not key.startswith("_") and (include_result or key != "result")
    }
    log = payload.get("log")
    if log_limit is not None and isinstance(log, list) and len(log) > log_limit:
        payload["log_offset"] = len(log) - log_limit
        payload["log"] = log[-log_limit:]
    return payload


def _grouped_vuln_task_key(
    deps: GeneralApiRouteDeps,
    *,
    name: str,
    cve: str | None,
    response_mode: str,
) -> tuple[str, str, str, str, str]:
    cache_revision = deps.get_grouped_vuln_cache_revision(name=name)
    team_mapping = deps.load_team_mapping()
    revision_text = json.dumps(cache_revision, sort_keys=True, default=str)
    mapping_text = json.dumps(team_mapping, sort_keys=True, default=str)
    mapping_fingerprint = hashlib.sha256(mapping_text.encode("utf-8")).hexdigest()
    return (
        str(name or "").strip().lower(),
        str(cve or "").strip().lower(),
        response_mode,
        revision_text,
        mapping_fingerprint,
    )


def _grouped_vuln_task_identity(
    task_key: tuple[str, str, str, str, str],
) -> tuple[str, str, str, str]:
    return task_key[0], task_key[1], task_key[2], task_key[4]


def _finalize_grouped_vuln_task_key(
    deps: GeneralApiRouteDeps,
    task_id: str,
) -> None:
    with _TASK_SNAPSHOT_REFRESH_LOCK:
        task = deps.tasks.get(task_id)
        task_key = task.get("_task_key") if isinstance(task, dict) else None
        if (
            not isinstance(task, dict)
            or task.get("status") != "completed"
            or not isinstance(task_key, tuple)
            or len(task_key) != 5
        ):
            return
    # Revision reads can load the entire project list. Publish only if the
    # registry still contains this build when the worker finishes reading.
    revision_text = json.dumps(
        deps.get_grouped_vuln_cache_revision(name=task_key[0]),
        sort_keys=True,
        default=str,
    )
    with _TASK_SNAPSHOT_REFRESH_LOCK:
        if (deps.tasks.get(task_id) is not task or task.get("_task_key") != task_key
                or task.get("status") != "completed"):
            return
        covered_at_start = _task_project_uuids(task)
        task["_task_key"] = (
            task_key[0],
            task_key[1],
            task_key[2],
            revision_text,
            task_key[4],
        )
        task["_task_key_finalized"] = True
        read_seq = getattr(_ASSESSMENT_WRITE_TRACKER, "assessment_write_seq", None)
        if (
            not _task_project_uuids(task) <= covered_at_start
            and callable(read_seq)
            and int(read_seq()) > int(task.get("_assessment_write_seq") or 0)
        ):
            # The build covers versions it did not know when it started (the
            # project list was not loaded, or a version was added), so saves
            # on them during the build did not mark it. Assume one was missed.
            task["_assessment_patch_missed"] = True
        created_at = task.get("created_at")
        logger = getattr(deps, "logger", None)
        if logger is not None and isinstance(created_at, datetime):
            logger.info(
                "Grouped snapshot of %s: built in %.1f s (task %s)",
                task_key[0] or "all projects",
                (datetime.now(UTC) - created_at).total_seconds(),
                task_id,
            )


# The cache manager that knows which local assessment writes the live
# snapshots do not show yet (``CacheManager.confirm_assessment_writes_applied``).
# Without one, a snapshot is reused on its revision alone.
_ASSESSMENT_WRITE_TRACKER: Any = None


def configure_assessment_write_tracker(tracker: Any) -> None:
    global _ASSESSMENT_WRITE_TRACKER
    _ASSESSMENT_WRITE_TRACKER = tracker


def _task_project_uuids(task: dict[str, Any]) -> set[str]:
    """The project versions a grouped task covers, from its revision."""
    task_key = task.get("_task_key")
    if not isinstance(task_key, tuple) or len(task_key) != 5:
        return set()
    try:
        revision = json.loads(task_key[3])
    except (TypeError, ValueError):
        return set()
    versions = revision.get("versions") if isinstance(revision, dict) else None
    return {
        str(version[0])
        for version in versions or []
        if isinstance(version, (list, tuple)) and version and version[0]
    }


def _snapshot_lacks_assessment_write(task: dict[str, Any]) -> str | None:
    """Why a snapshot, built or still building, cannot stand for the current assessments,
    or ``None`` when it can."""
    if task.get("_assessment_patch_missed"):
        return "an assessment change could not be patched into the snapshot"
    tracker = _ASSESSMENT_WRITE_TRACKER
    check = getattr(tracker, "has_unapplied_assessment_writes", None)
    if not callable(check):
        return None
    if check(
        _task_project_uuids(task),
        after_seq=int(task.get("_assessment_write_seq") or 0),
    ):
        return "an assessment was saved that the snapshot does not show yet"
    return None


def _claim_reusable_grouped_vuln_task(
    deps: GeneralApiRouteDeps,
    *,
    task_key: tuple[str, str, str, str, str],
    user: str,
    reasons: list[str] | None = None,
) -> dict[str, Any] | None:
    """A running or current task for the same request, claimed for ``user``.
    ``reasons`` collects why snapshots of the same project were passed over."""
    task_identity = _grouped_vuln_task_identity(task_key)
    with _TASK_SNAPSHOT_REFRESH_LOCK:
        for task in reversed(list(deps.tasks.values())):
            if not isinstance(task, dict):
                continue
            status = str(task.get("status") or "").lower()
            existing_key = task.get("_task_key")
            if not isinstance(existing_key, tuple) or len(existing_key) != 5:
                continue
            same_request = _grouped_vuln_task_identity(existing_key) == task_identity
            if status in {"pending", "running"} or (
                status == "completed" and task.get("_task_key_finalized") is not True
            ):
                # Still building, or built and not yet finalized: join it
                # unless it is already known to lack an assessment write.
                matches = same_request
            elif status == "completed":
                matches = existing_key == task_key
                if same_request and not matches and reasons is not None:
                    reasons.append("the stored source data changed")
            else:
                matches = False
            if matches:
                lacking = _snapshot_lacks_assessment_write(task)
                if lacking is not None:
                    matches = False
                    if reasons is not None:
                        reasons.append(lacking)
            if not matches:
                continue
            owners = task.setdefault(
                "_owners",
                {str(task.get("_owner") or "")},
            )
            if not isinstance(owners, set):
                owners = set(owners if isinstance(owners, (list, tuple)) else ())
                task["_owners"] = owners
            owners.add(user)
            task["_reuse_count"] = int(task.get("_reuse_count") or 0) + 1
            task["_last_accessed_at"] = datetime.now(UTC)
            return task
    return None


def _assessment_identity_key(source: dict[str, Any]) -> tuple[str, str, str] | None:
    return assessment_identity_key(source)


def _build_assessment_payload_lookup(
    payloads: list[tuple[dict, dict]],
) -> tuple[
    dict[str, tuple[dict[str, Any], tuple[str, str, str] | None]],
    dict[tuple[str, str, str], dict[str, Any]],
]:
    by_finding_uuid: dict[
        str, tuple[dict[str, Any], tuple[str, str, str] | None]
    ] = {}
    by_identity: dict[tuple[str, str, str], dict[str, Any]] = {}

    for instance, payload in payloads:
        identity = _assessment_identity_key(instance)
        finding_uuid = instance.get("finding_uuid")
        if finding_uuid:
            by_finding_uuid[str(finding_uuid)] = (payload, identity)
        if identity is not None:
            by_identity[identity] = payload

    return by_finding_uuid, by_identity


def _assessment_payload_for_component(
    component: dict[str, Any],
    by_finding_uuid: dict[str, tuple[dict[str, Any], tuple[str, str, str] | None]],
    by_identity: dict[tuple[str, str, str], dict[str, Any]],
) -> dict[str, Any] | None:
    identity = _assessment_identity_key(component)
    finding_uuid = component.get("finding_uuid")
    if finding_uuid and str(finding_uuid) in by_finding_uuid:
        payload, payload_identity = by_finding_uuid[str(finding_uuid)]
        # The finding UUID comes from the caller. When both sides name a
        # project/component/vulnerability they must agree, or one finding's
        # assessment could be painted onto another in the shared snapshot.
        if payload_identity is None or identity is None or payload_identity == identity:
            return payload

    if identity is None:
        return None
    return by_identity.get(identity)


def _assessment_payload_from_analysis(analysis: dict[str, Any]) -> dict[str, Any]:
    suppressed = (
        analysis.get("isSuppressed")
        if "isSuppressed" in analysis
        else analysis.get("is_suppressed", False)
    )
    payload = {
        "state": analysis.get("analysisState")
        or analysis.get("analysis_state")
        or "NOT_SET",
        "details": analysis.get("analysisDetails")
        or analysis.get("analysis_details")
        or "",
        "suppressed": bool(suppressed),
        "justification": analysis.get("analysisJustification")
        or analysis.get("justification")
        or "NOT_SET",
    }
    if analysis.get("mosaSyncStatus"):
        payload["sync_status"] = analysis["mosaSyncStatus"]
        payload["source_assessment"] = analysis.get("mosaRemote")
    return payload


def _apply_assessment_payload_to_group(
    group: dict[str, Any],
    by_finding_uuid: dict[str, dict[str, Any]],
    by_identity: dict[tuple[str, str, str], dict[str, Any]],
) -> bool:
    changed = False
    for affected_version in group.get("affected_versions") or []:
        for component in affected_version.get("components") or []:
            payload = _assessment_payload_for_component(
                component,
                by_finding_uuid,
                by_identity,
            )
            if payload is None:
                continue

            component["analysis_state"] = payload.get("state", "NOT_SET")
            component["analysis_details"] = payload.get("details", "")
            component["is_suppressed"] = bool(payload.get("suppressed", False))
            if "justification" in payload:
                component["justification"] = payload.get("justification")
            if "sync_status" in payload:
                component["sync_status"] = payload["sync_status"]
                if payload.get("source_assessment"):
                    component["source_assessment"] = payload["source_assessment"]
                else:
                    component.pop("source_assessment", None)
            update_component_restore_metadata(component)
            changed = True
    if changed:
        _refresh_group_rescoring_metadata(group)
    return changed


def _refresh_group_rescoring_metadata(group: dict[str, Any]) -> None:
    """Rebuild aggregate rescoring fields after component detail updates."""
    group["ssvc_summary"] = summarize_ssvc_group(group)
    best_score: float | None = None
    best_vector: str | None = None
    fallback_vector: str | None = None
    vector_adjusted = False
    base_vector = group.get("cvss_vector")

    for affected_version in group.get("affected_versions") or []:
        for component in affected_version.get("components") or []:
            # Historical blocks are records; they do not rescore the finding.
            details = without_historical_blocks(component.get("analysis_details") or "")
            score_match = RE_SCORE.search(details)
            vector_match = RE_VECTOR.search(details)
            score: float | None = None
            if score_match:
                try:
                    score = float(score_match.group(1))
                except ValueError:
                    score = None
            vector = vector_match.group(1).strip() if vector_match else None
            if vector and base_vector:
                sanitized = sanitize_rescored_vector(base_vector, vector)
                vector_adjusted = vector_adjusted or sanitized != vector
                vector = sanitized
            if vector and fallback_vector is None:
                fallback_vector = vector
            if score is not None and (best_score is None or score > best_score):
                best_score = score
                best_vector = vector

    group["rescored_cvss"] = best_score
    group["rescored_vector"] = best_vector or fallback_vector
    group["rescored_vector_adjusted"] = vector_adjusted
    effective_score = best_score if best_score is not None else group.get("cvss_score")
    if effective_score is not None:
        group["severity"] = score_to_severity(float(effective_score))


def _prepare_grouped_task_replacements(
    groups: list[dict[str, Any]],
    index: dict[str, Any],
    group_ids: set[str],
    by_finding_uuid: dict[str, dict[str, Any]],
    by_identity: dict[tuple[str, str, str], dict[str, Any]],
    team_mapping: dict[str, Any],
) -> dict[int, tuple[dict[str, Any], dict[str, Any]]]:
    positions = index["positions"]
    candidates: list[tuple[int, dict[str, Any]]] = []
    for group_id in group_ids:
        position = positions.get(group_id)
        if not isinstance(position, int) or not 0 <= position < len(groups):
            continue
        candidate = copy.deepcopy(groups[position])
        if _apply_assessment_payload_to_group(
            candidate,
            by_finding_uuid,
            by_identity,
        ):
            refresh_group_restore_metadata(candidate)
            candidate.update(assessment_compliance_fields(candidate))
            candidates.append((position, candidate))

    if not candidates:
        return {}

    summaries = summarize_grouped_vulnerabilities(
        [candidate for _position, candidate in candidates],
        team_mapping,
    )
    replacements: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}
    for (position, candidate), summary in zip(candidates, summaries):
        candidate["list_metadata"] = summary.get("list_metadata") or {}
        replacements[position] = (candidate, summary)
    return replacements


def _apply_grouped_task_replacements(
    groups: list[dict[str, Any]],
    replacements: dict[int, tuple[dict[str, Any], dict[str, Any]]],
) -> None:
    for position, (candidate, _summary) in replacements.items():
        groups[position] = candidate


def _apply_summary_replacements(
    summaries: list[dict[str, Any]],
    replacements: dict[int, tuple[dict[str, Any], dict[str, Any]]],
) -> None:
    fallback_positions: dict[str, int] | None = None
    for source_position, (_candidate, summary) in replacements.items():
        group_id = str(summary.get("id") or "")
        target_position = source_position
        if (
            target_position >= len(summaries)
            or summaries[target_position].get("id") != group_id
        ):
            if fallback_positions is None:
                fallback_positions = {
                    str(item.get("id")): position
                    for position, item in enumerate(summaries)
                    if item.get("id")
                }
            target_position = fallback_positions.get(group_id, -1)
        if 0 <= target_position < len(summaries):
            summaries[target_position] = summary


def _refresh_grouped_vuln_task_snapshots(
    tasks: dict[str, Any],
    payloads: list[tuple[dict, dict]],
    team_mapping: dict[str, Any],
    *,
    value_changed: bool = True,
) -> int:
    """Patch the live snapshots with these assessment changes.
    ``value_changed`` is False when only the sync status changed (an
    export): a build in progress then still shows the right assessment."""
    tracker = _ASSESSMENT_WRITE_TRACKER
    with _TASK_SNAPSHOT_REFRESH_LOCK:
        # Read the record inside the lock: patches can run in any order,
        # and the last one must not put an older value back.
        payloads = _payloads_as_recorded(tracker, payloads)
        refreshed = _refresh_grouped_vuln_task_snapshots_locked(
            tasks,
            payloads,
            team_mapping,
            flag_running=value_changed,
        )
        # Inside the lock: a request that starts now either sees the write
        # as unapplied, or the snapshots patched.
        confirm = getattr(tracker, "confirm_assessment_writes_applied", None)
        if callable(confirm):
            confirm(
                (identity, payload)
                for instance, payload in payloads
                if (identity := _assessment_identity_key(instance)) is not None
            )
        return refreshed


def _payloads_as_recorded(
    tracker: Any,
    payloads: list[tuple[dict, dict]],
) -> list[tuple[dict, dict]]:
    """The payloads with the value and sync status on record. A payload the
    record has moved past (a later save, patched first) is replaced by the
    recorded value, so the snapshot never goes back to an older one. A save
    changes the sync status too (to pending), and the patched snapshot is
    all that shows it until the next build."""
    read = getattr(tracker, "get_assessment_overlay", None)
    if not callable(read):
        return payloads
    current = []
    for instance, payload in payloads:
        identity = _assessment_identity_key(instance)
        if identity is None:
            current.append((instance, payload))
            continue
        try:
            analysis = read(*identity)
        except Exception:
            analysis = None
        if isinstance(analysis, dict):
            recorded = _assessment_payload_from_analysis(analysis)
            if (
                recorded["state"] != str(payload.get("state") or "NOT_SET")
                or str(recorded["details"]).strip()
                != str(payload.get("details") or "").strip()
                or recorded["suppressed"] != bool(payload.get("suppressed"))
            ):
                payload = {**payload, **recorded}
            elif analysis.get("mosaSyncStatus") and "sync_status" not in payload:
                payload = {
                    **payload,
                    "sync_status": analysis["mosaSyncStatus"],
                    "source_assessment": analysis.get("mosaRemote"),
                }
        current.append((instance, payload))
    return current


def _refresh_grouped_vuln_task_snapshots_locked(
    tasks: dict[str, Any],
    payloads: list[tuple[dict, dict]],
    team_mapping: dict[str, Any],
    *,
    flag_running: bool = True,
) -> int:
    refreshed = 0
    now = datetime.now(UTC)
    by_finding_uuid, by_identity = _build_assessment_payload_lookup(payloads)

    changed_projects = {
        str(instance.get("project_uuid"))
        for instance, _payload in payloads
        if instance.get("project_uuid")
    }

    for task in list(tasks.values()):
        if not isinstance(task, dict):
            continue
        if (
            flag_running
            and changed_projects
            and str(task.get("status") or "").lower() in {"pending", "running"}
        ):
            covered = _task_project_uuids(task)
            # Still building: what it already read may lack this change and
            # there may be nothing to patch yet. Do not reuse it afterwards.
            # A build that started without knowing its versions (project
            # list not loaded yet) may cover any of them.
            if not covered or changed_projects & covered:
                task["_assessment_patch_missed"] = True

        for _attempt in range(3):
            full_result = task.get("_full_result")
            partial_full_result = task.get("_partial_full_result")
            result = task.get("result")
            full_replacements: dict[
                int, tuple[dict[str, Any], dict[str, Any]]
            ] = {}
            partial_replacements: dict[
                int, tuple[dict[str, Any], dict[str, Any]]
            ] = {}
            result_replacements: dict[
                int, tuple[dict[str, Any], dict[str, Any]]
            ] = {}

            if isinstance(full_result, list):
                full_index = get_or_build_assessment_group_index(
                    task,
                    "_assessment_full_group_index",
                    full_result,
                )
                full_group_ids = find_assessment_group_ids(
                    full_index,
                    by_finding_uuid,
                    by_identity,
                )
                full_replacements = _prepare_grouped_task_replacements(
                    full_result,
                    full_index,
                    full_group_ids,
                    by_finding_uuid,
                    by_identity,
                    team_mapping,
                )

            if (
                isinstance(partial_full_result, list)
                and partial_full_result is not full_result
            ):
                partial_index = get_or_build_assessment_group_index(
                    task,
                    "_assessment_partial_group_index",
                    partial_full_result,
                )
                partial_group_ids = find_assessment_group_ids(
                    partial_index,
                    by_finding_uuid,
                    by_identity,
                )
                partial_replacements = _prepare_grouped_task_replacements(
                    partial_full_result,
                    partial_index,
                    partial_group_ids,
                    by_finding_uuid,
                    by_identity,
                    team_mapping,
                )

            if (
                not full_replacements
                and not partial_replacements
                and isinstance(result, list)
            ):
                result_index = get_or_build_assessment_group_index(
                    task,
                    "_assessment_result_group_index",
                    result,
                )
                result_group_ids = find_assessment_group_ids(
                    result_index,
                    by_finding_uuid,
                    by_identity,
                )
                result_replacements = _prepare_grouped_task_replacements(
                    result,
                    result_index,
                    result_group_ids,
                    by_finding_uuid,
                    by_identity,
                    team_mapping,
                )

            if not (
                full_replacements
                or partial_replacements
                or result_replacements
            ):
                break

            if (
                task.get("_full_result") is not full_result
                or task.get("_partial_full_result") is not partial_full_result
                or task.get("result") is not result
            ):
                continue

            if full_replacements and isinstance(full_result, list):
                _apply_grouped_task_replacements(
                    full_result,
                    full_replacements,
                )
                full_by_id = task.get("_full_result_by_id")
                if not isinstance(full_by_id, dict):
                    full_by_id = {
                        item.get("id"): item
                        for item in full_result
                        if item.get("id")
                    }
                    task["_full_result_by_id"] = full_by_id
                for candidate, _summary in full_replacements.values():
                    if candidate.get("id"):
                        full_by_id[candidate["id"]] = candidate
                if task.get("result_mode") == "summary":
                    if isinstance(result, list):
                        _apply_summary_replacements(result, full_replacements)
                else:
                    task["result"] = full_result
            elif partial_replacements and isinstance(partial_full_result, list):
                _apply_grouped_task_replacements(
                    partial_full_result,
                    partial_replacements,
                )
                if task.get("result_mode") == "summary":
                    if isinstance(result, list):
                        _apply_summary_replacements(result, partial_replacements)
                else:
                    task["result"] = partial_full_result
            elif result_replacements and isinstance(result, list):
                _apply_grouped_task_replacements(result, result_replacements)

            if (
                full_replacements
                and partial_replacements
                and isinstance(partial_full_result, list)
            ):
                _apply_grouped_task_replacements(
                    partial_full_result,
                    partial_replacements,
                )

            invalidate_patched_index(task)
            task["updated_at"] = now
            refreshed += 1
            break
        else:
            # The snapshot kept changing under the patch: it was not applied.
            task["_assessment_patch_missed"] = True

    return refreshed


async def start_grouped_vuln_task(
    deps: GeneralApiRouteDeps,
    *,
    name: str,
    cve: str | None,
    response_mode: str,
    user: str,
    token: str | None = None,
    cookies: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Start the grouped-vulnerability computation for a project, or join a
    matching one. Returns ``{"task_id", "reused"}``."""
    deps.note_interest(user, name)
    task_key = await asyncio.to_thread(
        _grouped_vuln_task_key, deps,
        name=name,
        cve=cve,
        response_mode=response_mode,
    )
    reasons: list[str] = []
    reusable_task = _claim_reusable_grouped_vuln_task(
        deps,
        task_key=task_key,
        user=user,
        reasons=reasons,
    )
    if reusable_task is not None:
        _log_grouped_snapshot_choice(deps, name, reusable_task, None)
        return {"task_id": reusable_task["id"], "reused": True}

    task_id = str(uuid.uuid4())
    now = datetime.now(UTC)
    read_seq = getattr(_ASSESSMENT_WRITE_TRACKER, "assessment_write_seq", None)
    with _TASK_SNAPSHOT_REFRESH_LOCK:
        # Recheck under the registry lock so simultaneous requests cannot
        # create duplicate computations between the first lookup and insert.
        reusable_task = _claim_reusable_grouped_vuln_task(
            deps,
            task_key=task_key,
            user=user,
        )
        if reusable_task is not None:
            _log_grouped_snapshot_choice(deps, name, reusable_task, None)
            return {"task_id": reusable_task["id"], "reused": True}
        task_record = {
            "id": task_id,
            "_owner": user,
            "_owners": {user},
            "_project_name": name,
            "_task_key": task_key,
            "_task_key_finalized": False,
            # Every local assessment write up to here is in what the build
            # reads; later ones have to be patched in.
            "_assessment_write_seq": int(read_seq()) if callable(read_seq) else 0,
            "_reuse_count": 0,
            "status": "pending",
            "message": "Starting...",
            "progress": 0,
            "created_at": now,
            "updated_at": now,
            "_last_accessed_at": now,
            "result": None,
            "log": ["Starting..."],
        }

        if deps.build_capacity is not None:
            deps.build_capacity.acquire(user)
        deps.tasks[task_id] = task_record

    async def task_wrapper():
        settings = deps.dt_settings_cls()
        client_cls = deps.get_dt_client_cls()
        async with client_cls(
            settings.api_url,
            api_key=settings.api_key,
            token=token or "",
            cookies=cookies or {},
        ) as client:
            await deps.process_grouped_vulns_task(
                task_id,
                name,
                cve,
                deps.wrap_dt_client(client),
                response_mode,
            )
            await asyncio.to_thread(_finalize_grouped_vuln_task_key, deps, task_id)

    _log_grouped_snapshot_choice(
        deps, name, None, "; ".join(dict.fromkeys(reasons)) or "no snapshot yet"
    )
    work = task_wrapper()
    try:
        job = deps.create_tracked_task(work)
    except BaseException:
        work.close()
        deps.tasks.pop(task_id, None)
        if deps.build_capacity is not None:
            deps.build_capacity.release(user)
        raise
    if deps.build_capacity is not None:
        def finish_build(done: asyncio.Task) -> None:
            # Even cancellation before the coroutine starts returns its slot.
            deps.build_capacity.release(user)
            if done.cancelled() or done.exception() is not None:
                # A failed client setup or finalization cannot remain joinable.
                if deps.tasks.get(task_id) is task_record:
                    now = datetime.now(UTC)
                    task_record.update(status="failed", message="Project build interrupted. Please retry.",
                                       updated_at=now, completed_at=now)
                    if deps.task_event_hub is not None:
                        deps.task_event_hub.notify(task_id)
                if not done.cancelled():
                    deps.logger.error("Project build %s interrupted (%s)", task_id,
                                      type(done.exception()).__name__)

        job.add_done_callback(finish_build)
    return {"task_id": task_id, "reused": False}


def _log_grouped_snapshot_choice(
    deps: GeneralApiRouteDeps,
    name: str,
    reused: dict[str, Any] | None,
    rebuild_reason: str | None,
) -> None:
    """One line per request for a project's grouped snapshot: whether an
    existing one served it, or why a new one is built."""
    logger = getattr(deps, "logger", None)
    if logger is None:
        return
    if reused is not None:
        logger.info(
            "Grouped snapshot of %s: reused task %s (%s)",
            name or "all projects", reused.get("id"), reused.get("status"),
        )
    else:
        logger.info(
            "Grouped snapshot of %s: building a new one (%s)",
            name or "all projects", rebuild_reason,
        )


async def refresh_after_save(
    deps: GeneralApiRouteDeps,
    payloads: list[tuple[dict[str, Any], dict[str, Any]]],
) -> None:
    """Publish local saves after patching snapshots, never on a detail read."""
    if not payloads:
        return

    def refresh():
        _refresh_grouped_vuln_task_snapshots(deps.tasks, payloads, deps.load_team_mapping())
        publish = getattr(deps, "publish_local_save", None)
        if publish is not None:
            publish([key for instance, _ in payloads if (key := assessment_key(instance))])

    try:
        await asyncio.to_thread(refresh)
    except Exception:
        # The write already committed. Reporting a failed save could cause a retry.
        deps.logger.exception("Failed to refresh snapshots or publish local assessment changes")


def refresh_task_snapshots_for_assessments(
    deps: GeneralApiRouteDeps,
    keys: list[tuple[str, str, str]],
    *,
    value_changed: bool = True,
) -> int:
    """Bring the live task snapshots up to date with the stored assessments
    of the given findings, for changes that did not come through a save.
    ``value_changed`` is False when only their sync status changed."""
    payloads = []
    for project_uuid, component_uuid, vulnerability_uuid in keys:
        analysis = deps.cache_manager.get_assessment_overlay(
            project_uuid, component_uuid, vulnerability_uuid
        )
        if analysis is None:
            continue
        payloads.append(
            (
                {
                    "project_uuid": project_uuid,
                    "component_uuid": component_uuid,
                    "vulnerability_uuid": vulnerability_uuid,
                },
                _assessment_payload_from_analysis(analysis),
            )
        )
    if not payloads:
        return 0
    return _refresh_grouped_vuln_task_snapshots(
        deps.tasks,
        payloads,
        deps.load_team_mapping(),
        value_changed=value_changed,
    )


def task_for_user(
    deps: GeneralApiRouteDeps,
    task_id: str,
    user: str,
) -> dict[str, Any] | None:
    return _task_for_user(deps, task_id, user)


def hydrate_task_group_detail(
    deps: GeneralApiRouteDeps,
    task: dict[str, Any],
    group: dict[str, Any],
) -> dict[str, Any]:
    """Full detail for one group: evidence, dependency chains and reopenings."""
    hydrated = copy.deepcopy(group)
    hydrated["evidence_sources"] = evidence_sources(
        hydrated, get_ssvc_enrichment_service().filter_snapshot()
    )
    populate_group_dependency_chains(
        hydrated,
        task.get("_bom_cache_map") or {},
    )
    _, context = _task_group_query_context(deps, task)
    hydrated["reopening"] = context["reopenings"].get(group.get("id"), [])
    return hydrated


GROUP_QUERY_DEFAULTS: dict[str, Any] = {
    "q": "",
    "lifecycle": [],
    "inconsistency_reason": [],
    "found_by": [],
    "original_severity": [],
    "ssvc": [],
    "evidence": [],
    "flags": [],
    "analysis": [],
    "tag": "",
    "team": "",
    "teams": [],
    "team_assessment": "ANY",
    "vuln_id": "",
    "component": "",
    "product_component": "",
    "assignee": "",
    "dependency": [],
    "versions": [],
    "version_ranges": [],
    "cvss_mismatch": False,
    "not_rescored": False,
    "new_findings": False,
    "reopen_reason": "",
    "reopened": False,
    "awaiting_review": False,
    "changes_requested": False,
    "mcp_assessments": False,
    "non_compliant": False,
    "cutoff": "",
    "cutoff_mode": "before",
    "cutoff_basis": "",
    "cutoff_start": "",
    "cutoff_end": "",
    "attributed_before_days": None,
    "attribution_mode": "older",
    "sort_by": "exploitation",
    "sort_order": "desc",
    "offset": 0,
    "limit": 100,
    "cursor": "",
    "include_counts": True,
}


def query_task_group_window(
    deps: GeneralApiRouteDeps,
    task: dict[str, Any],
    **filters: Any,
) -> dict[str, Any]:
    """Filter, sort, and page a completed task's groups.

    Accepts the same filters as ``GET /tasks/{task_id}/groups``; anything
    omitted takes the route's default.
    """
    unknown = sorted(set(filters) - set(GROUP_QUERY_DEFAULTS))
    if unknown:
        raise ValueError(f"Unknown group filter: {', '.join(unknown)}")
    return _query_task_group_window(
        deps,
        task,
        {**copy.deepcopy(GROUP_QUERY_DEFAULTS), **filters},
    )


def _register_project_routes(
    router: APIRouter,
    deps: GeneralApiRouteDeps,
    current_user_dependency: Callable[..., Any],
    client_dependency: Callable[..., Any],
) -> None:
    @router.get("/projects", responses=deps.service_unavailable_response)
    async def search_projects(
        name: str | None = None,
        *,
        client: Annotated[DTClient, Depends(client_dependency)],
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        try:
            projects = await deps.cache_manager.get_projects(client, name or "")
            # Direct versions are mosa's own and are never cached as
            # Dependency-Track projects (ADR 0024).
            return await project_list(client, name or "", projects)
        except Exception as exc:
            deps.logger.error("Error fetching projects from Dependency-Track: %s", type(exc).__name__)
            raise HTTPException(
                status_code=503,
                detail="Dependency-Track unavailable for project search. Please check DT server settings.",
            ) from exc

    @router.get("/project/{project_uuid}/vulnerability-check")
    async def get_vulnerability_check(
        project_uuid: str,
        *,
        client: Annotated[DTClient, Depends(client_dependency)],
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """What mosa's vulnerability check covered for the version: the
        ecosystems it checked and those it did not, the components it could
        not compare, and the verdicts it could not decide.

        For a version another system holds, the feeds are matched as well and
        ``comparison`` says where they agree with that system's findings and
        where they differ. ``comparison`` is absent where mosa's check gives
        the findings. ``report`` is null when nothing is reported: the
        comparison is turned off, or nobody holds the version."""
        # Only the router knows which backend holds a version.
        if not isinstance(client, ManagedBackends):
            return {"report": None}
        try:
            return {"report": await client.check_report(project_uuid)}
        except HTTPException:
            raise
        except Exception as exc:
            # The version's BOM or findings are not held yet and their system
            # did not answer.
            deps.logger.warning("No vulnerability check report: %s", type(exc).__name__)
            raise HTTPException(
                status_code=503, detail="The vulnerability check report is not available right now.",
            ) from exc


def _register_task_routes(
    router: APIRouter,
    deps: GeneralApiRouteDeps,
    current_user_dependency: Callable[..., Any],
) -> None:
    @router.post("/tasks/group-vulns")
    async def start_group_vulns_task(
        name: str,
        request: Request,
        cve: str | None = None,
        response_mode: str = Query("full", pattern="^(full|summary)$"),
        include_completed: bool = False,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        token = forwardable_bearer(request.headers.get("Authorization"))
        started = await start_grouped_vuln_task(
            deps,
            name=canonical_project_name(name),
            cve=cve,
            response_mode=response_mode,
            user=user,
            token=token,
            cookies=dict(request.cookies),
        )

        if include_completed and started["reused"] and response_mode == "summary":
            task = deps.tasks.get(started["task_id"])
            if task and task["status"] == "completed" and task.get("_task_key_finalized"):
                started["completed"] = _public_task_status(
                    task, include_result=False, log_limit=TASK_EVENT_LOG_TAIL,
                )
        return started

    @router.get("/tasks/{task_id}")
    async def get_task_status(
        task_id: str,
        include_result: bool = True,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        task = _task_for_user(deps, task_id, user)
        if not task:
            return {"status": "not_found"}
        # The task lease of an open project.
        deps.note_interest(user, task.get("_project_name"))
        return _public_task_status(task, include_result=include_result)

    @router.get("/tasks/{task_id}/events")
    async def stream_task_events(
        task_id: str,
        request: Request,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        async def event_stream():
            last_payload = ""
            while True:
                task = _task_for_user(deps, task_id, user)
                if not task:
                    payload = {"status": "not_found"}
                    version = 0
                else:
                    payload = _public_task_status(
                        task,
                        include_result=False,
                        log_limit=TASK_EVENT_LOG_TAIL,
                    )
                    version = (
                        deps.task_event_hub.version(task_id)
                        if deps.task_event_hub is not None
                        else 0
                    )

                # ``payload`` is bound per pass, so the function cannot pick up a later one.
                build_payload = lambda payload=payload: json.dumps(payload, default=str)
                text = (
                    deps.task_event_hub.serialized_payload(
                        task_id,
                        version,
                        build_payload,
                    )
                    if task is not None and deps.task_event_hub is not None
                    else build_payload()
                )
                if text != last_payload:
                    yield text + "\n"
                    last_payload = text

                status = str(payload.get("status") or "").lower()
                if status in {"completed", "failed", "not_found"}:
                    break
                if deps.task_event_hub is None:
                    await asyncio.sleep(1)
                    continue

                next_version = await deps.task_event_hub.wait(
                    task_id,
                    version,
                    timeout_seconds=15,
                )
                if next_version == version:
                    yield "\n"

        return progress_stream(request, user, current_user_dependency, event_stream())

    @router.get("/tasks/{task_id}/groups")
    async def get_task_groups(
        task_id: str,
        q: str = "",
        lifecycle: list[str] | None = Query(default=None),
        inconsistency_reason: list[str] | None = Query(default=None),
        found_by: list[str] | None = Query(default=None),
        original_severity: list[str] | None = Query(default=None),
        ssvc: list[str] | None = Query(default=None),
        evidence: list[str] | None = Query(default=None),
        flags: list[str] | None = Query(default=None),
        analysis: list[str] | None = Query(default=None),
        tag: str = "",
        team: str = "",
        teams: list[str] | None = Query(default=None),
        team_assessment: str = Query("ANY", pattern="^(ANY|MISSING|DOCUMENTED)$"),
        vuln_id: str = Query("", alias="id"),
        product_component: str = "",
        component: str = "",
        assignee: str = "",
        dependency: list[str] | None = Query(default=None),
        versions: list[str] | None = Query(default=None),
        version_ranges: list[str] | None = Query(
            default=None,
            description="ORed numeric ranges, each with up to two space-separated bounds, e.g. >=6.0.0 <=6.15.6.",
        ),
        cvss_mismatch: bool = False,
        not_rescored: bool = False,
        new_findings: bool = False,
        reopen_reason: Literal["", "assessment_changed", "assessment_cleared", "team_removed", "changes_requested", "resubmitted", "unknown"] = "",
        reopened: bool = False,
        awaiting_review: bool = False,
        changes_requested: bool = False,
        mcp_assessments: bool = False,
        non_compliant: bool = False,
        cutoff: str = "",
        cutoff_mode: str = Query("before", pattern="^(before|after|between)$"),
        cutoff_basis: str = Query("", pattern="^(|published|attributed)$"),
        cutoff_start: str = "",
        cutoff_end: str = "",
        attributed_before_days: int | None = Query(default=None, ge=1),
        attribution_mode: str = Query("older", pattern="^(older|younger)$"),
        sort: str = Query("exploitation"),
        order: str = Query("desc", pattern="^(asc|desc)$"),
        offset: int = Query(0, ge=0),
        cursor: str = "",
        limit: int = Query(100, ge=1, le=1000),
        include_counts: bool = True,
        generation: int = Query(0, ge=0),
        view_id: str = Query("", max_length=64, pattern=r"^[a-zA-Z0-9_-]*$"),
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ) -> dict[str, Any]:
        task = _task_for_user(deps, task_id, user)
        if not task:
            raise HTTPException(status_code=404, detail="Task not found")
        is_partial_summary = (
            task.get("result_mode") == "summary"
            and task.get("partial_result_available")
            and task.get("_group_query_index") is not None
        )
        if task.get("status") != "completed" and not is_partial_summary:
            raise HTTPException(status_code=409, detail="Task is not completed")

        try:
            query_args = (
                deps,
                task,
                {
                    "q": q,
                    "lifecycle": split_query_values(lifecycle),
                    "inconsistency_reason": split_query_values(
                        inconsistency_reason
                    ),
                    "found_by": split_query_values(found_by),
                    "original_severity": split_query_values(original_severity),
                    "ssvc": split_query_values(ssvc),
                    "evidence": split_query_values(evidence),
                    "flags": split_query_values(flags),
                    "analysis": split_query_values(analysis),
                    "tag": tag,
                    "team": team,
                    "teams": teams or [],
                    "team_assessment": team_assessment,
                    "vuln_id": vuln_id,
                    "component": component,
                    "product_component": product_component,
                    "assignee": assignee,
                    "dependency": split_query_values(dependency),
                    "versions": split_query_values(versions),
                    "version_ranges": version_ranges,
                    "cvss_mismatch": cvss_mismatch,
                    "not_rescored": not_rescored,
                    "new_findings": new_findings,
                    "reopen_reason": reopen_reason,
                    "reopened": reopened,
                    "awaiting_review": awaiting_review,
                    "changes_requested": changes_requested,
                    "mcp_assessments": mcp_assessments,
                    "non_compliant": non_compliant,
                    "cutoff": cutoff,
                    "cutoff_mode": cutoff_mode,
                    "cutoff_basis": cutoff_basis,
                    "cutoff_start": cutoff_start,
                    "cutoff_end": cutoff_end,
                    "attributed_before_days": attributed_before_days,
                    "attribution_mode": attribution_mode,
                    "sort_by": sort,
                    "sort_order": order,
                    "offset": offset,
                    "limit": limit,
                    "cursor": cursor,
                    "include_counts": include_counts,
                },
            )
            if deps.group_query_executor is None:
                response = await asyncio.to_thread(
                    _query_task_group_window,
                    *query_args,
                )
            else:
                response = await deps.group_query_executor.run(
                    _query_task_group_window,
                    *query_args,
                    probe_cache=True, owner=user,
                    key=(user, task_id, "groups", view_id),
                    generation=generation,
                )
        except QuerySupersededError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except QueryCapacityError as exc:
            raise HTTPException(
                status_code=429,
                detail=str(exc),
                headers={"Retry-After": "1"},
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        response["result_mode"] = task.get("result_mode")
        response["partial"] = task.get("status") != "completed"
        response["partial_versions_completed"] = task.get("partial_versions_completed")
        response["partial_total_versions"] = task.get("partial_total_versions")
        response["partial_publish_in_progress"] = task.get(
            "partial_publish_in_progress"
        )
        response["versions_completed"] = task.get("versions_completed")
        response["versions_total"] = task.get("versions_total")
        return response

    @router.get("/tasks/{task_id}/group-details")
    async def get_task_group_details_window(
        task_id: str,
        q: str = "",
        lifecycle: list[str] | None = Query(default=None),
        inconsistency_reason: list[str] | None = Query(default=None),
        found_by: list[str] | None = Query(default=None),
        original_severity: list[str] | None = Query(default=None),
        ssvc: list[str] | None = Query(default=None),
        evidence: list[str] | None = Query(default=None),
        flags: list[str] | None = Query(default=None),
        analysis: list[str] | None = Query(default=None),
        tag: str = "",
        team: str = "",
        teams: list[str] | None = Query(default=None),
        team_assessment: str = Query("ANY", pattern="^(ANY|MISSING|DOCUMENTED)$"),
        vuln_id: str = Query("", alias="id"),
        product_component: str = "",
        component: str = "",
        assignee: str = "",
        dependency: list[str] | None = Query(default=None),
        versions: list[str] | None = Query(default=None),
        version_ranges: list[str] | None = Query(
            default=None,
            description="ORed numeric ranges, each with up to two space-separated bounds, e.g. >=6.0.0 <=6.15.6.",
        ),
        cvss_mismatch: bool = False,
        not_rescored: bool = False,
        new_findings: bool = False,
        reopen_reason: Literal["", "assessment_changed", "assessment_cleared", "team_removed", "changes_requested", "resubmitted", "unknown"] = "",
        reopened: bool = False,
        awaiting_review: bool = False,
        changes_requested: bool = False,
        mcp_assessments: bool = False,
        non_compliant: bool = False,
        cutoff: str = "",
        cutoff_mode: str = Query("before", pattern="^(before|after|between)$"),
        cutoff_basis: str = Query("", pattern="^(|published|attributed)$"),
        cutoff_start: str = "",
        cutoff_end: str = "",
        attributed_before_days: int | None = Query(default=None, ge=1),
        attribution_mode: str = Query("older", pattern="^(older|younger)$"),
        sort: str = Query("exploitation"),
        order: str = Query("desc", pattern="^(asc|desc)$"),
        offset: int = Query(0, ge=0),
        cursor: str = "",
        limit: int = Query(100, ge=1, le=1000),
        include_counts: bool = True,
        generation: int = Query(0, ge=0),
        view_id: str = Query("", max_length=64, pattern=r"^[a-zA-Z0-9_-]*$"),
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ) -> dict[str, Any]:
        task = _task_for_user(deps, task_id, user)
        if not task:
            raise HTTPException(status_code=404, detail="Task not found")
        if task.get("status") != "completed":
            raise HTTPException(status_code=409, detail="Task is not completed")

        try:
            query_args = (
                deps,
                task,
                {
                    "q": q,
                    "lifecycle": split_query_values(lifecycle),
                    "inconsistency_reason": split_query_values(
                        inconsistency_reason
                    ),
                    "found_by": split_query_values(found_by),
                    "original_severity": split_query_values(original_severity),
                    "ssvc": split_query_values(ssvc),
                    "evidence": split_query_values(evidence),
                    "flags": split_query_values(flags),
                    "analysis": split_query_values(analysis),
                    "tag": tag,
                    "team": team,
                    "teams": teams or [],
                    "team_assessment": team_assessment,
                    "vuln_id": vuln_id,
                    "component": component,
                    "product_component": product_component,
                    "assignee": assignee,
                    "dependency": split_query_values(dependency),
                    "versions": split_query_values(versions),
                    "version_ranges": version_ranges,
                    "cvss_mismatch": cvss_mismatch,
                    "not_rescored": not_rescored,
                    "new_findings": new_findings,
                    "reopen_reason": reopen_reason,
                    "reopened": reopened,
                    "awaiting_review": awaiting_review,
                    "changes_requested": changes_requested,
                    "mcp_assessments": mcp_assessments,
                    "non_compliant": non_compliant,
                    "cutoff": cutoff,
                    "cutoff_mode": cutoff_mode,
                    "cutoff_basis": cutoff_basis,
                    "cutoff_start": cutoff_start,
                    "cutoff_end": cutoff_end,
                    "attributed_before_days": attributed_before_days,
                    "attribution_mode": attribution_mode,
                    "sort_by": sort,
                    "sort_order": order,
                    "offset": offset,
                    "limit": limit,
                    "cursor": cursor,
                    "include_counts": include_counts,
                },
            )
            if deps.group_query_executor is None:
                response = await asyncio.to_thread(
                    _query_task_group_window,
                    *query_args,
                    hydrate_full=True,
                )
            else:
                response = await deps.group_query_executor.run(
                    _query_task_group_window,
                    *query_args,
                    hydrate_full=True,
                    probe_cache=True, owner=user,
                    key=(user, task_id, "group-details", view_id),
                    generation=generation,
                )
        except QuerySupersededError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except QueryCapacityError as exc:
            raise HTTPException(
                status_code=429,
                detail=str(exc),
                headers={"Retry-After": "1"},
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        response["result_mode"] = "full"
        response["source_result_mode"] = task.get("result_mode")
        return response

    @router.get("/tasks/{task_id}/groups/{group_id:path}")
    async def get_task_group_detail(
        task_id: str,
        group_id: str,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        task = _task_for_user(deps, task_id, user)
        if not task:
            raise HTTPException(status_code=404, detail="Task not found")

        full_by_id = task.get("_full_result_by_id") or {}
        group = full_by_id.get(group_id)
        if group is None:
            raise HTTPException(status_code=404, detail="Vulnerability group not found")

        def hydrate_group_detail() -> dict[str, Any]:
            return hydrate_task_group_detail(deps, task, group)

        if deps.detail_executor is None:
            return await asyncio.to_thread(hydrate_group_detail)
        return await deps.detail_executor.run(hydrate_group_detail, wait_for_capacity=False)

    @router.get("/tasks/{task_id}/statistics")
    async def get_task_statistics(
        task_id: str,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        task = _task_for_user(deps, task_id, user)
        if not task:
            raise HTTPException(status_code=404, detail="Task not found")
        if task.get("status") != "completed":
            raise HTTPException(status_code=409, detail="Task is not completed")

        grouped = task.get("_full_result")
        if not isinstance(grouped, list):
            grouped = task.get("result") if isinstance(task.get("result"), list) else []

        stats = await asyncio.to_thread(deps.calculate_statistics, grouped)
        stats["exploitation"] = await asyncio.to_thread(exploitation_statistics, grouped)
        stats.update(task.get("_statistics_rollup") or {})
        return stats


def _register_statistics_route(
    router: APIRouter,
    deps: GeneralApiRouteDeps,
    current_user_dependency: Callable[..., Any],
    client_dependency: Callable[..., Any],
) -> None:
    async def reserve_statistics_slot(user: str = Depends(current_user_dependency)):
        if deps.build_capacity is not None:
            deps.build_capacity.acquire(user)
        try:
            yield
        finally:
            if deps.build_capacity is not None:
                deps.build_capacity.release(user)

    @router.get("/statistics", responses=deps.service_unavailable_response,
                dependencies=[Depends(reserve_statistics_slot)])
    async def get_statistics(
        name: str | None = None,
        cve: str | None = None,
        *,
        client: Annotated[DTClient, Depends(client_dependency)],
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        if name:
            name = canonical_project_name(name)
        try:
            # Every backend's versions: a direct project has statistics as well.
            projects = await with_direct_versions(
                client, name or "", await deps.cache_manager.get_projects(client, name or "")
            )
        except Exception as exc:
            deps.logger.error("Error fetching projects from Dependency-Track: %s", type(exc).__name__)
            raise HTTPException(
                status_code=503,
                detail="Dependency-Track unavailable when fetching statistics. Please verify DT server is reachable.",
            ) from exc

        versions = [p for p in projects if p.get("name") == name] if name else projects
        if not versions:
            return {
                "severity_counts": {},
                "state_counts": {},
                "total_unique": 0,
                "total_findings": 0,
                "affected_projects_count": 0,
                "version_counts": {},
            }

        versions = deps.sort_projects_by_version(versions)
        team_mapping = await asyncio.to_thread(deps.load_team_mapping)
        (
            combined_data,
            bom_cache_map,
            version_severity_counts,
        ) = await deps.collect_version_snapshots(
            versions,
            client,
            cve,
            team_mapping,
        )
        def aggregate():
            version_counts = {
                entry["version"].get("version"): len(entry["vulnerabilities"])
                for entry in combined_data
            }
            grouped = deps.group_vulnerabilities(
                combined_data, project_boms={}, processed_boms=bom_cache_map, include_dependency_paths=False
            )
            stats = deps.calculate_statistics(grouped)
            stats["exploitation"] = exploitation_statistics(grouped)
            stats.update(
                build_grouped_vuln_statistics_rollup(
                    versions,
                    combined_data,
                    version_counts,
                    version_severity_counts,
                )
            )
            return stats

        return await deps.run_group_build(aggregate)


def _assessment_review_scope(
    deps: GeneralApiRouteDeps, task_id: str, group_id: str, user: str
) -> list[dict[str, Any]]:
    groups = _completed_task_full_groups(deps, task_id, user)
    for group in groups:
        if group.get("id") == group_id:
            return assessment_group_instances(group)
    raise HTTPException(status_code=404, detail="Vulnerability not found")


def _assessment_approval_scope(
    deps: GeneralApiRouteDeps, req: AssessmentRequest, user: str
) -> list[dict[str, Any]] | None:
    """Include related findings even when a legacy approval names a subset."""
    if req.approve and deps.get_user_role(user).upper() != "REVIEWER":
        raise AssessmentPermissionError("Only reviewers can approve an assessment")
    scope: list[dict[str, Any]] | None = None
    if req.review_task_id or req.review_group_id:
        if not req.review_task_id or not req.review_group_id:
            raise AssessmentValidationError("Name both the review task and vulnerability")
        scope = _assessment_review_scope(deps, req.review_task_id, req.review_group_id, user)
    return assessment_save_scope(req, scope, deps.tasks, deps.cache_manager)


def _team_alias_map(team_mapping: dict[str, Any]) -> dict[str, str]:
    """Team or alias (lower case) to its team, from either mapping format."""
    aliases: dict[str, str] = {}
    for raw_value in team_values(team_mapping):
        values = raw_value if isinstance(raw_value, list) else [raw_value]
        teams = [
            str(value or "").strip()
            for value in values
            if str(value or "").strip()
        ]
        if not teams:
            continue
        primary = teams[0]
        for team in teams:
            aliases.setdefault(team.lower(), primary)
    return aliases


def _configured_rescore_rules(deps: Any) -> dict[str, Any]:
    """Rescore rules are optional; a deployment without them simply skips them."""
    load_rescore_rules = getattr(deps, "load_rescore_rules", None)
    if not callable(load_rescore_rules):
        return {}
    return load_rescore_rules() or {}


def _stable_query_context_digest(*values: Any) -> str:
    payload = json.dumps(
        values,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _task_group_query_context(
    deps: GeneralApiRouteDeps,
    task: dict[str, Any],
    *,
    cache_only: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    group_index = get_or_build_task_group_query_index(task, cache_only=cache_only)
    if group_index is None:
        return None
    rescore_rules = _configured_rescore_rules(deps)
    load_team_mapping = getattr(deps, "load_team_mapping", None)
    team_mapping = load_team_mapping() if callable(load_team_mapping) else {}
    load_team_groups = getattr(deps, "load_team_groups", None)
    team_group_config = load_team_groups() if callable(load_team_groups) else {}
    team_document = _team_document(deps, team_mapping)
    config_digest = _stable_query_context_digest(
        rescore_rules,
        team_mapping,
        team_document,
        team_group_config,
    )
    cache_key = (group_index.setdefault("_context_token", object()), config_digest)
    context_lock = task.setdefault("_group_query_context_lock", threading.RLock())

    # Avoid holding up unrelated cache hits behind a context rebuild.
    if not context_lock.acquire(blocking=not cache_only):
        return None
    try:
        cached = task.get("_group_query_context")
        if (
            isinstance(cached, dict)
            and cached.get("cache_key") == cache_key
        ):
            return group_index, cached
        if cache_only:
            return None

        try:
            team_groups = resolve_team_groups(
                team_group_config,
                team_document,
            )
            team_group_structure = canonical_team_group_structure(
                team_group_config,
                team_document,
            )
        except ValueError as exc:
            deps.logger.warning(
                "Ignoring invalid team group configuration: %s",
                exc,
            )
            team_groups = {}
            team_group_structure = {}

        project_ids = sorted({
            version['project_uuid']
            for row in group_index['rows']
            for version in row['group'].get('affected_versions', [])
            if version.get('project_uuid')
        })
        reopenings_by_key = (deps.cache_manager.assessment_outbox.list_current_reopenings(project_ids)
                             if project_ids else {})
        reopenings = {}
        for row in group_index['rows']:
            group = row['group']
            reasons = []
            versions = group.get('affected_versions', []) if reopenings_by_key else ()
            for version in versions:
                for component in version.get('components', []):
                    key = (version.get('project_uuid'), component.get('component_uuid'), component.get('vulnerability_uuid'))
                    for reason in reopenings_by_key.get(key, []):
                        reasons.append({**reason, 'project_version': version.get('project_version'),
                                        'component_name': component.get('component_name')})
            merged_reasons = {}
            for reason in reasons:
                event = {key: value for key, value in reason.items()
                         if key not in ('project_version', 'component_name')}
                event_key = json.dumps(event, sort_keys=True)
                merged = merged_reasons.setdefault(event_key, {**event, 'versions': set(), 'components': set()})
                if reason.get('project_version'):
                    merged['versions'].add(reason['project_version'])
                if reason.get('component_name'):
                    merged['components'].add(reason['component_name'])
            reopenings[group['id']] = [
                {**{key: value for key, value in event.items() if key not in ('versions', 'components')},
                 'project_version': ', '.join(sorted(event['versions'])),
                 'component_name': ', '.join(sorted(event['components']))}
                for event in merged_reasons.values()
            ]
            codes = sorted({reason['reason_code'] for reason in reasons})
            row['fields']['reopen_reasons'] = codes
            row['fields']['reopened'] = bool(reasons)
            # Do not write live reopening state into shared snapshot groups.
            metadata = group.get('list_metadata') or {}
            row.setdefault('source', group)
            row['group'] = {**group, 'list_metadata': {
                **metadata, 'reopen_reasons': codes, 'reopened': bool(reasons),
            }}

        # These fields are populated after the static query index is built.
        group_index['counts']['reopened'] = sum(bool(row['fields']['reopened']) for row in group_index['rows'])
        group_index['counts']['reopen_reason'] = {
            code: sum(code in row['fields']['reopen_reasons'] for row in group_index['rows'])
            for code in ('assessment_changed', 'assessment_cleared', 'team_removed', 'changes_requested', 'resubmitted', 'unknown')
        }

        context = {
            "cache_key": cache_key,
            "dynamic_context_key": config_digest,
            "reopenings": reopenings,
            "team_aliases": _team_alias_map(team_document),
            "team_groups": team_groups,
            "team_group_structure": team_group_structure,
        }
        task["_group_query_context"] = context
        return group_index, context
    finally:
        context_lock.release()


def _query_task_group_window(
    deps: GeneralApiRouteDeps,
    task: dict[str, Any],
    query_options: dict[str, Any],
    *,
    hydrate_full: bool = False,
    cache_only: bool = False,
) -> dict[str, Any] | None:
    resolved = _task_group_query_context(deps, task, cache_only=cache_only)
    if resolved is None:
        return None
    group_index, context = resolved
    options = dict(query_options)
    options["team_aliases"] = context["team_aliases"]
    options["team_groups"] = context["team_groups"]
    options["team_group_structure"] = context["team_group_structure"]
    options["dynamic_context_key"] = context["dynamic_context_key"]
    response = query_task_groups(
        group_index,
        cache_only=cache_only,
        **options,
    )
    if response is None:
        return None
    if hydrate_full:
        full_by_id = task.get("_full_result_by_id") or {}
        response["items"] = [
            {**full_by_id.get(item.get("id"), item), "evidence_sources": item.get("evidence_sources", [])}
            if isinstance(item, dict)
            else item
            for item in response["items"]
        ]
    else:
        response["items"] = [
            dict(item) if isinstance(item, dict) else item
            for item in response["items"]
        ]
    for item in response["items"]:
        if not isinstance(item, dict):
            continue
        if hydrate_full:
            item["reopening"] = context["reopenings"].get(item.get("id"), [])
    return response


def _filter_bulk_workflow_groups(
    groups: list[dict[str, Any]] | dict[str, Any],
    filters: BulkWorkflowFilters,
    team_aliases: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    result = query_task_groups(
        groups,
        q=filters.q,
        team_aliases=team_aliases,
        lifecycle=filters.lifecycle,
        inconsistency_reason=filters.inconsistency_reason,
        original_severity=filters.original_severity,
        ssvc=filters.ssvc,
        evidence=filters.evidence,
        flags=filters.flags,
        analysis=filters.analysis,
        tag=filters.tag,
        team=filters.team,
        teams=filters.teams,
        team_assessment=filters.team_assessment,
        vuln_id=filters.id,
        component=filters.component,
        product_component=filters.product_component,
        assignee=filters.assignee,
        dependency=filters.dependency,
        versions=filters.versions,
        version_ranges=filters.version_ranges,
        cvss_mismatch=filters.cvss_mismatch,
        not_rescored=filters.not_rescored,
        new_findings=filters.new_findings,
        reopen_reason=filters.reopen_reason,
        reopened=filters.reopened,
        awaiting_review=filters.awaiting_review,
        changes_requested=filters.changes_requested,
        mcp_assessments=filters.mcp_assessments,
        non_compliant=filters.non_compliant,
        cutoff=filters.cutoff,
        cutoff_mode=filters.cutoff_mode,
        cutoff_basis=filters.cutoff_basis,
        cutoff_start=filters.cutoff_start,
        cutoff_end=filters.cutoff_end,
        attributed_before_days=filters.attributed_before_days,
        attribution_mode=filters.attribution_mode,
        sort_by="id",
        sort_order="asc",
        offset=0,
        limit=max(
            1,
            int(groups.get("total") or 0)
            if isinstance(groups, dict)
            else len(groups),
        ),
        include_counts=False,
    )
    return result["items"]


def _filter_bulk_workflow_task_groups(
    deps: GeneralApiRouteDeps,
    task_id: str,
    filters: BulkWorkflowFilters,
    user: str,
) -> list[dict[str, Any]]:
    full_groups = _completed_task_full_groups(deps, task_id, user)
    task = _task_for_user(deps, task_id, user)
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")
    if filters.reopened or filters.reopen_reason:
        summary_index, _ = _task_group_query_context(deps, task)
    else:
        summary_index = get_or_build_task_group_query_index(task)
    load_team_mapping = getattr(deps, "load_team_mapping", None)
    team_mapping = load_team_mapping() if callable(load_team_mapping) else {}
    if filters.flags:
        filtered_summaries = query_task_group_window(
            deps, task, **filters.model_dump(exclude={"group_id", "id"}),
            vuln_id=filters.id, limit=max(1, len(full_groups)), include_counts=False,
        )["items"]
    else:
        filtered_summaries = _filter_bulk_workflow_groups(
            summary_index, filters,
            team_aliases=_team_alias_map(_team_document(deps, team_mapping)),
        )
    if filters.group_id:
        filtered_summaries = [
            summary
            for summary in filtered_summaries
            if str(summary.get("id") or "") == filters.group_id
        ]
    full_group_lookup = task.get("_full_result_by_id")
    if not isinstance(full_group_lookup, dict):
        full_group_lookup = {
            str(group.get("id") or ""): group
            for group in full_groups
            if str(group.get("id") or "")
        }
    filtered_groups = []
    for summary in filtered_summaries:
        full_group = full_group_lookup.get(str(summary.get("id") or ""))
        if full_group is None:
            continue
        list_metadata = summary.get("list_metadata")
        filtered_groups.append(
            {
                **full_group,
                **(
                    {"list_metadata": dict(list_metadata)}
                    if isinstance(list_metadata, dict)
                    else {}
                ),
            }
        )

    return filtered_groups


def _bulk_workflow_context(
    deps: GeneralApiRouteDeps,
    req: BulkWorkflowRequest,
    user: str,
    workflow_id: str,
    source: Any = None,
) -> BulkWorkflowContext:
    return BulkWorkflowContext(
        task_id=req.task_id,
        groups=_filter_bulk_workflow_task_groups(
            deps,
            req.task_id,
            req.filters,
            user,
        ),
        user=user,
        team_mapping=deps.load_team_mapping(),
        rescore_rules=_configured_rescore_rules(deps),
        ticket_histories=getattr(deps.cache_manager, "get_ticket_histories", None),
        source=source,
        include_new_findings=frozenset(
            str(group_id) for group_id in getattr(req, "include_new_findings", None) or []
        ),
        stored_assessments=getattr(deps.cache_manager, "get_cached_assessments", None),
        unknown_component_records=getattr(
            deps.cache_manager, "unknown_component_records", None
        ),
    )


async def _apply_bulk_workflow_payloads(
    deps: GeneralApiRouteDeps,
    client: DTClient,
    payloads: list[tuple[dict[str, Any], dict[str, Any]]],
    *,
    author: str | None = None,
    progress_callback: Callable[[int, int, dict[str, Any]], Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    persisted, payloads, changed = await persist_bulk_changes(
        deps.cache_manager, payloads, author=author
    )

    await refresh_after_save(deps, payloads)

    finalized = _accepted_assessment_results(payloads, persisted)
    if progress_callback is not None:
        for completed, result in enumerate(finalized, start=1):
            callback_result = progress_callback(completed, len(finalized), result)
            if inspect.isawaitable(callback_result):
                await callback_result
    outcome = {
        "succeeded": 0,
        "queued": sum(1 for result in finalized if result.get("queued")),
        "failed": 0,
    }
    if changed:
        outcome[CHANGED_SINCE_PREVIEW] = changed
    return finalized, outcome


def _assessment_error_response(error: AssessmentUseCaseError) -> JSONResponse:
    """Preserve the comparison data the editor needs to reconcile a stale save."""
    if isinstance(error, AssessmentConflictError):
        return JSONResponse(
            status_code=409,
            content={"status": "conflict", "conflicts": error.conflicts},
        )
    if isinstance(error, AssessmentPermissionError):
        raise HTTPException(status_code=403, detail=str(error)) from error
    if isinstance(error, AssessmentValidationError):
        raise HTTPException(status_code=422, detail=str(error)) from error
    raise error


def _register_assessment_routes(
    router: APIRouter,
    deps: GeneralApiRouteDeps,
    current_user_dependency: Callable[..., Any],
    client_dependency: Callable[..., Any],
) -> None:
    @router.get("/ssvc/models")
    async def ssvc_models(user: Annotated[str, Depends(current_user_dependency)]):
        return {"models": get_ssvc_models()}

    @router.get("/ssvc/exploitation")
    async def ssvc_exploitation(
        user: Annotated[str, Depends(current_user_dependency)],
        # A new list for each request: a default list in the signature would be shared.
        cve: Annotated[list[str], Query(default_factory=list, max_length=20)],
        refresh: bool = False,
    ):
        try:
            return await get_ssvc_enrichment_service().lookup(cve, force=refresh)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    def load_rescore_rules_or_raise() -> dict[str, Any]:
        rules = deps.load_rescore_rules()
        if not rules:
            raise HTTPException(status_code=409, detail="Rescore rules are not configured")
        return rules

    @router.post("/assessments/details")
    async def get_assessment_details(
        req: AssessmentDetailsRequest,
        *,
        client: Annotated[DTClient, Depends(client_dependency)],
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        gathered_results = await deps.fetch_current_assessment_analyses(
            req,
            client,
        )

        results = []
        refreshed_payloads: list[tuple[dict, dict]] = []
        for instance, result in zip(req.instances, gathered_results):
            result_item = {
                "finding_uuid": instance.get("finding_uuid"),
                "project_uuid": instance.get("project_uuid"),
                "component_uuid": instance.get("component_uuid"),
                "vulnerability_uuid": instance.get("vulnerability_uuid"),
                "analysis": None,
                "error": None,
            }
            if isinstance(result, Exception):
                deps.logger.error("Assessment detail read failed (%s)", type(result).__name__)
                result_item["error"] = str(result)
            else:
                result_item["analysis"] = result
                if isinstance(result, dict):
                    refreshed_payloads.append(
                        (instance, _assessment_payload_from_analysis(result))
                    )
            results.append(result_item)

        if refreshed_payloads:
            try:
                refreshed_tasks = await asyncio.to_thread(
                    _refresh_grouped_vuln_task_snapshots,
                    deps.tasks,
                    refreshed_payloads,
                    deps.load_team_mapping(),
                )
                if refreshed_tasks:
                    deps.logger.info(
                        "Refreshed %d grouped vulnerability task snapshot(s) "
                        "after assessment detail reload",
                        refreshed_tasks,
                    )
            except Exception:
                deps.logger.exception(
                    "Failed to refresh grouped vulnerability task snapshots "
                    "after assessment detail reload"
                )

        # Refresh provenance with the same details the form reloads. Full-group
        # metadata can be cached independently from an assessment save.
        try:
            reopening_by_key = await asyncio.to_thread(
                deps.cache_manager.assessment_outbox.list_current_reopenings,
                sorted({item['project_uuid'] for item in results if item.get('project_uuid')}),
            )
            for item in results:
                if not item.get('error'):
                    key = (item.get('project_uuid'), item.get('component_uuid'), item.get('vulnerability_uuid'))
                    item['reopening'] = reopening_by_key.get(key, [])
        except Exception:
            # Missing history must not prevent the technical assessment loading.
            deps.logger.exception('Failed to load approval history with assessment details')

        return results

    @router.post("/assessments/request-changes")
    async def request_assessment_changes_route(
        req: AssessmentChangesRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        if deps.get_user_role(user).upper() != "REVIEWER":
            raise HTTPException(status_code=403, detail="Reviewer role required")
        scope = _assessment_review_scope(deps, req.task_id, req.group_id, user)

        try:
            return await request_assessment_changes(
                deps, scope, team=req.team, rationale=req.rationale, user=user,
                revisions=req.revisions, withdraw=req.action == "withdraw",
                after_persist=lambda payloads: refresh_after_save(deps, payloads),
            )
        except AssessmentUseCaseError as exc:
            return _assessment_error_response(exc)

    @router.post("/assessment/delete")
    async def delete_assessment_route(
        req: AssessmentDeletionRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """Delete one team's assessment of the given findings, or all of it.
        The deletion is exported like any other change."""

        try:
            results = await delete_assessment(
                deps,
                req.instances,
                team=req.team,
                decides_versions=req.decides_versions,
                user=user,
                after_persist=lambda payloads: refresh_after_save(deps, payloads),
            )
        except AssessmentUseCaseError as exc:
            return _assessment_error_response(exc)
        deps.logger.info(
            "%s deleted %s for %d finding(s)",
            user,
            "the whole assessment" if req.team is None else f"the {req.team} assessment",
            len(results),
        )
        return results

    @router.post("/assessment/cleanup")
    async def clean_up_assessment_route(
        req: AssessmentCleanupRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """Make the findings of a vulnerability agree: give the selected ones
        the assessment of one finding, or remove theirs, for one team, the
        Global assessment, or the whole assessment. With ``dry_run`` nothing
        is written and every finding's before and after is returned."""

        try:
            results = await clean_up_assessment(
                deps,
                req.instances,
                action=req.action,
                team=req.team,
                source=req.source,
                user=user,
                revisions=req.revisions,
                dry_run=req.dry_run,
                after_persist=lambda payloads: refresh_after_save(deps, payloads),
            )
        except AssessmentUseCaseError as exc:
            return _assessment_error_response(exc)
        if not req.dry_run:
            deps.logger.info(
                "%s cleaned up %s for %d finding(s) (%s)",
                user,
                "the whole assessment" if req.team is None else f"the {req.team} assessment",
                len(results),
                req.action,
            )
        return results

    @router.get("/export")
    async def get_export_queue(
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """Local assessments waiting for export, for review. The texts of an
        entry are fetched separately; a long queue would carry megabytes."""
        queue = await asyncio.to_thread(
            deps.cache_manager.list_export_queue, include_texts=False
        )
        return {
            "mode": get_export_mode(),
            "pending": queue,
        }

    @router.get("/export/texts")
    async def get_export_texts(
        request: Request,
        update_id: str,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """The text a queued export would write and the text it replaces."""
        entries = await asyncio.to_thread(
            deps.cache_manager.assessment_outbox.pending_export_rows,
            include_texts=True, update_id=update_id,
        )
        if not entries:
            raise HTTPException(status_code=404, detail="No such queued export")
        entry = entries[0]
        local = dict(entry["local"])
        if isinstance(local.get("analysisDetails"), str):
            allow_emails = not getattr(request.state, "access_token", None) and deps.get_user_role(user).upper() == "REVIEWER"
            preview = await asyncio.to_thread(for_export, local["analysisDetails"], allow_emails=allow_emails)
            local["analysisDetails"] = export_text(preview)
        return {
            "update_id": update_id,
            "local": local,
            "source": entry["source"],
        }

    @router.post("/export")
    async def export_assessments(
        req: ExportRequest,
        *,
        client: Annotated[DTClient, Depends(client_dependency)],
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """Export queued assessments now: all of them, or the chosen ones.
        Conflicting findings are skipped until they are resolved."""
        if deps.get_user_role(user).upper() != "REVIEWER":
            raise HTTPException(
                status_code=403, detail="Only reviewers can export assessments"
            )
        if get_export_mode() == EXPORT_MODE_DISABLED:
            raise HTTPException(
                status_code=409,
                detail="Assessment export to Dependency-Track is disabled by configuration",
            )
        outbox = deps.cache_manager.assessment_outbox
        requested = (
            None if req.update_ids is None else {str(value) for value in req.update_ids}
        )
        deps.logger.info(
            "%s requested an export of %s queued assessment(s)",
            user,
            "all" if requested is None else len(requested),
        )

        selection = await asyncio.to_thread(outbox.export_selection, requested)
        attempted = await deps.cache_manager.flush_pending_updates(
            client, update_ids=set(selection), manual=True
        )
        result = await asyncio.to_thread(outbox.export_result, selection, attempted)
        deps.logger.info(
            "Manual export: %d source write(s) attempted, %d deferred while "
            "project synchronization is busy",
            len(attempted), len(result["deferred"]),
        )
        return result

    @router.post("/export/discard")
    async def discard_exports(
        req: ExportDiscardRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """Drop queued exports so they are never sent, for example for a
        project that no longer exists in the source."""
        if deps.get_user_role(user).upper() != "REVIEWER":
            raise HTTPException(
                status_code=403, detail="Only reviewers can discard exports"
            )
        if not req.update_ids:
            raise HTTPException(status_code=422, detail="Name the exports to discard")
        keys = await deps.cache_manager.discard_exports(
            [str(value) for value in req.update_ids], author=user
        )
        deps.logger.info(
            "%s discarded %d of %d requested queued export(s)",
            user,
            len(keys),
            len(req.update_ids),
        )
        return {
            "discarded": len(keys),
            "remaining": await asyncio.to_thread(deps.cache_manager.assessment_outbox.pending_count),
        }

    @router.get("/assessments/history")
    async def get_assessment_history(
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
        limit: int = Query(50, ge=1, le=500),
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """Every local value a finding's assessment has had, newest first."""
        return await asyncio.to_thread(
            deps.cache_manager.get_assessment_history,
            project_uuid,
            component_uuid,
            vulnerability_uuid,
            limit=limit,
        )

    @router.get("/assessments/fields")
    async def get_assessment_fields(
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """A finding's assessment as atomic fields: state, suppression, review
        status, rescoring, and one entry per team."""
        fields = await asyncio.to_thread(
            deps.cache_manager.get_assessment_fields,
            project_uuid,
            component_uuid,
            vulnerability_uuid,
        )
        if fields is None:
            raise HTTPException(
                status_code=404, detail="No assessment is recorded for this finding"
            )
        return fields

    @router.post("/assessments/restore-preview")
    async def preview_assessment_restore(
        req: AssessmentRestoreRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        if deps.get_user_role(user).upper() != "REVIEWER":
            raise HTTPException(status_code=403, detail="Reviewer role required")

        groups = _completed_task_full_groups(deps, req.task_id, user)
        preview = workflow_assessment_restore_preview(groups, req.group_ids)
        return {"task_id": req.task_id, **preview}

    @router.post("/assessments/rescore-rule-preview")
    async def preview_rescore_rule_sync(
        req: AssessmentRestoreRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        if deps.get_user_role(user).upper() != "REVIEWER":
            raise HTTPException(status_code=403, detail="Reviewer role required")

        groups = _completed_task_full_groups(deps, req.task_id, user)
        try:
            preview = build_rescore_rule_sync_preview(
                groups,
                load_rescore_rules_or_raise(),
                req.group_ids,
            )
        except RescoreRuleError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"task_id": req.task_id, **preview}

    @router.post("/assessments/rescore-rule-apply")
    async def apply_rescore_rule_sync(
        req: AssessmentRestoreRequest,
        *,
        client: Annotated[DTClient, Depends(client_dependency)],
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        if deps.get_user_role(user).upper() != "REVIEWER":
            raise HTTPException(status_code=403, detail="Reviewer role required")

        groups = _completed_task_full_groups(deps, req.task_id, user)
        try:
            payloads, skipped = build_rescore_rule_sync_payloads(
                groups,
                load_rescore_rules_or_raise(),
                req.group_ids,
            )
        except RescoreRuleError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        finalized, outcome = await _apply_bulk_workflow_payloads(
            deps,
            client,
            payloads,
            author=user,
        )
        return {
            "task_id": req.task_id,
            "summary": {
                "attempted": len(payloads),
                **outcome,
                **skipped,
            },
            "results": finalized,
        }

    @router.post("/assessments/restore-apply")
    async def apply_assessment_restore(
        req: AssessmentRestoreRequest,
        *,
        client: Annotated[DTClient, Depends(client_dependency)],
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        if deps.get_user_role(user).upper() != "REVIEWER":
            raise HTTPException(status_code=403, detail="Reviewer role required")

        groups = _completed_task_full_groups(deps, req.task_id, user)
        payloads, skipped = workflow_assessment_restore_payloads(groups, req.group_ids)
        finalized, outcome = await _apply_bulk_workflow_payloads(
            deps,
            client,
            payloads,
            author=user,
        )
        return {
            "task_id": req.task_id,
            "summary": {
                "attempted": len(payloads),
                **outcome,
                **skipped,
            },
            "results": finalized,
        }

    @router.post("/assessment")
    async def update_assessment(
        req: AssessmentRequest,
        *,
        client: Annotated[DTClient, Depends(client_dependency)],
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        try:
            return await save_assessment(
                deps,
                req,
                user=user,
                client=client,
                after_persist=lambda payloads: refresh_after_save(deps, payloads),
                approval_instances=_assessment_approval_scope(deps, req, user),
            )
        except AssessmentUseCaseError as exc:
            return _assessment_error_response(exc)

def _register_dependency_route(
    router: APIRouter,
    deps: GeneralApiRouteDeps,
    current_user_dependency: Callable[..., Any],
    client_dependency: Callable[..., Any],
) -> None:
    # Both routes read the components of a project version, so both need a
    # signed-in user: the client dependency alone authenticates nobody.
    @router.get("/project/{project_uuid}/component/{component_uuid}/dependency-chains")
    async def get_dependency_chains(
        response: Response,
        project_uuid: str,
        component_uuid: str,
        limit: Annotated[
            int, Query(ge=1, le=1000)
        ] = deps.default_dependency_chain_limit,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
        client: Annotated[DTClient, Depends(client_dependency)],
    ):
        bom = await deps.cache_manager.get_bom(client, project_uuid)
        if not bom:
            return []
        def resolve_paths():
            processor = deps.get_bom_analysis_cache_cls()(bom, deps.load_team_mapping())
            return processor.get_dependency_paths(
                component_uuid, component_name="", max_paths=limit, return_truncated=True,
            )

        if deps.detail_executor is None:
            paths, truncated = await asyncio.to_thread(resolve_paths)
        else:
            paths, truncated = await deps.detail_executor.run(resolve_paths, wait_for_capacity=False)
        if truncated:
            response.headers["X-Mosa-Paths-Truncated"] = "true"
        return paths

    @router.get("/project/{project_uuid}/sbom-hierarchy")
    async def get_sbom_hierarchy(
        project_uuid: str,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
        client: Annotated[DTClient, Depends(client_dependency)],
    ):
        """Dependency tree of the project's BOM, placed by depth from the root."""
        bom, findings = await asyncio.gather(
            deps.cache_manager.get_bom(client, project_uuid),
            deps.cache_manager.get_vulnerabilities(client, project_uuid),
            return_exceptions=True,
        )
        if isinstance(bom, Exception):
            raise bom
        # Without findings the tree is still shown, but the counts are unknown.
        findings_available = isinstance(findings, list)
        if not bom:
            return {"root": None, "nodes": [], "findings_available": findings_available}

        def build():
            counts = finding_counts(bom, findings) if findings_available else None
            return hierarchy_to_dict(build_hierarchy(bom), counts)

        payload = await asyncio.to_thread(build)
        return {**payload, "findings_available": findings_available}


def cyclonedx_defaults() -> tuple[str, str]:
    """Configured name of mosa's own rating source and property namespace."""
    return (
        os.getenv("MOSA_CYCLONEDX_ASSESSMENT_SOURCE", "").strip()
        or DEFAULT_ASSESSMENT_SOURCE,
        os.getenv("MOSA_CYCLONEDX_PROPERTY_PREFIX", "").strip()
        or DEFAULT_PROPERTY_PREFIX,
    )


def cyclonedx_ticket_prefixes(value: str | None = None) -> tuple[str, ...]:
    """Project keys of ticket references, as requested or configured."""
    text = value if value is not None and value.strip() else os.getenv(
        "MOSA_CYCLONEDX_TICKET_PREFIXES", ""
    )
    return tuple(dict.fromkeys(part.strip() for part in text.split(",") if part.strip()))


def _register_cyclonedx_routes(
    router: APIRouter,
    deps: GeneralApiRouteDeps,
    current_user_dependency: Callable[..., Any],
    client_dependency: Callable[..., Any],
) -> None:
    async def export(
        client: DTClient,
        project_uuid: str,
        variant: str,
        assessment_source: str | None,
        property_prefix: str | None,
        ticket_prefixes: str | None,
        download: bool,
        label: str,
    ) -> Response:
        default_source, default_prefix = cyclonedx_defaults()
        source = (assessment_source or "").strip() or default_source
        prefix = (property_prefix or "").strip() or default_prefix
        if not valid_property_prefix(prefix):
            raise HTTPException(
                status_code=422,
                detail="property_prefix may contain letters, digits, '.', '_' and '-'",
            )
        tickets = cyclonedx_ticket_prefixes(ticket_prefixes)
        if not all(valid_ticket_prefix(item) for item in tickets):
            raise HTTPException(
                status_code=422,
                detail="ticket_prefixes is a comma-separated list of project keys "
                "(a letter, then letters, digits and '_')",
            )
        # The names the team mapping gives to components no team owns.
        load_team_mapping = getattr(deps, "load_team_mapping", None)
        team_mapping = load_team_mapping() if callable(load_team_mapping) else {}
        unowned = normalize_team_values((team_mapping or {}).get("*"))
        try:
            # The inventory is the stored BOM, whichever backend holds the version.
            document = await deps.cache_manager.export_cyclonedx(
                client,
                project_uuid,
                variant,
                assessment_source=source,
                property_prefix=prefix,
                tool_version=get_app_version(),
                unowned_teams=unowned,
                ticket_prefixes=tickets,
            )
        except MatchPending:
            raise
        except Exception as exc:
            deps.logger.error("CycloneDX export of %s failed: %s", project_uuid, type(exc).__name__)
            raise HTTPException(
                status_code=503,
                detail="The project could not be read from Dependency-Track "
                "and is not stored locally.",
            ) from exc
        if document is None:
            raise HTTPException(
                status_code=404, detail="No BOM is stored for this project version"
            )
        headers = {}
        if download:
            headers["Content-Disposition"] = cyclonedx_download_header(label, variant)
        return Response(
            content=json.dumps(document, ensure_ascii=False),
            media_type="application/vnd.cyclonedx+json",
            headers=headers,
        )

    @router.get("/project/{project_uuid}/cyclonedx")
    async def get_project_cyclonedx(
        project_uuid: str,
        variant: str = Query("vdr", pattern="^(inventory|vdr)$"),
        assessment_source: str | None = Query(None, max_length=200),
        property_prefix: str | None = Query(None, max_length=100),
        ticket_prefixes: str | None = Query(None, max_length=500),
        download: bool = False,
        *,
        client: Annotated[DTClient, Depends(client_dependency)],
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """CycloneDX of one project version: ``inventory`` (the BOM) or
        ``vdr`` (the BOM with every finding and its assessment)."""
        return await export(
            client, project_uuid, variant, assessment_source, property_prefix,
            ticket_prefixes, download, project_uuid,
        )

    @router.get("/cyclonedx")
    async def get_named_cyclonedx(
        name: str,
        version: str,
        variant: str = Query("vdr", pattern="^(inventory|vdr)$"),
        assessment_source: str | None = Query(None, max_length=200),
        property_prefix: str | None = Query(None, max_length=100),
        ticket_prefixes: str | None = Query(None, max_length=500),
        download: bool = False,
        *,
        client: Annotated[DTClient, Depends(client_dependency)],
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """The same documents, addressed by the project's full name and its
        version."""
        name = canonical_project_name(name)
        # A full name must mean one backend. The stored project list answers
        # that without a request to Dependency-Track.
        stored = await asyncio.to_thread(deps.cache_manager.get_cached_project_versions)
        clash = await name_clash(client, name, stored)
        if clash is not None:
            deps.logger.warning("Refused a CycloneDX export by name: %r is ambiguous (%s)", name, clash.describe())
            raise HTTPException(
                status_code=409,
                detail=f"The project name {name} is ambiguous: {clash.describe()}. "
                "Use the export of the project version instead.",
            )
        # A project of a backend mosa can list itself is found there, and
        # Dependency-Track is not asked for it (ADR 0038). Any other name is
        # looked up in Dependency-Track, which may hold a project that is
        # literally named like another backend's.
        projects = await live_project_versions(client, name)
        if projects is None:
            try:
                projects = await deps.cache_manager.get_projects(client, name)
            except Exception as exc:
                raise HTTPException(
                    status_code=503,
                    detail="Dependency-Track unavailable for project search.",
                ) from exc
        # A version nobody lists does not exist, also one without uploads: an
        # empty inventory would look like a version that has no components.
        match = next(
            (
                project for project in projects or []
                if project.get("name") == name
                and str(project.get("version") or "") == version
            ),
            None,
        )
        if match is None or not match.get("uuid"):
            raise HTTPException(
                status_code=404, detail="No project with this name and version"
            )
        return await export(
            client, str(match["uuid"]), variant, assessment_source, property_prefix,
            # The file is named after the label; the ID is not a name (ADR 0027).
            ticket_prefixes, download, f"{project_label(name)}-{version}",
        )


def _register_gone_findings_routes(
    router: APIRouter,
    deps: GeneralApiRouteDeps,
    current_user_dependency: Callable[..., Any],
    client_dependency: Callable[..., Any],
) -> None:
    def describe(project_uuid: str) -> dict[str, Any] | None:
        manager = deps.cache_manager
        # Components known only by UUID get their names from local sources
        # once (stored BOM, project archives); see gone_component_names.
        try:
            resolve_gone_component_names(
                manager.finding_lifecycle,
                project_uuid,
                stored_bom=lambda: manager.stored_bom(project_uuid),
                archive_dir=get_project_archive_path(),
            )
        except Exception:
            logger = getattr(deps, "logger", None)
            if logger is not None:
                logger.exception("Could not look up gone components of %s", project_uuid)
        sources = manager.stored_sources(project_uuid)
        name_vulnerabilities(project_uuid, sources)
        aliases = stored_aliases(project_uuid, sources)
        return describe_gone_findings(
            manager.finding_lifecycle,
            manager.assessment_outbox,
            project_uuid,
            aliases=aliases,
            same_issue=same_issue_index(project_uuid, aliases, sources),
        )

    def name_vulnerabilities(project_uuid: str, sources: tuple[list, list]) -> None:
        """Rows made for old records know only the vulnerability's UUID; the
        stored findings and vulnerability records name it."""
        lifecycle = deps.cache_manager.finding_lifecycle
        unnamed = {
            row["vulnerability_uuid"]
            for row in lifecycle.presence(project_uuid).values()
            if not row.get("vuln_id")
        }
        if not unnamed:
            return
        try:
            ids = vuln_ids_by_uuid(DTClient.vulnerability_reference, *sources)
            lifecycle.fill_vuln_ids(
                project_uuid, {uuid: ids[uuid] for uuid in unnamed if uuid in ids}
            )
        except Exception:
            logger = getattr(deps, "logger", None)
            if logger is not None:
                logger.exception("Could not name the vulnerabilities of %s", project_uuid)

    def same_issue_index(
        project_uuid: str, aliases: dict[str, set[str]], sources: tuple[list, list],
    ) -> SameIssueIndex | None:
        """Derive facts and aliases from the same imported rows for this request."""
        manager = deps.cache_manager
        try:
            facts = facts_by_uuid(DTClient.vulnerability_facts, *sources)
            return SameIssueIndex(
                manager.finding_lifecycle.presence(project_uuid), facts, aliases
            )
        except Exception:
            logger = getattr(deps, "logger", None)
            if logger is not None:
                logger.exception("Could not look for same issues in %s", project_uuid)
            return None

    def stored_aliases(project_uuid: str, sources: tuple[list, list]) -> dict[str, set[str]]:
        """The ids of each vulnerability, from what is stored of the
        project version: its findings and its vulnerability records."""
        try:
            return alias_map(DTClient.vulnerability_ids, *sources)
        except Exception:
            logger = getattr(deps, "logger", None)
            if logger is not None:
                logger.exception("Could not read the aliases of %s", project_uuid)
            return {}

    @router.get("/project/{project_uuid}/gone-findings")
    async def get_gone_findings(
        project_uuid: str,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """Findings of a project version Dependency-Track no longer reports,
        with why and when, and the last read of its findings."""
        described = await asyncio.to_thread(describe, project_uuid)
        return described or {
            "project_uuid": project_uuid,
            "last_read": None,
            "gone": {},
            "findings": [],
        }

    @router.get("/project/{project_uuid}/earlier-assessments")
    async def get_earlier_assessments(
        project_uuid: str,
        vulnerability_uuid: str,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """The assessments mosa still holds for gone findings of a
        vulnerability (and of its aliases) in a project version: a starting
        point for a finding without an assessment. Nothing is applied; the
        form saves through the normal flow."""
        manager = deps.cache_manager
        lifecycle = manager.finding_lifecycle
        rows = await asyncio.to_thread(lifecycle.presence, project_uuid)
        own = next(
            (row for row in rows.values() if str(row["vulnerability_uuid"]) == vulnerability_uuid),
            None,
        )
        alias_ids: set[str] = set()
        vuln_id = str((own or {}).get("vuln_id") or "").strip().upper()
        if vuln_id:
            # Aliases from what is stored of the version; no source call.
            sources = await asyncio.to_thread(manager.stored_sources, project_uuid)
            aliases = await asyncio.to_thread(stored_aliases, project_uuid, sources)
            alias_ids = {alias for alias in aliases.get(vuln_id, set()) if alias != vuln_id}
        entries = earlier_assessments(
            rows,
            lambda row: manager.assessment_outbox.get_overlay(
                (project_uuid, row["component_uuid"], row["vulnerability_uuid"])
            ),
            vulnerability_uuid,
            alias_ids,
        )
        return {"project_uuid": project_uuid, "vulnerability_uuid": vulnerability_uuid, "earlier": entries}

    @router.post("/gone-findings/acknowledge")
    async def acknowledge_gone_findings(
        request: GoneFindingsAcknowledgeRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """Acknowledge gone findings for everyone, with who and when; or
        withdraw it. Reviewers only. Findings that are not gone (any more)
        are skipped."""
        if deps.get_user_role(user).upper() != "REVIEWER":
            raise HTTPException(status_code=403, detail="Reviewer role required")
        changed = await asyncio.to_thread(
            deps.cache_manager.finding_lifecycle.acknowledge,
            request.project_uuid,
            [(item.component_uuid, item.vulnerability_uuid) for item in request.findings],
            by=user if request.acknowledged else None,
            at=datetime.now(UTC).isoformat(),
        )
        return {"changed": changed}

    @router.post("/gone-findings/same-issue")
    async def confirm_same_issue(
        request: GoneFindingSameIssueRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """Confirm, or withdraw, that a finding is the same issue as a
        reported one mosa proposed for it (the same description on the same
        component), although no source
        names either as the other's alias. Only a confirmed match can be
        applied and is exported. Reviewers only."""
        if deps.get_user_role(user).upper() != "REVIEWER":
            raise HTTPException(status_code=403, detail="Reviewer role required")
        lifecycle = deps.cache_manager.finding_lifecycle
        finding = (request.component_uuid, request.vulnerability_uuid)
        other = (request.other_component_uuid, request.other_vulnerability_uuid)
        if request.confirmed:
            rows = await asyncio.to_thread(lifecycle.presence, request.project_uuid)
            row = rows.get(finding)
            other_row = rows.get(other)
            if row is None or row.get("status") not in ("gone", "reported"):
                raise HTTPException(status_code=404, detail="Unknown finding")
            if (other_row or {}).get("status") != "reported":
                raise HTTPException(
                    status_code=409, detail="The other finding is not reported"
                )
            sources = await asyncio.to_thread(deps.cache_manager.stored_sources, request.project_uuid)
            aliases = await asyncio.to_thread(stored_aliases, request.project_uuid, sources)
            index = await asyncio.to_thread(
                same_issue_index, request.project_uuid, aliases, sources
            )
            on_component = (
                index is not None
                and any(
                    candidate["component_uuid"] == other[0]
                    and candidate["vulnerability_uuid"] == other[1]
                    for candidate in index.candidates(row)
                )
            )
            reason = index.reason(row, other_row) if on_component else None
            if not reason:
                raise HTTPException(
                    status_code=409,
                    detail="The findings are not proposed as the same issue",
                )
        else:
            reason = None
        changed = await asyncio.to_thread(
            lifecycle.confirm_same_issue,
            request.project_uuid,
            finding,
            other,
            reason=reason,
            by=user if request.confirmed else None,
            at=datetime.now(UTC).isoformat(),
        )
        return {"changed": changed, "reason": reason}

    @router.post("/gone-findings/apply-to-alias")
    async def apply_gone_finding_to_alias(
        request: GoneFindingAliasRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """Propose a gone finding's assessment for its vulnerability under
        another id, still reported on the same component: copied when that
        finding has none, else the team blocks it lacks are added as
        historical blocks. Saved pending review, through the normal
        write path. Reviewers only."""
        if deps.get_user_role(user).upper() != "REVIEWER":
            raise HTTPException(status_code=403, detail="Reviewer role required")
        manager = deps.cache_manager
        gone_key = (request.project_uuid, request.component_uuid, request.vulnerability_uuid)
        alias_component = request.alias_component_uuid or request.component_uuid
        alias_key = (request.project_uuid, alias_component, request.alias_vulnerability_uuid)
        sources = await asyncio.to_thread(manager.stored_sources, request.project_uuid)
        await asyncio.to_thread(name_vulnerabilities, request.project_uuid, sources)
        rows = await asyncio.to_thread(
            manager.finding_lifecycle.presence, request.project_uuid
        )
        gone_row = rows.get((request.component_uuid, request.vulnerability_uuid)) or {}
        if gone_row.get("status") != "gone":
            raise HTTPException(status_code=404, detail="The finding is not gone")
        alias_row = rows.get((alias_component, request.alias_vulnerability_uuid)) or {}
        if alias_row.get("status") != "reported":
            raise HTTPException(
                status_code=409, detail="The other finding is not reported on this component"
            )
        # Only the same vulnerability under another id: the gone finding's
        # id and the target's must be aliases of each other.
        known = await asyncio.to_thread(stored_aliases, request.project_uuid, sources)
        gone_id = str(gone_row.get("vuln_id") or "").strip().upper()
        target_id = str(alias_row.get("vuln_id") or "").strip().upper()
        # Or the same issue without an alias, once a person confirmed it.
        same_issue = bool(gone_row.get("same_issue_confirmed_by")) and (
            gone_row.get("same_issue_component_uuid"),
            gone_row.get("same_issue_vulnerability_uuid"),
        ) == (alias_component, request.alias_vulnerability_uuid)
        if not same_issue and (
            not gone_id or not target_id or target_id not in known.get(gone_id, set())
        ):
            raise HTTPException(
                status_code=409, detail="The other finding is not the same vulnerability"
            )
        # A gone finding whose component mosa never knew, which a person
        # confirmed to be this reported finding of the same vulnerability
        # (the source recreated the component).
        recreated_unknown = (
            same_issue
            and gone_row.get("same_issue_reason") == REASON_UNKNOWN_COMPONENT
            and request.alias_vulnerability_uuid == request.vulnerability_uuid
        )
        if alias_component != request.component_uuid and not recreated_unknown and (
            not gone_row.get("component_purl")
            or any(
                (gone_row.get(name) or None) != (alias_row.get(name) or None)
                for name in ("component_identity", "component_version", "component_purl")
            )
        ):
            # Onto another UUID only for the same component: package URL
            # (identity and version) equal, as the gone findings view
            # proposes it.
            raise HTTPException(
                status_code=409, detail="The other finding is on another component"
            )
        record = manager.assessment_outbox.get_overlay(gone_key)
        alias_record = manager.assessment_outbox.get_overlay(alias_key)
        proposal = alias_proposal(record, alias_record, deps.load_team_mapping())
        if proposal is None:
            raise HTTPException(status_code=409, detail="Nothing to apply")
        instance = {
            "project_uuid": request.project_uuid,
            "component_uuid": alias_component,
            "vulnerability_uuid": request.alias_vulnerability_uuid,
        }
        payload = {
            **instance,
            "state": proposal["state"],
            "details": proposal["details"],
            "suppressed": proposal["suppressed"],
        }
        try:
            # Neither the source decision nor the target may change during carry-over.
            persisted = await manager.persist_assessment_updates(
                [payload],
                replace=True,
                origin=(
                    ORIGIN_CARRIED_OVER_BY_SAME_ISSUE
                    if same_issue
                    else ORIGIN_CARRIED_OVER_BY_ALIAS
                ),
                author=user,
                expected_revisions={
                    gone_key: int((record or {}).get("revision") or 0),
                    alias_key: int((alias_record or {}).get("revision") or 0),
                },
            )
        except AssessmentRevisionConflictError:
            raise HTTPException(
                status_code=409, detail="The other finding was saved meanwhile; reload"
            ) from None
        await refresh_after_save(deps, [(instance, payload)])
        return {"kind": proposal["kind"], "results": persisted}

    @router.get("/gone-findings")
    async def get_named_gone_findings(
        name: str = Query(..., min_length=1, max_length=500),
        *,
        client: Annotated[DTClient, Depends(client_dependency)],
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        """The same for every version of a project. Versions mosa has no
        record of are left out."""
        name = canonical_project_name(name)
        try:
            projects = await with_direct_versions(
                client, name, await deps.cache_manager.get_projects(client, name)
            )
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail="Dependency-Track unavailable for project search.",
            ) from exc
        versions = []
        for project in projects or []:
            if project.get("name") != name or not project.get("uuid"):
                continue
            described = await asyncio.to_thread(describe, str(project["uuid"]))
            if described is None:
                continue
            versions.append({"version": str(project.get("version") or ""), **described})
        versions.sort(key=lambda item: item["version"])
        return {"name": name, "versions": versions}


def create_general_api_router(
    deps: GeneralApiRouteDeps,
    *,
    current_user_dependency: Callable[..., Any],
    client_dependency: Callable[..., Any],
) -> APIRouter:
    router = APIRouter()
    _register_project_routes(router, deps, current_user_dependency, client_dependency)
    _register_task_routes(router, deps, current_user_dependency)
    _register_cyclonedx_routes(router, deps, current_user_dependency, client_dependency)
    _register_statistics_route(router, deps, current_user_dependency, client_dependency)
    _register_assessment_routes(
        router, deps, current_user_dependency, client_dependency
    )
    register_bulk_workflow_routes(
        router, deps, current_user_dependency, client_dependency,
        build_context=_bulk_workflow_context,
        apply_payloads=_apply_bulk_workflow_payloads,
        filtered_groups=_filter_bulk_workflow_task_groups,
    )
    _register_dependency_route(router, deps, current_user_dependency, client_dependency)
    _register_gone_findings_routes(
        router, deps, current_user_dependency, client_dependency
    )
    return router
