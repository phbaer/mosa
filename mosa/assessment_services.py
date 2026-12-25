import asyncio
import os
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from .assessment_model import (
    PENDING_REVIEW_MARKER,
    finding_key,
    render_assessment,
    without_tags,
)
from .assessment_rights import (
    is_reviewer as has_reviewer_role,
)
from .assessment_rights import (
    keep_reviewer_decisions,
    with_true_attribution,
)
from .assessment_scopes import Version, decisive_details, unlisted_records
from .assessment_use_cases import AssessmentRequest
from .dt_client import DTClient
from .dt_text import export_text
from .logic import (
    keep_team_records,
    remove_assessment_blocks,
    with_derived_global_block,
    with_review_provenance,
)
from .ssvc_services import new_record, preserve_record, write_record

DEFAULT_ASSESSMENT_IO_CONCURRENCY = 4
_PENDING_MARKER_RE = re.compile(r"(?<!\s)\s*+\[Status: Pending Review\]", re.IGNORECASE)


@dataclass(frozen=True)
class AssessmentServiceDeps:
    cache_manager: Any
    logger: Any
    calculate_aggregated_state: Callable[[str], str]
    process_assessment_details: Callable[..., tuple[str, str]]


def _positive_int_setting(
    deps: AssessmentServiceDeps,
    name: str,
    default: int,
) -> int:
    raw_value = os.getenv(name, str(default))
    try:
        return max(1, int(raw_value))
    except (TypeError, ValueError):
        deps.logger.warning(
            "Invalid %s=%r, falling back to %d",
            name,
            raw_value,
            default,
        )
        return default


def get_assessment_io_concurrency(deps: AssessmentServiceDeps) -> int:
    return _positive_int_setting(
        deps,
        "MOSA_ASSESSMENT_IO_CONCURRENCY",
        DEFAULT_ASSESSMENT_IO_CONCURRENCY,
    )


def _normalize_analysis_details(details: str | None) -> str:
    if not details:
        return ""

    details = export_text(details)
    normalized = without_tags(r"\[(?:Date|Reviewed At):\s*[^\]]*\]", details)
    normalized = without_tags(r"\[Assessed By:\s*[^\]]*\]", normalized)
    normalized = re.sub(r"\[Rescored:\s*[\d\.]+\]", "", normalized)
    normalized = without_tags(r"\[Rescored Vector:\s*[^\]]+\]", normalized)
    normalized = normalized.replace("[Status: Pending Review]", "")
    normalized = re.sub(r"\s+", " ", normalized)
    return normalized.strip()


def _get_analysis_snapshot(analysis: dict[str, Any]) -> tuple[str, str, bool]:
    state = analysis.get("analysisState") or analysis.get("analysis_state") or "NOT_SET"
    details = analysis.get("analysisDetails") or analysis.get("analysis_details") or ""
    suppressed = (
        analysis.get("isSuppressed")
        if "isSuppressed" in analysis
        else analysis.get("is_suppressed", False)
    )
    return str(state or "NOT_SET"), str(details or ""), bool(suppressed)


async def fetch_current_assessment_analyses(
    deps: AssessmentServiceDeps,
    req: AssessmentRequest,
    client: DTClient,
) -> list[dict[str, Any] | BaseException | None]:
    if not req.instances:
        return []

    results: list[dict[str, Any] | BaseException | None] = [None] * len(
        req.instances
    )
    next_index = 0

    async def worker() -> None:
        nonlocal next_index
        while next_index < len(req.instances):
            index = next_index
            next_index += 1
            instance = req.instances[index]
            try:
                results[index] = await deps.cache_manager.get_analysis(
                    client,
                    project_uuid=instance["project_uuid"],
                    component_uuid=instance["component_uuid"],
                    vulnerability_uuid=instance["vulnerability_uuid"],
                    refresh=True,
                )
            except Exception as exc:
                results[index] = exc

    workers = [
        asyncio.create_task(worker())
        for _ in range(
            min(get_assessment_io_concurrency(deps), len(req.instances))
        )
    ]
    await asyncio.gather(*workers)
    return results


def collect_assessment_conflicts(
    deps: AssessmentServiceDeps,
    req: AssessmentRequest,
    current_analyses: Sequence[dict[str, Any] | BaseException | None],
) -> list[dict[str, Any]]:
    if not req.original_analysis:
        return []

    conflicts: list[dict[str, Any]] = []
    for instance, current in zip(req.instances, current_analyses):
        if not isinstance(current, dict):
            continue

        finding_uuid = instance.get("finding_uuid")
        if not isinstance(finding_uuid, str):
            continue

        original = req.original_analysis.get(finding_uuid)
        if not original:
            continue

        curr_state, curr_details, curr_suppressed = _get_analysis_snapshot(current)
        orig_state, orig_details, orig_suppressed = _get_analysis_snapshot(original)
        details_match = _normalize_analysis_details(
            curr_details
        ) == _normalize_analysis_details(orig_details)

        has_conflict = (
            (curr_state or "") != (orig_state or "")
            or not details_match
            or curr_suppressed != orig_suppressed
        )
        if not has_conflict:
            continue

        deps.logger.warning(
            "Conflict found for %s: state=%s→%s details_match=%s suppressed=%s→%s",
            finding_uuid,
            orig_state,
            curr_state,
            details_match,
            orig_suppressed,
            curr_suppressed,
        )
        conflicts.append(
            {
                "finding_uuid": finding_uuid,
                "project_name": instance.get("project_name"),
                "project_version": instance.get("project_version"),
                "component_name": instance.get("component_name"),
                "component_version": instance.get("component_version"),
                "current": current,
                "original": original,
                "your_change": {
                    "analysisState": req.state,
                    "analysisDetails": req.details,
                    "isSuppressed": req.suppressed,
                },
            }
        )

    return conflicts


def _suppression(req: AssessmentRequest, instance: dict, is_reviewer: bool) -> bool:
    """A reviewer changes the suppression by sending it. Every other save
    leaves each finding's as stored."""
    if req.suppressed is not None and is_reviewer:
        return req.suppressed
    return req._stored_suppression.get(finding_key(instance), False)


def build_assessment_payloads(
    deps: AssessmentServiceDeps,
    req: AssessmentRequest,
    user: str,
    role: str,
) -> list[tuple[dict, dict]]:
    payloads: list[tuple[dict, dict]] = []
    change_ssvc = "ssvc" in req.model_fields_set
    if change_ssvc and (
        role.upper() != "REVIEWER" or (req.team and req.team.casefold() != "general")
    ):
        raise ValueError("SSVC changes require a reviewer Global assessment")
    ssvc_record = (
        new_record(req.ssvc, user) if change_ssvc and req.ssvc is not None else None
    )
    reviewed_at_ms = int(time.time() * 1000) if req.approve else None
    for instance in req.instances:
        finding_uuid = instance.get("finding_uuid")
        original_analysis = (
            req.original_analysis.get(finding_uuid)
            if req.original_analysis and isinstance(finding_uuid, str)
            else None
        )
        existing_details = (
            instance.get("analysis_details") or instance.get("analysisDetails") or ""
        )
        if original_analysis:
            existing_details = (
                original_analysis.get("analysisDetails")
                or original_analysis.get("analysis_details")
                or ""
            )

        # Approvals preserve the stored assessor/date even for legacy clients
        # that send no original_analysis snapshot. Ordinary merges retain the
        # existing rule that unseen blocks come back as historical records.
        if req.approve:
            existing_details = req._stored_details.get(finding_key(instance), existing_details)

        if req.fields is not None and req.fields.free_text is None:
            # Fields without free text: this finding keeps its own.
            final_details_str = render_assessment(
                {
                    **req.fields.model_dump(),
                    "free_text": req._stored_free_text.get(finding_key(instance), ""),
                }
            )
            aggregated_state = deps.calculate_aggregated_state(final_details_str)
        elif req.fields is not None or req.comparison_mode == "REPLACE":
            # Either the whole text, or the rendering of the fields that the
            # use case put into ``details``.
            final_details_str = req.details
            aggregated_state = deps.calculate_aggregated_state(req.details)
        else:
            final_details_str, aggregated_state = deps.process_assessment_details(
                req.details,
                user,
                role,
                req.team,
                req.state,
                existing_details,
                assigned=req.assigned,
                justification=req.justification,
                ticket=req.ticket,
                decides_versions=req.decides_versions,
            )

        # Whatever a client left out of its text (a block it did not see, a
        # raw-text edit), a save never loses another team's assessment.
        base = req._stored_details.get(finding_key(instance), existing_details)
        kept_details = keep_team_records(
            base,
            final_details_str,
            saved_team=req.team,
            saved_coverage=req.decides_versions,
        )
        if kept_details != final_details_str:
            final_details_str = kept_details
            aggregated_state = deps.calculate_aggregated_state(final_details_str)

        # A save sends one text for all findings. A dedicated record belongs
        # only to the findings of its versions: a copy elsewhere would miss
        # later changes and the record's removal (ADR 0033).
        unlisted = unlisted_records(final_details_str, Version(str(instance["project_uuid"])))
        if unlisted:
            pending = PENDING_REVIEW_MARKER.casefold() in final_details_str.casefold()
            for team, coverage in unlisted:
                final_details_str = remove_assessment_blocks(final_details_str, team, coverage)
            if pending:
                final_details_str = f"{final_details_str.rstrip()}\n\n{PENDING_REVIEW_MARKER}"
            aggregated_state = deps.calculate_aggregated_state(final_details_str)

        # What a save may change is decided here and not by the client.
        is_reviewer = has_reviewer_role(role)
        restricted = final_details_str
        if not is_reviewer:
            restricted = with_true_attribution(
                keep_reviewer_decisions(restricted, base, saved_team=req.team),
                base, req._stored_details.values(), user,
            )
        if restricted != final_details_str:
            final_details_str = restricted
            aggregated_state = deps.calculate_aggregated_state(final_details_str)

        # Only a reviewer approves, and only by saying so. Whatever an
        # analyst's client sends (fields with pending_review false, a whole
        # text without the marker), the saved assessment waits for review, as
        # a text save always did. A reviewer's save that is not an approval
        # keeps the pending status the stored assessment has.
        marked = PENDING_REVIEW_MARKER.casefold() in final_details_str.casefold()
        if is_reviewer and req.approve:
            if marked:
                final_details_str = _PENDING_MARKER_RE.sub("", final_details_str).rstrip()
            # Without a General decision the approval records the derived
            # one, the worst team decision, as the General block: what is
            # approved is written down (ADR 0014).
            final_details_str = with_derived_global_block(
                final_details_str, user, reviewed_at_ms
            )
            final_details_str = with_review_provenance(
                base, final_details_str, reviewer=user, reviewed_at_ms=reviewed_at_ms
            )
            aggregated_state = deps.calculate_aggregated_state(final_details_str)
        elif (
            final_details_str.strip()
            and not marked
            and (
                not is_reviewer
                or PENDING_REVIEW_MARKER.casefold() in str(base or "").casefold()
            )
        ):
            final_details_str = f"{final_details_str.rstrip()}\n\n{PENDING_REVIEW_MARKER}"
            aggregated_state = deps.calculate_aggregated_state(final_details_str)

        if not req.approve:
            final_details_str = with_review_provenance(base, final_details_str)

        final_details_str = (
            write_record(final_details_str, ssvc_record)
            if change_ssvc else preserve_record(final_details_str, existing_details)
        )
        if "[Decides Versions:" in final_details_str:
            # The finding's state comes from the blocks that decide its version.
            aggregated_state = deps.calculate_aggregated_state(
                decisive_details(final_details_str, Version(str(instance["project_uuid"])))
            )
        payload = {
            "project_uuid": instance["project_uuid"],
            "component_uuid": instance["component_uuid"],
            "vulnerability_uuid": instance["vulnerability_uuid"],
            "state": aggregated_state,
            "details": final_details_str,
            "suppressed": _suppression(req, instance, is_reviewer),
        }
        payloads.append((instance, payload))

    return payloads
