"""Reviewer bulk operations, preview checks and task responses."""

import asyncio
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Annotated, Any, Literal

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from . import team_assessment_restore_services
from .access_token_services import forwardable_bearer
from .bulk_workflows.assessment_repair import create_assessment_repair_workflow
from .bulk_workflows.base import (
    CHANGED_SINCE_PREVIEW,
    BulkWorkflowContext,
    BulkWorkflowRegistry,
    build_preview_token,
    diff_items,
    group_fingerprints,
    preview_as_shown,
)
from .bulk_workflows.non_compliant_approvals import reopen_non_compliant_workflow
from .bulk_workflows.team_assessment_restore import (
    create_team_assessment_restore_workflow,
)
from .bulk_workflows.version_override_migration import (
    migrate_version_overrides_workflow,
)
from .dt_client import DTClient
from .first_seen import cutoff_range_start_ms, normalize_cutoff
from .ports import AssessmentHistorySource
from .project_version_ranges import parse_project_version_ranges
from .review_jobs import ReviewJob, reviewer_job
from .task_access import completed_task_full_groups as _completed_task_full_groups
from .task_access import task_for_user as _task_for_user
from .team_assessment_restore_services import (
    RestoreSourceError,
    RestoreSourceStore,
    read_assessment_history,
    read_dependency_track_vdr,
)

if TYPE_CHECKING:
    from .general_api_routes import GeneralApiRouteDeps


# Reading findings' assessment history for a restore: one source request per
# finding, a few at a time.
HISTORY_SOURCE_MAX_FINDINGS = 20000
HISTORY_SOURCE_CONCURRENCY = 6


class BulkWorkflowFilters(BaseModel):
    original_severity: list[str] = Field(default_factory=list)
    ssvc: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    flags: list[str] = Field(default_factory=list)
    q: str = ""
    lifecycle: list[str] = Field(default_factory=list)
    inconsistency_reason: list[str] = Field(default_factory=list)
    analysis: list[str] = Field(default_factory=list)
    tag: str = ""
    team: str = ""
    teams: list[str] = Field(default_factory=list)
    team_assessment: Literal["ANY", "MISSING", "DOCUMENTED"] = "ANY"
    id: str = ""
    product_component: str = ""
    component: str = ""
    assignee: str = ""
    dependency: list[str] = Field(default_factory=list)
    versions: list[str] = Field(default_factory=list)
    version_ranges: list[str] = Field(default_factory=list)
    cvss_mismatch: bool = False
    not_rescored: bool = False
    new_findings: bool = False
    reopen_reason: Literal["", "assessment_changed", "assessment_cleared", "team_removed", "changes_requested", "resubmitted", "unknown"] = ""
    reopened: bool = False
    awaiting_review: bool = False
    changes_requested: bool = False
    mcp_assessments: bool = False
    non_compliant: bool = False
    cutoff: str = ""
    cutoff_mode: Literal["before", "after", "between"] = "before"
    # Empty: published, or attributed for the retired attribution-age filter.
    cutoff_basis: Literal["", "published", "attributed"] = ""
    cutoff_start: str = ""
    cutoff_end: str = ""
    # Retired (ADR 0015): read as ``cutoff=<N>d`` when no cutoff is given.
    attributed_before_days: int | None = None
    attribution_mode: str = "older"

    @field_validator("version_ranges")
    @classmethod
    def _valid_version_ranges(cls, value: list[str]) -> list[str]:
        parse_project_version_ranges(value)
        return value

    @field_validator("cutoff")
    @classmethod
    def _valid_cutoff(cls, value: str) -> str:
        return normalize_cutoff(value)

    @field_validator("cutoff_start", "cutoff_end")
    @classmethod
    def _valid_cutoff_range_date(cls, value: str) -> str:
        if value:
            cutoff_range_start_ms(value)
        return value
    # One vulnerability group, by its exact id: a workflow run for that
    # vulnerability only (the card's Repair…). The other filters still apply.
    group_id: str = ""


class BulkWorkflowRequest(BaseModel):
    task_id: str
    filters: BulkWorkflowFilters = Field(default_factory=BulkWorkflowFilters)
    # An uploaded input (``POST /bulk-workflows/sources``) for a workflow
    # that reads one.
    source_id: str | None = None


class BulkWorkflowApplyRequest(BulkWorkflowRequest):
    group_ids: list[str] = Field(default_factory=list)
    preview_token: str
    # Per selected group, the fingerprint of its preview item as the preview
    # showed it (``group_fingerprints`` of the preview response).
    group_fingerprints: dict[str, str] = Field(default_factory=dict)
    # The preview items the fingerprints were taken from: a refused apply
    # reports which fields of a selected group changed (never used to write).
    group_items: dict[str, dict[str, Any]] = Field(default_factory=dict)
    # Selected groups whose new findings (added by a new project version)
    # are to be synchronized too. Nothing is copied onto them otherwise.
    include_new_findings: list[str] = Field(default_factory=list)


def _bulk_workflow_registry(
    load_rescore_rules_or_raise: Callable[[], dict[str, Any]],
) -> BulkWorkflowRegistry:
    return BulkWorkflowRegistry(
        [
            create_assessment_repair_workflow(load_rescore_rules_or_raise),
            reopen_non_compliant_workflow,
            migrate_version_overrides_workflow,
            create_team_assessment_restore_workflow(),
        ]
    )


def _create_bulk_workflow_task(
    deps: GeneralApiRouteDeps,
    *,
    kind: str,
    source_task_id: str,
    workflow_id: str,
    user: str,
) -> dict[str, Any]:
    task_id = str(uuid.uuid4())
    now = datetime.now(UTC)
    message = f"Queued bulk workflow {kind}."
    task = {
        "id": task_id,
        "kind": f"bulk_workflow_{kind}",
        "source_task_id": source_task_id,
        "workflow_id": workflow_id,
        "created_by": user,
        "_owner": user,
        "status": "pending",
        "message": message,
        "progress": 0,
        "created_at": now,
        "updated_at": now,
        "result": None,
        "log": [message],
    }
    deps.tasks[task_id] = task
    return task


def _update_bulk_workflow_task(
    task: dict[str, Any],
    *,
    status: str | None = None,
    message: str | None = None,
    progress: int | None = None,
    result: Any = None,
    error: str | None = None,
    error_detail: Any = None,
    append_log: bool = True,
) -> None:
    now = datetime.now(UTC)
    if status is not None:
        task["status"] = status
    if message is not None:
        task["message"] = message
        if append_log:
            task.setdefault("log", []).append(message)
    if progress is not None:
        task["progress"] = progress
    if result is not None:
        task["result"] = result
    if error is not None:
        task["error"] = error
    if error_detail is not None:
        task["error_detail"] = error_detail
    task["updated_at"] = now
    if status in {"completed", "failed"}:
        task["completed_at"] = now


def _bulk_workflow_task_error(exc: Exception) -> str:
    if isinstance(exc, HTTPException):
        return str(exc.detail)
    return str(exc) or exc.__class__.__name__


def check_preview(
    plugin: Any,
    req: BulkWorkflowApplyRequest,
    filter_payload: dict[str, Any],
    preview: dict[str, Any],
    verb: str,
) -> list[str]:
    """The selected groups, if the preview still holds for them. The
    task, filters and file must be those of the preview; each selected
    group must still be selectable and unchanged since the preview
    showed it. Other groups may have changed (the background sync writes
    all the time): they are not checked."""
    expected = build_preview_token(
        plugin,
        task_id=req.task_id,
        filter_payload=filter_payload,
    )
    if req.preview_token != expected:
        raise HTTPException(
            status_code=409,
            detail=f"Bulk workflow preview is stale; reload it before {verb}.",
        )
    selected = list(dict.fromkeys(req.group_ids))
    selectable = set(plugin.selectable_ids(preview))
    current = group_fingerprints(preview)
    given = req.group_fingerprints or {}
    changed = [
        group_id
        for group_id in selected
        if group_id not in selectable
        or given.get(group_id) is None
        or current.get(group_id) != given[group_id]
    ]
    if changed:
        now_items = {
            str(item.get("group_id") or item.get("id") or ""): item
            for item in preview.get("items") or []
        }
        seen_items = req.group_items or {}
        raise HTTPException(
            status_code=409,
            detail={
                "code": "preview_changed",
                "message": (
                    f"{len(changed)} selected group(s) changed since the preview; "
                    f"reload it before {verb}."
                ),
                "changed_groups": changed,
                # Per changed group, the fields that differ from the item the
                # preview showed (empty when the request did not send items).
                "changes": {
                    group_id: diff_items(seen_items.get(group_id), now_items.get(group_id))
                    for group_id in changed
                    if group_id in seen_items or group_id in now_items
                },
            },
        )
    return selected


def _bulk_workflow_error_detail(exc: Exception) -> dict[str, Any] | None:
    """The structured part of an error (e.g. the groups that changed since
    the preview), for the client to act on."""
    if isinstance(exc, HTTPException) and isinstance(exc.detail, dict):
        return exc.detail
    return None


def register_bulk_workflow_routes(
    router: APIRouter,
    deps: GeneralApiRouteDeps,
    current_user_dependency: Callable[..., Any],
    client_dependency: Callable[..., Any],
    *,
    build_context: Callable[..., BulkWorkflowContext],
    apply_payloads: Callable[..., Any],
    filtered_groups: Callable[..., list[dict[str, Any]]],
) -> None:
    def require_reviewer(user: str) -> None:
        if deps.get_user_role(user).upper() != "REVIEWER":
            raise HTTPException(status_code=403, detail="Reviewer role required")

    def load_rescore_rules_or_raise() -> dict[str, Any]:
        rules = deps.load_rescore_rules()
        if not rules:
            raise HTTPException(status_code=409, detail="Rescore rules are not configured")
        return rules

    registry = _bulk_workflow_registry(load_rescore_rules_or_raise)
    Slot = Annotated[ReviewJob, Depends(reviewer_job(deps, current_user_dependency))]
    # Uploaded inputs of workflows that read one; memory only, per user.
    source_store = RestoreSourceStore()

    def resolve_source(plugin: Any, req: BulkWorkflowRequest, user: str) -> Any:
        if plugin.source_kind is None:
            return None
        if not req.source_id:
            raise HTTPException(
                status_code=409,
                detail="This bulk workflow needs an uploaded export; upload it first.",
            )
        source = source_store.get(user, req.source_id)
        if source is None:
            raise HTTPException(
                status_code=404, detail="Uploaded export not found; upload it again"
            )
        return source

    def token_filters(req: BulkWorkflowRequest, source: Any) -> dict[str, Any]:
        filters = req.filters.model_dump()
        if source is None:
            return filters
        # Another file gives another token: a preview of one file cannot be
        # applied with another.
        return {**filters, "source_sha256": source.sha256}

    async def workflow_context(
        plugin: Any, req: BulkWorkflowRequest, user: str
    ) -> tuple[BulkWorkflowContext, Any]:
        source = resolve_source(plugin, req, user)
        context = await asyncio.to_thread(
            build_context,
            deps,
            req,
            user,
            plugin.id,
            source,
        )
        return context, source

    async def prepare_preview_response(
        plugin: Any,
        req: BulkWorkflowRequest,
        user: str,
    ) -> dict[str, Any]:
        context, source = await workflow_context(plugin, req, user)
        preview = await asyncio.to_thread(plugin.preview, context)
        return {
            "task_id": req.task_id,
            "workflow": plugin.metadata(),
            "preview_token": build_preview_token(
                plugin,
                task_id=req.task_id,
                filter_payload=token_filters(req, source),
            ),
            "group_fingerprints": group_fingerprints(preview),
            "selectable_group_ids": plugin.selectable_ids(preview),
            **preview,
        }

    async def prepare_apply_response(
        plugin: Any,
        req: BulkWorkflowApplyRequest,
        user: str,
        client: DTClient,
        progress_callback: Callable[[int, int, dict[str, Any]], Any] | None = None,
    ) -> dict[str, Any]:
        context, source = await workflow_context(plugin, req, user)
        # The check is against the preview as shown (see preview_as_shown).
        shown = await asyncio.to_thread(plugin.preview, preview_as_shown(context))
        selected = check_preview(plugin, req, token_filters(req, source), shown, "applying")
        payloads, skipped = await asyncio.to_thread(
            plugin.build_payloads,
            context,
            selected,
        )
        finalized, outcome = await apply_payloads(
            deps,
            client,
            payloads,
            author=user,
            progress_callback=progress_callback,
        )
        summary = {
            "selected_groups": len(selected),
            "attempted": len(payloads),
            **outcome,
            **skipped,
        }
        if CHANGED_SINCE_PREVIEW in outcome and CHANGED_SINCE_PREVIEW in skipped:
            summary[CHANGED_SINCE_PREVIEW] = (
                outcome[CHANGED_SINCE_PREVIEW] + skipped[CHANGED_SINCE_PREVIEW]
            )
        return {
            "task_id": req.task_id,
            "workflow": plugin.metadata(),
            "summary": summary,
            "results": finalized,
        }

    async def prepare_document(
        plugin: Any,
        req: BulkWorkflowApplyRequest,
        user: str,
    ) -> str:
        if plugin.document_builder is None:
            raise HTTPException(
                status_code=409, detail="This bulk workflow does not provide a document"
            )
        context, source = await workflow_context(plugin, req, user)
        shown = await asyncio.to_thread(plugin.preview, preview_as_shown(context))
        selected = check_preview(plugin, req, token_filters(req, source), shown, "exporting")
        return await asyncio.to_thread(
            plugin.build_document,
            context,
            selected,
        )

    @router.post("/bulk-workflows/sources")
    async def upload_bulk_workflow_source(
        file: Annotated[UploadFile, File(...)],
        *,
        user: Annotated[str, Depends(current_user_dependency)],
        slot: Slot,
    ):
        """Read an export for a workflow that needs one; held in memory only."""
        limit = team_assessment_restore_services.TEAM_RESTORE_MAX_UPLOAD_BYTES
        content = await file.read(limit + 1)
        if len(content) > limit:
            raise HTTPException(
                status_code=413,
                detail=f"The export is larger than {limit // (1024 * 1024)} MiB.",
            )
        try:
            source = await asyncio.to_thread(read_dependency_track_vdr, content)
        except RestoreSourceError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        source_id = source_store.put(user, source)
        return {
            "source_id": source_id,
            "summary": source.summary(),
            "entries": len(source.entries),
            "team_blocks": source.team_blocks,
        }

    @router.post("/bulk-workflows/sources/history-task")
    async def start_history_source(
        req: BulkWorkflowRequest,
        request: Request,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
        slot: Slot,
    ):
        """Read the assessment history of every finding in view from the
        source, as the input of a restore; a polled task. The result is the
        same as an upload's."""
        groups = filtered_groups(deps, req.task_id, req.filters, user)
        # The source keeps the history of its own versions only. A version a
        # local backend holds (a direct project) has none there, so the
        # source is not asked about it.
        local = {version["uuid"] for version in deps.cache_manager.local_project_versions()}
        findings = [
            {**instance, "vuln_id": group.get("id")}
            for group in groups
            for version in group.get("affected_versions") or []
            for instance in version.get("components") or []
            if isinstance(instance, dict)
            and all(instance.get(key) for key in ("project_uuid", "component_uuid", "vulnerability_uuid"))
            and instance["project_uuid"] not in local
        ]
        if len(findings) > HISTORY_SOURCE_MAX_FINDINGS:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"{len(findings)} findings are in view; read the history of at most "
                    f"{HISTORY_SOURCE_MAX_FINDINGS} at a time (filter first)."
                ),
            )
        settings = deps.dt_settings_cls()
        token = forwardable_bearer(request.headers.get("Authorization"))
        cookies = dict(request.cookies)
        operation = _create_bulk_workflow_task(
            deps, kind="source", source_task_id=req.task_id, workflow_id="", user=user,
        )

        async def run() -> None:
            _update_bulk_workflow_task(
                operation, status="running",
                message=f"Reading the history of {len(findings)} findings...", progress=5,
            )
            try:
                client_cls = deps.get_dt_client_cls()
                async with client_cls(
                    settings.api_url, api_key=settings.api_key, token=token or "", cookies=cookies,
                ) as client:
                    if not isinstance(client, AssessmentHistorySource):
                        raise HTTPException(
                            status_code=422, detail="The source keeps no assessment history."
                        )
                    remaining = enumerate(findings)
                    histories = [(item, []) for item in findings]
                    done = failed = 0

                    async def worker():
                        nonlocal done, failed
                        for index, instance in remaining:
                            try:
                                history = await client.get_assessment_history(
                                    instance["project_uuid"],
                                    instance["component_uuid"],
                                    instance["vulnerability_uuid"],
                                )
                                histories[index] = (instance, history)
                            except Exception:
                                failed += 1
                            done += 1
                            if done % 50 == 0 or done == len(findings):
                                _update_bulk_workflow_task(
                                    operation,
                                    message=f"Read the history of {done} of {len(findings)} findings.",
                                    progress=5 + int(90 * done / max(1, len(findings))),
                                    append_log=done == len(findings),
                                )

                    async with asyncio.TaskGroup() as workers:
                        for _ in range(min(len(findings), HISTORY_SOURCE_CONCURRENCY)):
                            workers.create_task(worker())
                source = await asyncio.to_thread(
                    read_assessment_history, histories,
                    read_at=datetime.now(UTC).isoformat(),
                    failed=failed,
                )
                source_id = source_store.put(user, source)
                _update_bulk_workflow_task(
                    operation, status="completed", message="The history is read.", progress=100,
                    result={
                        "source_id": source_id,
                        "summary": source.summary(),
                        "entries": len(source.entries),
                        "team_blocks": source.team_blocks,
                    },
                )
            except Exception as exc:
                operation["_error_type"] = type(exc).__name__
                _update_bulk_workflow_task(
                    operation, status="failed", message="Reading the history failed.",
                    progress=100, error=_bulk_workflow_task_error(exc),
                )

        slot.start(operation, run())
        return {"task_id": operation["id"]}

    @router.post("/bulk-workflows/summary")
    async def bulk_workflow_summary(
        req: BulkWorkflowRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        require_reviewer(user)
        # Resolving the task also rejects unknown or unfinished ones.
        _completed_task_full_groups(deps, req.task_id, user)
        workflows = [
            {
                **plugin.metadata(),
                "candidate_count": None,
                "summary": {},
            }
            for plugin in registry.all()
        ]
        return {
            "task_id": req.task_id,
            "workflows": workflows,
        }

    @router.post("/bulk-workflows/{workflow_id}/preview")
    async def preview_bulk_workflow(
        workflow_id: str,
        req: BulkWorkflowRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
        slot: Slot,
    ):
        plugin = registry.get(workflow_id)
        if plugin is None:
            raise HTTPException(status_code=404, detail="Bulk workflow not found")
        return await prepare_preview_response(plugin, req, user)

    @router.post("/bulk-workflows/{workflow_id}/apply")
    async def apply_bulk_workflow(
        workflow_id: str,
        req: BulkWorkflowApplyRequest,
        *,
        client: Annotated[DTClient, Depends(client_dependency)],
        user: Annotated[str, Depends(current_user_dependency)],
        slot: Slot,
    ):
        plugin = registry.get(workflow_id)
        if plugin is None:
            raise HTTPException(status_code=404, detail="Bulk workflow not found")
        return await prepare_apply_response(plugin, req, user, client)

    @router.post("/bulk-workflows/{workflow_id}/document")
    async def build_bulk_workflow_document(
        workflow_id: str,
        req: BulkWorkflowApplyRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
        slot: Slot,
    ):
        plugin = registry.get(workflow_id)
        if plugin is None:
            raise HTTPException(status_code=404, detail="Bulk workflow not found")
        document = await prepare_document(plugin, req, user)
        return PlainTextResponse(
            document,
            media_type="text/markdown",
            headers={
                "Content-Disposition": (
                    f'attachment; filename="{plugin.id}-tickets.md"'
                )
            },
        )

    @router.get("/bulk-workflows/tasks/{operation_id}")
    async def get_bulk_workflow_task(
        operation_id: str,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
    ):
        require_reviewer(user)
        operation = _task_for_user(deps, operation_id, user)
        if not operation or not str(operation.get("kind", "")).startswith(
            "bulk_workflow_"
        ):
            raise HTTPException(status_code=404, detail="Bulk workflow task not found")
        return {
            key: value
            for key, value in operation.items()
            if not str(key).startswith("_")
        }

    @router.post("/bulk-workflows/{workflow_id}/preview-task")
    async def start_bulk_workflow_preview(
        workflow_id: str,
        req: BulkWorkflowRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
        slot: Slot,
    ):
        plugin = registry.get(workflow_id)
        if plugin is None:
            raise HTTPException(status_code=404, detail="Bulk workflow not found")
        _completed_task_full_groups(deps, req.task_id, user)
        resolve_source(plugin, req, user)  # reject a missing upload up front
        operation = _create_bulk_workflow_task(
            deps,
            kind="preview",
            source_task_id=req.task_id,
            workflow_id=workflow_id,
            user=user,
        )

        async def run_preview() -> None:
            _update_bulk_workflow_task(
                operation,
                status="running",
                message="Preparing bulk workflow preview...",
                progress=10,
            )
            try:
                result = await prepare_preview_response(plugin, req, user)
                _update_bulk_workflow_task(
                    operation,
                    status="completed",
                    message="Bulk workflow preview is ready.",
                    progress=100,
                    result=result,
                )
            except Exception as exc:
                operation["_error_type"] = type(exc).__name__
                _update_bulk_workflow_task(
                    operation,
                    status="failed",
                    message="Bulk workflow preview failed.",
                    progress=100,
                    error=_bulk_workflow_task_error(exc),
                )

        slot.start(operation, run_preview())
        return {"task_id": operation["id"]}

    @router.post("/bulk-workflows/{workflow_id}/apply-task")
    async def start_bulk_workflow_apply(
        workflow_id: str,
        req: BulkWorkflowApplyRequest,
        request: Request,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
        slot: Slot,
    ):
        plugin = registry.get(workflow_id)
        if plugin is None:
            raise HTTPException(status_code=404, detail="Bulk workflow not found")
        _completed_task_full_groups(deps, req.task_id, user)
        resolve_source(plugin, req, user)  # reject a missing upload up front
        settings = deps.dt_settings_cls()
        token = forwardable_bearer(request.headers.get("Authorization"))
        cookies = dict(request.cookies)
        operation = _create_bulk_workflow_task(
            deps,
            kind="apply",
            source_task_id=req.task_id,
            workflow_id=workflow_id,
            user=user,
        )

        async def run_apply() -> None:
            _update_bulk_workflow_task(
                operation,
                status="running",
                message="Applying selected bulk workflow changes...",
                progress=10,
            )
            try:
                progress_counts = {"succeeded": 0, "failed": 0}
                last_progress = 10

                def update_progress(
                    completed: int,
                    total: int,
                    result: dict[str, Any],
                ) -> None:
                    nonlocal last_progress
                    outcome_key = (
                        "succeeded"
                        if result.get("status") == "success"
                        else "failed"
                    )
                    progress_counts[outcome_key] += 1
                    progress = 20 + int(70 * completed / max(1, total))
                    if progress <= last_progress and completed < total:
                        return
                    last_progress = progress
                    _update_bulk_workflow_task(
                        operation,
                        message=(
                            f"Submitted {completed} of {total} assessment updates "
                            f"({progress_counts['succeeded']} succeeded, "
                            f"{progress_counts['failed']} awaiting durable fallback)."
                        ),
                        progress=progress,
                        append_log=(completed == total or progress % 10 == 0),
                    )

                client_cls = deps.get_dt_client_cls()
                async with client_cls(
                    settings.api_url,
                    api_key=settings.api_key,
                    token=token or "",
                    cookies=cookies,
                ) as client:
                    result = await prepare_apply_response(
                        plugin,
                        req,
                        user,
                        client,
                        progress_callback=update_progress,
                    )
                _update_bulk_workflow_task(
                    operation,
                    status="completed",
                    message="Bulk workflow changes were applied.",
                    progress=100,
                    result=result,
                )
            except Exception as exc:
                operation["_error_type"] = type(exc).__name__
                _update_bulk_workflow_task(
                    operation,
                    status="failed",
                    message="Bulk workflow apply failed.",
                    progress=100,
                    error=_bulk_workflow_task_error(exc),
                    error_detail=_bulk_workflow_error_detail(exc),
                )

        slot.start(operation, run_apply())
        return {"task_id": operation["id"]}

    @router.post("/bulk-workflows/{workflow_id}/document-task")
    async def start_bulk_workflow_document(
        workflow_id: str,
        req: BulkWorkflowApplyRequest,
        *,
        user: Annotated[str, Depends(current_user_dependency)],
        slot: Slot,
    ):
        plugin = registry.get(workflow_id)
        if plugin is None:
            raise HTTPException(status_code=404, detail="Bulk workflow not found")
        if plugin.document_builder is None:
            raise HTTPException(
                status_code=409,
                detail="This bulk workflow does not provide a document",
            )
        _completed_task_full_groups(deps, req.task_id, user)
        resolve_source(plugin, req, user)  # reject a missing upload up front
        operation = _create_bulk_workflow_task(
            deps,
            kind="document",
            source_task_id=req.task_id,
            workflow_id=workflow_id,
            user=user,
        )

        async def run_document() -> None:
            _update_bulk_workflow_task(
                operation,
                status="running",
                message="Building the ticket document...",
                progress=10,
            )
            try:
                result = await prepare_document(plugin, req, user)
                _update_bulk_workflow_task(
                    operation,
                    status="completed",
                    message="Ticket document is ready.",
                    progress=100,
                    result=result,
                )
            except Exception as exc:
                operation["_error_type"] = type(exc).__name__
                _update_bulk_workflow_task(
                    operation,
                    status="failed",
                    message="Ticket document export failed.",
                    progress=100,
                    error=_bulk_workflow_task_error(exc),
                    error_detail=_bulk_workflow_error_detail(exc),
                )

        slot.start(operation, run_document())
        return {"task_id": operation["id"]}
