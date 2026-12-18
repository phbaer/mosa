"""HTTP routes of the project archive: export, import preview and apply,
their tasks, and the stored snapshots.

Every route needs a reviewer. A task talks to Dependency-Track with the
credentials of the request, and reaches every project backend through the
router that ``wrap_dt_client`` puts around that client (ADR 0024).
"""

import asyncio
import json
import os
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from .access_token_services import forwardable_bearer
from .dt_client import DTClient
from .event_routes import progress_stream
from .grouped_vuln_task_services import prune_grouped_vuln_tasks
from .project_archive_reader import (
    ARCHIVE_MAX_TOTAL_UNCOMPRESSED,
    ProjectArchiveError,
    ProjectArchiveForbidden,
    ProjectArchiveVersionError,
)
from .project_archive_services import (
    ARCHIVE_FILE_SUFFIX,
    ArchiveActor,
    ProjectArchiveChecksumError,
    ProjectArchiveServiceDeps,
    ProjectArchiveValidationError,
    apply_project_archive,
    export_project_archive,
    list_project_archives,
    preview_project_archive,
    resolve_archive_download_path,
    store_uploaded_archive,
)
from .project_backends import ManagedBackends
from .project_names import canonical_project_name, project_text
from .query_execution_services import JobCapacity
from .review_jobs import ReviewJob, reviewer_job
from .source_write_policy import (
    EXPORT_MODE_DISABLED,
    SOURCE_READ_ONLY_REASON,
    get_export_mode,
)


class ProjectArchiveExportRequest(BaseModel):
    project_name: str = Field(min_length=1)
    versions: list[str] | None = None
    refresh: bool = True


class ProjectArchiveApplyRequest(BaseModel):
    mode: Literal["create_missing", "update"] = "create_missing"


@dataclass(frozen=True)
class ProjectArchiveRouteDeps:
    archive_tasks: dict[str, dict[str, Any]]
    service_deps: ProjectArchiveServiceDeps
    logger: Any
    get_user_role: Callable[[str], str]
    dt_settings_cls: Callable[[], Any]
    get_dt_client_cls: Callable[[], type[DTClient]]
    create_tracked_task: Callable[[Any], Any]
    archive_path_provider: Callable[[], str]
    review_capacity: JobCapacity = field(default_factory=lambda: JobCapacity(4))
    # Puts the router over every project backend around a Dependency-Track
    # client. The default knows Dependency-Track only.
    wrap_dt_client: Callable[[Any], ManagedBackends] = ManagedBackends
    # Who may create a project in mosa, which an import does for a direct
    # project that does not exist. The default lets nobody.
    is_sysadmin: Callable[[str], bool] = lambda _user: False


def _now() -> datetime:
    return datetime.now(UTC)


def _require_reviewer(
    deps: ProjectArchiveRouteDeps,
    user: str,
    detail: str = "Only reviewers can manage project archives",
) -> None:
    if deps.get_user_role(user) != "REVIEWER":
        raise HTTPException(status_code=403, detail=detail)


def _task_public(task: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in task.items()
        if not key.startswith("_")
    }


def _create_task(
    deps: ProjectArchiveRouteDeps,
    *,
    task_id: str,
    kind: str,
    message: str,
    user: str,
) -> dict[str, Any]:
    now = _now()
    task = {
        "id": task_id,
        "_owner": user,
        "kind": kind,
        "status": "pending",
        "message": message,
        "progress": 0,
        "created_at": now,
        "updated_at": now,
        "result": None,
        "log": [message],
    }
    deps.archive_tasks[task_id] = task
    return task


async def prune_archive_tasks(tasks, *, ttl_seconds: int, max_retained: int, logger) -> None:
    # Select and remove terminal records on the event loop before yielding.
    uploads = {key: task["_upload"] for key, task in tasks.items() if "_upload" in task}
    expired = prune_grouped_vuln_tasks(
        tasks, ttl_seconds=ttl_seconds, max_terminal_tasks=max_retained,
    )
    for key in expired:
        if upload := uploads.get(key):
            try:
                await asyncio.to_thread(upload.discard)
            except OSError as exc:
                logger.warning("Expired archive upload cleanup failed (%s)", type(exc).__name__)


def _task_for_user(
    deps: ProjectArchiveRouteDeps,
    task_id: str,
    user: str,
) -> dict[str, Any] | None:
    task = deps.archive_tasks.get(task_id)
    if not isinstance(task, dict) or task.get("_owner") != user:
        return None
    return task


def _update_task(
    task: dict[str, Any],
    *,
    status: str | None = None,
    message: str | None = None,
    progress: int | None = None,
    result: Any = None,
    error: str | None = None,
) -> None:
    if status is not None:
        task["status"] = status
    if message is not None:
        task["message"] = message
        task.setdefault("log", []).append(message)
    if progress is not None:
        task["progress"] = progress
    if result is not None:
        task["result"] = result
    if error is not None:
        task["error"] = error
    task["updated_at"] = _now()


def _archive_http_error(exc: Exception) -> HTTPException:
    if isinstance(exc, ProjectArchiveVersionError):
        return HTTPException(status_code=422, detail=str(exc))
    if isinstance(exc, ProjectArchiveChecksumError):
        return HTTPException(status_code=422, detail=str(exc))
    if isinstance(exc, ProjectArchiveForbidden):
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, ProjectArchiveValidationError):
        return HTTPException(status_code=400, detail=str(exc))
    return HTTPException(status_code=500, detail=str(exc))


def _client_context_from_request(
    deps: ProjectArchiveRouteDeps,
    request: Request,
) -> tuple[Any, str | None, dict[str, str]]:
    settings = deps.dt_settings_cls()
    token = forwardable_bearer(request.headers.get("Authorization"))
    return settings, token, dict(request.cookies)


@asynccontextmanager
async def _project_backends(
    deps: ProjectArchiveRouteDeps,
    client_context: tuple[Any, str | None, dict[str, str]],
) -> AsyncIterator[ManagedBackends]:
    """The project backends for one task. The Dependency-Track client uses
    the credentials of the request that started the task and is closed when
    the task ends."""
    settings, token, cookies = client_context
    client_cls = deps.get_dt_client_cls()
    async with client_cls(
        settings.api_url,
        api_key=settings.api_key,
        token=token or "",
        cookies=cookies,
    ) as client:
        yield deps.wrap_dt_client(client)


def _refuse_blocked_apply(deps: ProjectArchiveRouteDeps, preview: dict[str, Any], user: str) -> None:
    """Refuse an apply that the service would refuse as well, before it is
    queued. The preview says what applying needs; the service checks again
    against the state at that time.

    Export mode ``disabled`` blocks an archive whose import writes to
    Dependency-Track, and not one that is written inside mosa. An import
    that creates a project needs the right to create one.
    """
    if preview.get("writes_to_source", True) and get_export_mode() == EXPORT_MODE_DISABLED:
        raise HTTPException(status_code=409, detail=SOURCE_READ_ONLY_REASON)
    if preview.get("creates_project") and not deps.is_sysadmin(user):
        raise HTTPException(
            status_code=403,
            detail=f"The project {project_text(str(preview.get('project_name') or ''))} does not exist. Applying this "
            "archive would create it, and only a sysadmin can create a project.",
        )


def _register_task_routes(
    router: APIRouter,
    deps: ProjectArchiveRouteDeps,
    current_user_dependency: Callable[..., Any],
) -> None:
    CurrentUser = Annotated[str, Depends(current_user_dependency)]

    @router.get("/project-archives/tasks/{task_id}")
    async def get_archive_task(task_id: str, user: CurrentUser):
        _require_reviewer(deps, user)
        task = _task_for_user(deps, task_id, user)
        if not task:
            raise HTTPException(status_code=404, detail="Archive task not found")
        return _task_public(task)

    @router.get("/project-archives/tasks/{task_id}/events")
    async def stream_archive_task_events(task_id: str, request: Request, user: CurrentUser):
        _require_reviewer(deps, user)

        async def event_stream():
            last_payload = ""
            while True:
                task = _task_for_user(deps, task_id, user)
                if not task:
                    payload = {"status": "not_found"}
                else:
                    payload = _task_public(task)
                text = json.dumps(payload, default=str)
                if text != last_payload:
                    yield text + "\n"
                    last_payload = text
                else:
                    # An empty line lets the guard check a quiet stream.
                    yield "\n"
                status = str(payload.get("status") or "").lower()
                if status in {"completed", "failed", "not_found"}:
                    break
                await asyncio.sleep(1)

        return progress_stream(
            request, user, current_user_dependency, event_stream(), reviewer_role=deps.get_user_role
        )

    @router.get("/project-archives/tasks/{task_id}/download")
    async def download_archive_task(task_id: str, user: CurrentUser):
        _require_reviewer(deps, user)
        task = _task_for_user(deps, task_id, user)
        if not task:
            raise HTTPException(status_code=404, detail="Archive task not found")
        if task.get("status") != "completed" or not task.get("_archive_path"):
            raise HTTPException(status_code=409, detail="Archive is not ready")
        archive_path = task["_archive_path"]
        if not os.path.exists(archive_path):
            raise HTTPException(status_code=404, detail="Archive file not found")
        filename = (task.get("result") or {}).get("filename") or os.path.basename(
            archive_path
        )
        return FileResponse(
            archive_path,
            media_type="application/zip",
            filename=filename,
        )


def _register_export_routes(
    router: APIRouter,
    deps: ProjectArchiveRouteDeps,
    current_user_dependency: Callable[..., Any],
) -> None:
    CurrentUser = Annotated[str, Depends(current_user_dependency)]

    @router.post("/project-archives/exports")
    async def start_project_archive_export(
        req: ProjectArchiveExportRequest,
        request: Request,
        user: CurrentUser,
        slot: Annotated[ReviewJob, Depends(reviewer_job(deps, current_user_dependency))],
    ):
        task = _create_task(
            deps,
            task_id=str(uuid.uuid4()),
            kind="export",
            message=f"Queued export for {project_text(canonical_project_name(req.project_name))}",
            user=user,
        )
        client_context = _client_context_from_request(deps, request)

        async def run_export():
            _update_task(
                task,
                status="running",
                message="Collecting project data...",
                progress=5,
            )
            try:
                async with _project_backends(deps, client_context) as backends:
                    result = await export_project_archive(
                        deps.service_deps,
                        backends,
                        project_name=canonical_project_name(req.project_name),
                        versions=req.versions,
                        refresh=req.refresh,
                        created_by=user,
                        reason="manual",
                    )
                task["_archive_path"] = result["archive_path"]
                _update_task(
                    task,
                    status="completed",
                    message="Project archive export completed.",
                    progress=100,
                    result={key: value for key, value in result.items() if key != "manifest"},
                )
            except Exception as exc:
                task["_error_type"] = type(exc).__name__
                _update_task(
                    task,
                    status="failed",
                    message="Project archive export failed.",
                    progress=100,
                    error=str(exc),
                )

        slot.start(task, run_export())
        return {"task_id": task["id"]}


def _register_import_routes(
    router: APIRouter,
    deps: ProjectArchiveRouteDeps,
    current_user_dependency: Callable[..., Any],
) -> None:
    CurrentUser = Annotated[str, Depends(current_user_dependency)]

    @router.post("/project-archives/imports")
    async def upload_project_archive_import(
        file: Annotated[UploadFile, File(...)],
        request: Request,
        user: CurrentUser,
        slot: Annotated[ReviewJob, Depends(reviewer_job(deps, current_user_dependency))],
    ):
        # UploadFile.size counts the bytes received by the multipart parser.
        if file.size is not None and file.size > ARCHIVE_MAX_TOTAL_UNCOMPRESSED:
            raise HTTPException(status_code=413, detail="Project archive exceeds 16 GiB")
        client_context = _client_context_from_request(deps, request)
        task_id = str(uuid.uuid4())
        try:
            upload = await run_in_threadpool(
                store_uploaded_archive,
                deps.archive_path_provider(),
                task_id,
                file.filename or "archive.zip",
                file.file,
            )
        except ProjectArchiveError as exc:
            raise _archive_http_error(exc) from exc

        task = _create_task(
            deps,
            task_id=task_id,
            kind="import_preview",
            message="Queued project archive import preview.",
            user=user,
        )
        task["_upload"] = upload
        task["_archive_path"] = archive_path = upload.path

        async def run_preview():
            _update_task(
                task,
                status="running",
                message="Reading project archive...",
                progress=10,
            )
            try:
                async with _project_backends(deps, client_context) as backends:
                    preview = await preview_project_archive(
                        deps.service_deps,
                        backends,
                        archive_path=archive_path,
                    )
                _update_task(
                    task,
                    status="completed",
                    message="Project archive preview is ready.",
                    progress=100,
                    result=preview,
                )
            except Exception as exc:
                task["_error_type"] = type(exc).__name__
                _update_task(
                    task,
                    status="failed",
                    message="Project archive import preview failed.",
                    progress=100,
                    error=str(exc),
                )

        slot.start(task, run_preview())
        return {"task_id": task["id"]}

    @router.post("/project-archives/imports/{task_id}/apply")
    async def apply_project_archive_import(
        task_id: str,
        req: ProjectArchiveApplyRequest,
        request: Request,
        user: CurrentUser,
        slot: Annotated[ReviewJob, Depends(reviewer_job(deps, current_user_dependency))],
    ):
        task = _task_for_user(deps, task_id, user)
        if not task:
            raise HTTPException(status_code=404, detail="Archive task not found")
        upload = task.get("_upload")
        if task.get("kind") != "import_preview" or task.get("status") != "completed" or not upload:
            raise HTTPException(status_code=409, detail="A completed import preview is required")
        _refuse_blocked_apply(deps, task.get("result") or {}, user)
        actor = ArchiveActor(user, may_create_projects=deps.is_sysadmin(user))
        client_context = _client_context_from_request(deps, request)
        # Claim this preview without yielding. A retry must preview current source state.
        archive_path = upload.path
        task["kind"] = "import_apply"
        task["result"] = None
        _update_task(
            task,
            status="pending",
            message=f"Queued project archive import apply ({req.mode}).",
            progress=0,
        )

        async def run_apply():
            _update_task(
                task,
                status="running",
                message="Applying project archive...",
                progress=5,
            )
            try:
                if not await asyncio.to_thread(upload.unchanged):
                    raise ProjectArchiveValidationError("Upload changed since preview")
                async with _project_backends(deps, client_context) as backends:
                    result = await apply_project_archive(
                        deps.service_deps,
                        backends,
                        archive_path=archive_path,
                        mode=req.mode,
                        actor=actor,
                    )
                _update_task(
                    task,
                    status="completed",
                    message="Project archive import completed.",
                    progress=100,
                    result=result,
                )
            except Exception as exc:
                task["_error_type"] = type(exc).__name__
                _update_task(
                    task,
                    status="failed",
                    message="Project archive import failed.",
                    progress=100,
                    error=str(exc),
                )

        slot.start(task, run_apply())
        return {"task_id": task["id"]}


def _register_snapshot_routes(
    router: APIRouter,
    deps: ProjectArchiveRouteDeps,
    current_user_dependency: Callable[..., Any],
) -> None:
    CurrentUser = Annotated[str, Depends(current_user_dependency)]

    @router.get("/project-archives/snapshots")
    async def list_archive_snapshots(user: CurrentUser):
        _require_reviewer(deps, user)
        return await asyncio.to_thread(list_project_archives, deps.archive_path_provider())

    @router.get("/project-archives/snapshots/{filename}/download")
    async def download_archive_snapshot(filename: str, user: CurrentUser):
        _require_reviewer(deps, user)
        if not filename.endswith(ARCHIVE_FILE_SUFFIX):
            raise HTTPException(status_code=404, detail="Archive not found")
        try:
            archive_path = resolve_archive_download_path(
                deps.archive_path_provider(),
                filename,
            )
        except ProjectArchiveError as exc:
            raise _archive_http_error(exc) from exc
        return FileResponse(
            archive_path,
            media_type="application/zip",
            filename=filename,
        )


def create_project_archive_router(
    deps: ProjectArchiveRouteDeps,
    *,
    current_user_dependency: Callable[..., Any],
) -> APIRouter:
    router = APIRouter()
    _register_task_routes(router, deps, current_user_dependency)
    _register_export_routes(router, deps, current_user_dependency)
    _register_import_routes(router, deps, current_user_dependency)
    _register_snapshot_routes(router, deps, current_user_dependency)
    return router
