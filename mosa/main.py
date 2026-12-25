import asyncio
import dataclasses
import logging
import os
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import (
    Annotated,
    Any,
)

from fastapi import (
    APIRouter,
    Depends,
    FastAPI,
    Request,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware
from starlette.routing import Route

from . import production_security, system_timers, user_access
from .access_token_routes import create_access_token_router
from .access_token_services import access_token_store
from .advisory_feed_routes import create_advisory_feed_router
from .app_bootstrap import build_cors_origins, normalize_context_path
from .app_constants import (
    BACKEND_SBOM_FILENAME,
    FORBIDDEN_RESPONSE,
    FRONTEND_SBOM_FILENAME,
    HTML_SBOM_FILENAME,
    MEDIA_TYPE_JSON,
    NOT_FOUND_RESPONSE,
    SERVICE_UNAVAILABLE_RESPONSE,
)
from .app_info_routes import create_app_info_router
from .app_info_services import build_sbom_html, load_changelog_content
from .app_info_services import get_sbom_path as get_sbom_path_impl
from .app_info_services import load_pyproject_metadata as load_pyproject_metadata_impl
from .app_wiring import (
    build_app_info_route_deps,
    build_assessment_service_deps,
    build_frontend_route_deps,
    build_general_api_route_deps,
    build_grouped_vuln_service_deps,
    build_project_archive_route_deps,
    build_project_archive_service_deps,
    build_settings_route_deps,
    build_startup_service_deps,
)
from .auth import (
    add_request_listener,
    apply_session_refresh,
    auth_settings,
    authenticate_access_token,
    bearer_access_token,
    get_current_user,
    get_session_user,
    has_session_cookie,
    session_config,
)
from .auth import router as auth_router
from .automation_token_routes import create_automation_token_router
from .backup.instance_check import run_check
from .backup.maintenance import report_startup
from .backup.schedule import get_backup_status, run_backup_loop
from .code_evidence_routes import create_code_evidence_router
from .code_evidence_services import CodeEvidenceStore
from .database_maintenance import run_maintenance_loop
from .direct_project_routes import create_direct_project_router
from .dt_client import (
    DTClient,
    DTSettings,
    InvalidSourceId,
    close_shared_dt_client,
    get_client,
    get_shared_client,
)
from .epss_services import run_epss_refresh_loop
from .event_hub import EventHub
from .event_producers import (
    AssessmentEventProducer,
    CacheRefreshProducer,
    ExportStateProducer,
    ProjectListEventProducer,
    SourceStateTracker,
)
from .event_routes import EventRouteDeps, create_event_router
from .evidence_recovery import recover_evidence_loop
from .feed_comparison import FeedComparison, comparison_enabled_from_env
from .feed_findings import MatchPending
from .file_io_services import read_text as read_text_impl
from .frontend_routes import register_frontend_routes
from .general_api_routes import (
    configure_assessment_write_tracker,
    create_general_api_router,
    refresh_task_snapshots_for_assessments,
)
from .grouped_vuln_summary_index_services import (
    GroupedVulnSummaryIndex,
    get_grouped_vuln_summary_index_path,
)
from .grouped_vuln_task_services import memory_pressure
from .grouped_vuln_task_services import (
    prune_grouped_vuln_tasks as prune_grouped_vuln_tasks_impl,
)
from .logic import (
    DEFAULT_DEPENDENCY_CHAIN_LIMIT,
    BOMAnalysisCache,
    automation_users,
    calculate_aggregated_state,
    get_rescore_rules_path,
    get_team_groups_path,
    get_team_mapping_path,
    get_user_profile,
    get_user_role,
    get_user_roles_path,
    group_vulnerabilities,
    is_automation_user,
    load_rescore_rules,
    load_team_groups,
    load_team_mapping,
    load_team_mapping_document,
    load_user_roles,
    process_assessment_details,
)
from .managed_feed_findings import enabled as managed_feed_findings_enabled
from .matcher.mirror import (
    AdvisoryMirror,
    AdvisoryScheduler,
    default_units,
    sync_interval_from_env,
)
from .matcher.source_local import local_advisories_from_env
from .mcp_openapi import describe_mcp_endpoint
from .mcp_server import McpEndpoint, McpServerDeps
from .ports import BackendUnsupported
from .product_interest import ProductInterest
from .project_archive_routes import create_project_archive_router, prune_archive_tasks
from .project_archive_services import (
    get_project_archive_path,
    project_archive_snapshots_enabled,
    run_project_archive_snapshot_once,
)
from .project_backends import DirectProjectBackend, ManagedBackends
from .project_runtime import advisory_index, feed_findings, matching
from .project_runtime import repository as cache_manager
from .python_runtime_services import (
    get_python_runtime_status,
    validate_python_runtime,
)
from .query_execution_services import (
    BoundedQueryExecutor,
    BoundedWorkExecutor,
    JobCapacity,
    QueryCapacityError,
)
from .release_notes import load_releases
from .request_diagnostics import configure_diagnostics, trace_request
from .request_guard import (
    MAX_ANONYMOUS_BODY_BYTES,
    add_security_headers,
    body_exceeds,
    from_another_site,
    is_write,
)
from .runtime_value_services import get_env_int_with_floor
from .saved_view_routes import create_saved_view_router
from .saved_view_services import saved_view_store
from .sbom_assembly import DEFAULT_LIMITS as SBOM_LIMITS
from .sbom_upload_services import SbomUploadStore
from .settings_files import write_settings_file
from .settings_routes import create_settings_router
from .shutdown_signals import chain_shutdown_signals
from .source_sync import SourceSync
from .source_sync_state import SOURCE_BACKEND, UNLISTED
from .ssvc_enrichment_services import run_kev_refresh_loop
from .startup_page_services import (
    build_startup_page_html,
    build_startup_status_payload,
    contextual_path,
)
from .startup_services import (
    StartupRuntimeTasks,
    start_application_runtime,
    stop_application_runtime,
)
from .sync_routes import create_sync_router
from .task_event_services import TaskEventHub
from .team_mapping_report import create_report_service as create_mapping_report_service
from .version import BUILD_COMMIT, VERSION
from .vulnerability_support_services import (
    get_version_fetch_concurrency as get_version_fetch_concurrency_impl,
)
from .vulnerability_support_services import (
    merge_vulnerability_details as merge_vulnerability_details_impl,
)
from .vulnerability_support_services import sort_projects_by_version

logger = logging.getLogger("mosa")
logger.setLevel(logging.INFO)
configure_diagnostics()

# The stores of direct projects and of the advisory mirror. Nothing is opened
# here: each store connects to its file on first use.
sbom_upload_store = SbomUploadStore()
advisory_mirror = AdvisoryMirror(advisory_index, default_units(test_data=local_advisories_from_env()))
advisory_scheduler = AdvisoryScheduler(advisory_mirror, sync_interval_from_env())
# Direct versions read the assessment record committed by mosa (ADR 0035).
direct_project_backend = DirectProjectBackend(
    sbom_upload_store, advisory_index, cache_manager.exported_assessment,
    # A new release may match differently: every direct version is read
    # again once after an upgrade.
    matcher_revision=matching.release, matching=matching,
)


async def _report_bom(_client, project_uuid):
    return await asyncio.to_thread(cache_manager.stored_bom, project_uuid)


async def _report_findings(_client, project_uuid):
    return await asyncio.to_thread(cache_manager.stored_findings, project_uuid)


feed_comparison = FeedComparison(
    advisory_index,
    read_bom=_report_bom,
    read_findings=_report_findings,
    knows=lambda project_uuid: cache_manager.sync_state.row(project_uuid) is not None,
    enabled=comparison_enabled_from_env(), matches=feed_findings,
)


# The findings the feeds give each Dependency-Track version are stored for the
# managed projects when the administrator turns them on (ADR 0038, decision
# 15). A version's stored BOM and every advisory sync bring them up to date.
def materialize_managed_version(project_uuid: str) -> None:
    row = cache_manager.sync_state.row(project_uuid)
    if not row or row.get("gone") or row.get("backend") not in (SOURCE_BACKEND, UNLISTED):
        return
    # Archive restores can import a BOM before either backend lists the version.
    if row["backend"] == UNLISTED and sbom_upload_store.version_by_uuid(project_uuid):
        return
    if feed_findings.refresh(project_uuid):
        cache_manager.matches_changed(project_uuid)


cache_manager.add_bom_listener(materialize_managed_version)


def refresh_managed_feed_findings() -> None:
    """Match every stored Dependency-Track version again where the feeds
    changed. Runs on a worker thread after an advisory sync."""
    if not (managed_feed_findings_enabled() or feed_comparison.enabled):
        return
    for row in cache_manager.sync_state.rows():
        if row.get("gone") or row.get("backend") not in (SOURCE_BACKEND, UNLISTED):
            continue
        try:
            materialize_managed_version(row["project_uuid"])
        except Exception:
            logger.exception("Cannot match the feed findings of %s", row["project_uuid"])


_match_wakeup: asyncio.Event | None = None
_match_loop: asyncio.AbstractEventLoop | None = None


def schedule_managed_matches() -> None:
    loop, wakeup = _match_loop, _match_wakeup
    if loop and wakeup and not loop.is_closed():
        loop.call_soon_threadsafe(wakeup.set)


async def _match_stored_versions() -> None:
    """Coalesce startup, settings and mirror changes into one background pass."""
    global _match_loop, _match_wakeup
    _match_loop = asyncio.get_running_loop()
    _match_wakeup = asyncio.Event()
    _match_wakeup.set()
    try:
        while True:
            await _match_wakeup.wait()
            _match_wakeup.clear()
            try:
                await asyncio.to_thread(refresh_managed_feed_findings)
            except Exception:
                logger.exception("Could not refresh stored matches")
    finally:
        _match_loop = _match_wakeup = None


def advisories_synced() -> None:
    source_sync.local_versions_changed()
    schedule_managed_matches()


def managed_backends(client: Any) -> ManagedBackends:
    """The router of every project backend, over one Dependency-Track client."""
    return ManagedBackends(client, direct_project_backend, feed_comparison=feed_comparison)


# The cache manager records the versions of local backends beside
# Dependency-Track's and exports their assessments to the backend itself,
# never to Dependency-Track (ADR 0038, decision 7). The sync scheduler reads
# the local backends from the cache manager.
cache_manager.local_backends = (direct_project_backend,)

python_runtime_status = validate_python_runtime()
logger.info(
    "Python runtime %s: free-threaded build=%s, GIL enabled=%s",
    python_runtime_status["version"],
    python_runtime_status["free_threaded_build"],
    python_runtime_status["gil_enabled"],
)

background_tasks: set[asyncio.Task[Any]] = set()
group_query_executor = BoundedQueryExecutor(
    workers_provider=lambda: get_env_int_with_floor(
        "MOSA_GROUP_QUERY_WORKERS",
        default=4,
        minimum=1,
        logger=logger,
    ),
    max_pending_provider=lambda: get_env_int_with_floor(
        "MOSA_GROUP_QUERY_MAX_PENDING",
        default=8,
        minimum=0,
        logger=logger,
    ),
)
group_build_executor = BoundedWorkExecutor(
    name="mosa-group-build",
    workers_provider=lambda: get_env_int_with_floor(
        "MOSA_GROUP_BUILD_WORKERS",
        default=2,
        minimum=1,
        logger=logger,
    ),
    max_pending_provider=lambda: get_env_int_with_floor(
        "MOSA_GROUP_BUILD_MAX_PENDING",
        default=4,
        minimum=0,
        logger=logger,
    ),
)
build_capacity = JobCapacity(group_build_executor.stats()["capacity"], under_pressure=memory_pressure)
review_capacity = JobCapacity(get_env_int_with_floor(
    "MOSA_REVIEW_JOBS", default=4, minimum=1, logger=logger,
))
detail_executor = BoundedWorkExecutor(
    name="mosa-group-detail",
    workers_provider=lambda: get_env_int_with_floor(
        "MOSA_GROUP_DETAIL_WORKERS",
        default=2,
        minimum=1,
        logger=logger,
    ),
    max_pending_provider=lambda: get_env_int_with_floor(
        "MOSA_GROUP_DETAIL_MAX_PENDING",
        default=8,
        minimum=0,
        logger=logger,
    ),
)
app_runtime_state: dict[str, Any] = {
    "status": "ready",
    "message": "mosa is ready.",
    "error": None,
}
_runtime_tasks: StartupRuntimeTasks | None = None
_startup_task: asyncio.Task[Any] | None = None


def _set_runtime_state(status: str, message: str, error: str | None = None) -> None:
    app_runtime_state.clear()
    app_runtime_state.update(
        {
            "status": status,
            "message": message,
            "error": error,
        }
    )


def _runtime_ready() -> bool:
    return app_runtime_state.get("status") == "ready"


def _path_with_context(suffix: str) -> str:
    return contextual_path(context_path, suffix)


def _is_startup_status_path(path: str) -> bool:
    return path in {
        _path_with_context("/startup"),
        _path_with_context("/api/startup"),
    }


def _is_api_or_auth_path(path: str) -> bool:
    return any(
        path == prefix or path.startswith(f"{prefix}/")
        for prefix in (
            _path_with_context("/api"),
            _path_with_context("/auth"),
            _path_with_context("/mcp"),
        )
    )


async def _check_started_instance():
    try:
        for attempt in range(3):
            report = await asyncio.to_thread(run_check)
            if not any(reason.startswith("E5:") for reason in report["errors"]) or attempt == 2:
                break
            await asyncio.sleep(30)
        if report["errors"] or report["differences"]:
            logger.warning("Instance check needs attention. See Settings → Backup and restore.")
    except Exception:
        logger.exception("Post-start instance check failed")


async def _initialize_application_runtime() -> None:
    global _runtime_tasks
    _set_runtime_state("starting", "mosa runtime is starting.")
    try:
        # Re-check after startup imports so a native extension cannot silently
        # invalidate a deployment that explicitly requires free threading.
        validate_python_runtime()
        _runtime_tasks = await start_application_runtime(startup_service_deps)
        match_task = asyncio.create_task(_match_stored_versions())
        background_tasks.add(match_task)
        match_task.add_done_callback(background_tasks.discard)
        if production_security.PACKAGED:
            check_task = asyncio.create_task(_check_started_instance())
            background_tasks.add(check_task)
            check_task.add_done_callback(background_tasks.discard)
        evidence_task = asyncio.create_task(
            recover_evidence_loop(cache_manager.assessment_outbox, code_evidence_store, logger)
        )
        background_tasks.add(evidence_task)
        evidence_task.add_done_callback(background_tasks.discard)
        kev_refresh_task = asyncio.create_task(run_kev_refresh_loop())
        background_tasks.add(kev_refresh_task)
        kev_refresh_task.add_done_callback(background_tasks.discard)
        epss_refresh_task = asyncio.create_task(run_epss_refresh_loop())
        background_tasks.add(epss_refresh_task)
        epss_refresh_task.add_done_callback(background_tasks.discard)
        snapshot_task = asyncio.create_task(run_project_archive_snapshot_loop())
        background_tasks.add(snapshot_task)
        snapshot_task.add_done_callback(background_tasks.discard)
        backup_task = asyncio.create_task(run_backup_loop())
        background_tasks.add(backup_task)
        backup_task.add_done_callback(background_tasks.discard)
        maintenance_task = asyncio.create_task(run_maintenance_loop())
        background_tasks.add(maintenance_task)
        maintenance_task.add_done_callback(background_tasks.discard)
        grouped_task_cleanup = asyncio.create_task(
            run_grouped_vuln_task_cleanup_loop()
        )
        background_tasks.add(grouped_task_cleanup)
        grouped_task_cleanup.add_done_callback(background_tasks.discard)
        for producer in (export_state_producer, cache_refresh_producer):
            producer_task = asyncio.create_task(producer.run())
            background_tasks.add(producer_task)
            producer_task.add_done_callback(background_tasks.discard)
        _set_runtime_state("ready", "mosa is ready.")
        report_startup()
    except asyncio.CancelledError:
        _set_runtime_state("stopped", "mosa startup was stopped.")
        raise
    except Exception as exc:
        logger.exception("mosa runtime startup failed")
        report_startup(str(exc))
        _set_runtime_state(
            "failed",
            "mosa startup failed. Check the backend logs.",
            str(exc),
        )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    global _runtime_tasks, _startup_task
    _runtime_tasks = None
    try:
        # Before any request: existing users keep their access (ADR 0042).
        await asyncio.to_thread(user_access.prepare, access_token_store)
    except Exception:
        logger.exception("Could not prepare assigned access; users without an entry stay pending")
    event_hub.reopen()
    advisory_scheduler.start()
    # Uvicorn runs the teardown below only after open connections finished;
    # end live-update streams when the stop signal arrives instead.
    restore_signal_handlers = chain_shutdown_signals(event_hub.close)
    _startup_task = asyncio.create_task(_initialize_application_runtime())
    try:
        try:
            await asyncio.wait_for(asyncio.shield(_startup_task), timeout=0.25)
        except TimeoutError:
            pass
        async with mcp_endpoint.lifespan():
            yield
    finally:
        restore_signal_handlers()
        advisory_scheduler.stop()
        # Backstop for shutdowns without a signal (tests, embedding).
        event_hub.close()
        if _startup_task and not _startup_task.done():
            _startup_task.cancel()
            try:
                await _startup_task
            except asyncio.CancelledError:
                pass
        if _runtime_tasks:
            await stop_application_runtime(
                _runtime_tasks,
                background_tasks,
            )
        await close_shared_dt_client()
        await cache_manager.flush_cache_writes()
        group_query_executor.shutdown()
        group_build_executor.shutdown()
        detail_executor.shutdown()
        _set_runtime_state("ready", "mosa is ready.")


# The API description is served signed in, at /api/openapi.json; the built-in
# pages would show it to anyone.
app = FastAPI(
    title="mosa", version=VERSION, lifespan=lifespan,
    openapi_url=None, docs_url=None, redoc_url=None,
)
context_path = normalize_context_path(auth_settings.CONTEXT_PATH)


origins = build_cors_origins(
    auth_settings,
    os.getenv("MOSA_CORS_ORIGINS"),
    socket.gethostname,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Mosa-Paths-Truncated"],
)

app.add_middleware(
    SessionMiddleware,
    secret_key=session_config.secret_key,
    session_cookie="oidc_state",
    max_age=10 * 60,
    path=auth_settings.oidc_cookie_path,
    same_site="lax",
    https_only=auth_settings.secure_cookies,
)


@app.exception_handler(MatchPending)
async def incomplete_match(_request: Request, exc: MatchPending):
    return JSONResponse({"detail": str(exc)}, status_code=503, headers={"Retry-After": "5"})


@app.exception_handler(QueryCapacityError)
async def busy_response(request: Request, exc: QueryCapacityError):
    return JSONResponse({"detail": str(exc)}, status_code=429, headers={"Retry-After": "1"})


@app.exception_handler(BackendUnsupported)
async def unsupported_response(request: Request, exc: BackendUnsupported):
    """The backend of a project version cannot do what was asked, for example
    store an assessment for a direct project (ADR 0024)."""
    return JSONResponse({"detail": str(exc)}, status_code=exc.status)


async def runtime_startup_gate(request: Request, call_next):
    if _runtime_ready() or _is_startup_status_path(request.url.path):
        return await call_next(request)

    headers = {"Cache-Control": "no-store"}
    if _is_api_or_auth_path(request.url.path):
        headers["Retry-After"] = "2"
        return JSONResponse(
            build_startup_status_payload(app_runtime_state),
            status_code=503,
            headers=headers,
        )

    return HTMLResponse(
        build_startup_page_html(
            state=app_runtime_state,
            context_path=context_path,
        ),
        headers=headers,
    )


def refused_request(request: Request) -> JSONResponse | None:
    """The answer to a write that no route should see, or None."""
    if not is_write(request) or bearer_access_token(request) is not None:
        return None
    if from_another_site(request, origins):
        return JSONResponse({"detail": "This request came from another site"}, status_code=403)
    if body_exceeds(request, MAX_ANONYMOUS_BODY_BYTES) and not has_session_cookie(request):
        return JSONResponse({"detail": "Not authenticated"}, status_code=401)
    return None


@app.exception_handler(InvalidSourceId)
async def unknown_source_id(_request: Request, _exc: InvalidSourceId):
    return JSONResponse({"detail": "Not found"}, status_code=404)


@app.middleware("http")
async def handle_request(request: Request, call_next):
    # Share a single Starlette request/response boundary for startup,
    # session renewal and diagnostics, including streaming responses.
    async def dispatch(request: Request):
        response = refused_request(request) or await runtime_startup_gate(request, call_next)
        apply_session_refresh(request, response)
        add_security_headers(response)
        return response

    if not _is_api_or_auth_path(request.url.path):
        return await dispatch(request)
    return await trace_request(request, dispatch, query_stats=group_query_executor.stats)


# Auth router
app.include_router(auth_router, prefix=context_path)

# API Router
api_router = APIRouter(prefix="/api", tags=["api"])


@app.get(_path_with_context("/startup"), include_in_schema=False)
async def startup_page():
    if _runtime_ready():
        return RedirectResponse(url=_path_with_context("/"))
    return HTMLResponse(
        build_startup_page_html(
            state=app_runtime_state,
            context_path=context_path,
        ),
        headers={"Cache-Control": "no-store"},
    )


@api_router.get("/startup", include_in_schema=False)
async def startup_status():
    return JSONResponse(
        build_startup_status_payload(app_runtime_state),
        headers={"Cache-Control": "no-store"},
    )


tasks = {}
task_event_hub = TaskEventHub()
# The app-wide live-update stream (ADR 0004). Process-local, like the task
# registries.
event_hub = EventHub(
    buffer_size=get_env_int_with_floor(
        "MOSA_EVENT_BUFFER_SIZE", default=2000, minimum=100, logger=logger
    ),
    max_connections=get_env_int_with_floor(
        "MOSA_EVENT_MAX_CONNECTIONS", default=200, minimum=1, logger=logger
    ),
    max_connections_per_user=get_env_int_with_floor(
        "MOSA_EVENT_MAX_CONNECTIONS_PER_USER", default=20, minimum=1, logger=logger
    ),
)
app.state.event_hub = event_hub
# What the browsers' tabs show (ADR 0004 step 4a) and users read; read by
# the sync scheduler. Process-local as well.
product_interest = ProductInterest()
source_state_tracker = SourceStateTracker(event_hub)
# The background owner of every read of a project backend (ADR 0004 step 5,
# ADR 0024).
source_sync = SourceSync(
    cache_manager,
    hub=event_hub,
    interest=product_interest,
    source_state=source_state_tracker,
)
cache_manager.attach_scheduler(source_sync)
# New advisories can change the findings of direct projects: after an
# advisory sync their versions are matched again.
advisory_mirror.on_finished = advisories_synced
# Every authenticated API request counts as use: the sync reads the source
# only while mosa is in use (ADR 0004, "Idle without users").
add_request_listener(product_interest.note_request)
export_state_producer = ExportStateProducer(event_hub, cache_manager)
cache_refresh_producer = CacheRefreshProducer(
    event_hub, lambda: cache_manager.cache_meta.get("last_refreshed_at")
)
cache_manager.add_project_list_listener(ProjectListEventProducer(event_hub))
# Every project-list read counts for the circuit breaker, which sets
# ``source.state``; a success is also noted for ``last_success_at``.
cache_manager.add_source_state_listener(source_sync.breaker.observe)
cache_manager.add_source_state_listener(
    lambda ok, exc=None: source_state_tracker.note_success() if ok else None
)
cache_manager.add_cache_status_listener(export_state_producer.mark_dirty)
cache_manager.add_cache_status_listener(cache_refresh_producer.mark_dirty)
project_archive_tasks: dict[str, dict[str, Any]] = {}


def _get_grouped_vuln_task_ttl_seconds() -> int:
    return get_env_int_with_floor(
        "MOSA_GROUPED_VULN_TASK_TTL_SECONDS",
        default=900,
        minimum=60,
        logger=logger,
    )


def _snapshot_row_limit() -> int:
    return get_env_int_with_floor(
        "MOSA_GROUPED_VULN_TASK_MAX_ROWS", default=500_000, minimum=1, logger=logger,
    )


def _get_grouped_vuln_task_max_retained() -> int:
    return get_env_int_with_floor(
        "MOSA_GROUPED_VULN_TASK_MAX_RETAINED",
        default=24,
        minimum=1,
        logger=logger,
    )



grouped_vuln_summary_index = GroupedVulnSummaryIndex(
    path_provider=get_grouped_vuln_summary_index_path,
    max_entries_provider=lambda: get_env_int_with_floor(
        "MOSA_GROUPED_VULN_SUMMARY_INDEX_MAX_ENTRIES",
        default=64,
        minimum=1,
        logger=logger,
    ),
    logger=logger,
)


grouped_vuln_service_deps = build_grouped_vuln_service_deps(
    cache_manager=cache_manager,
    logger=logger,
    tasks=tasks,
    bom_analysis_cache_cls=BOMAnalysisCache,
    get_version_fetch_concurrency=lambda: get_version_fetch_concurrency_impl(logger),
    merge_vulnerability_details=merge_vulnerability_details_impl,
    sort_projects_by_version=sort_projects_by_version,
    load_team_mapping=lambda: load_team_mapping(),
    group_vulnerabilities=group_vulnerabilities,
    summary_index=grouped_vuln_summary_index,
    summary_index_cache_revision=cache_manager.get_grouped_cache_revision,
    notify_task_update=task_event_hub.notify,
    run_cpu_bound=group_build_executor.run,
)



assessment_service_deps = build_assessment_service_deps(
    cache_manager=cache_manager,
    logger=logger,
    calculate_aggregated_state=calculate_aggregated_state,
    process_assessment_details=process_assessment_details,
)

code_evidence_store = CodeEvidenceStore(logger=logger)

project_archive_service_deps = dataclasses.replace(
    build_project_archive_service_deps(
        cache_manager=cache_manager,
        logger=logger,
        sort_projects_by_version=sort_projects_by_version,
        version=VERSION,
        build_commit=BUILD_COMMIT,
        archive_path_provider=get_project_archive_path,
        code_evidence_store=code_evidence_store,
    ),
    # A direct version restored from an archive is announced like an upload.
    local_version_changed=lambda project_uuid, user: source_sync.local_version_changed(
        project_uuid, by=user
    ),
)



def get_performance_status() -> dict[str, Any]:
    snapshot_rows = 0
    grouped_status_counts: dict[str, int] = {}
    for task in list(tasks.values()):
        status = str(task.get("status") or "unknown").lower()
        snapshot_rows += task.get("_snapshot_rows", 0)
        grouped_status_counts[status] = grouped_status_counts.get(status, 0) + 1
    return {
        "python": get_python_runtime_status(),
        "group_queries": group_query_executor.stats(),
        "group_builds": group_build_executor.stats(),
        "project_jobs": build_capacity.stats(),
        "review_jobs": review_capacity.stats(),
        "group_details": detail_executor.stats(),
        "grouped_tasks": {
            "total": len(tasks),
            "by_status": grouped_status_counts,
            "snapshot_rows": snapshot_rows,
            "max_retained_rows": _snapshot_row_limit(),
            "memory_pressure": memory_pressure(),
        },
        "cache": cache_manager.get_runtime_stats(),
        "backup": get_backup_status(),
    }


api_router.include_router(
    create_app_info_router(
        app,
        build_app_info_route_deps(
            version=VERSION,
            build_commit=BUILD_COMMIT,
            cache_manager=cache_manager,
            load_pyproject_metadata=load_pyproject_metadata_impl,
            load_changelog_content=load_changelog_content,
            load_release_notes=load_releases,
            get_sbom_path=get_sbom_path_impl,
            read_text=read_text_impl,
            build_sbom_html=build_sbom_html,
            backend_sbom_filename=BACKEND_SBOM_FILENAME,
            frontend_sbom_filename=FRONTEND_SBOM_FILENAME,
            html_sbom_filename=HTML_SBOM_FILENAME,
            media_type_json=MEDIA_TYPE_JSON,
            get_performance_status=get_performance_status,
            get_runtime_status=get_python_runtime_status,
        ),
        not_found_response=NOT_FOUND_RESPONSE,
        current_user_dependency=get_current_user,
    )
)


general_api_route_deps = build_general_api_route_deps(
    cache_manager=cache_manager,
    logger=logger,
    tasks=tasks,
    background_tasks=background_tasks,
    grouped_vuln_service_deps=grouped_vuln_service_deps,
    assessment_service_deps=assessment_service_deps,
    code_evidence_store=code_evidence_store,
    dt_settings_cls=DTSettings,
    get_dt_client_cls=lambda: DTClient,
    get_user_role=lambda user: get_user_role(user),
    load_rescore_rules=lambda: load_rescore_rules(),
    load_team_groups=lambda: load_team_groups(),
    get_bom_analysis_cache_cls=lambda: BOMAnalysisCache,
    default_dependency_chain_limit=DEFAULT_DEPENDENCY_CHAIN_LIMIT,
    service_unavailable_response=SERVICE_UNAVAILABLE_RESPONSE,
    not_found_response=NOT_FOUND_RESPONSE,
    # Without the local assessment writes: live snapshots are patched with
    # those, see configure_assessment_write_tracker below.
    get_grouped_vuln_cache_revision=cache_manager.get_grouped_source_revision,
    group_query_executor=group_query_executor,
    detail_executor=detail_executor,
    task_event_hub=task_event_hub,
    load_team_mapping_document=lambda: load_team_mapping_document(),
)
assessment_events = AssessmentEventProducer(event_hub, cache_manager.get_followed_project_versions)
# Opening a project, polling its task and MCP project tools renew interest.
general_api_route_deps = dataclasses.replace(
    general_api_route_deps, note_interest=product_interest.touch, build_capacity=build_capacity,
    publish_local_save=assessment_events, review_capacity=review_capacity,
    wrap_dt_client=managed_backends,
)

# A save patches the live snapshots and confirms it here; a snapshot that
# lacks a save is built again instead of reused.
configure_assessment_write_tracker(cache_manager)

# A merge with the source can change assessments without a save; keep the
# snapshots users are looking at in step.
cache_manager.add_assessment_change_listener(
    lambda keys, value_changed=True, origin="local": (
        refresh_task_snapshots_for_assessments(
            general_api_route_deps, keys, value_changed=value_changed
        )
        if origin != "export_echo"
        else 0
    )
)
# Runs after the snapshot refresh above (listeners run in order), so a client
# that refetches on the event sees the refreshed snapshot.
cache_manager.add_assessment_change_listener(assessment_events)

async def get_project_backends(
    client: Annotated[Any, Depends(get_client)],
) -> AsyncIterator[ManagedBackends]:
    """The project surface of every managed backend (ADR 0024). Routes read
    projects through it, so a direct project's version is served from mosa
    and never reaches Dependency-Track."""
    yield managed_backends(client)


api_router.include_router(
    create_general_api_router(
        general_api_route_deps,
        current_user_dependency=get_current_user,
        client_dependency=get_project_backends,
    )
)


api_router.include_router(
    create_project_archive_router(
        # The archive reaches every project backend through the router, and
        # an import that creates a direct project needs the right that
        # creating one needs (``create_direct_project_router`` below).
        dataclasses.replace(
            build_project_archive_route_deps(
                archive_tasks=project_archive_tasks,
                review_capacity=review_capacity,
                service_deps=project_archive_service_deps,
                logger=logger,
                background_tasks=background_tasks,
                get_user_role=lambda user: get_user_role(user),
                dt_settings_cls=DTSettings,
                get_dt_client_cls=lambda: DTClient,
                archive_path_provider=get_project_archive_path,
            ),
            wrap_dt_client=managed_backends,
            is_sysadmin=lambda user: get_user_profile(user)["sysadmin"],
        ),
        current_user_dependency=get_current_user,
    )
)


mapping_report_service = create_mapping_report_service(
    cache_manager, lambda: load_team_mapping()
)
api_router.include_router(
    create_settings_router(
        build_settings_route_deps(
            connected_users=event_hub.connected_users,
            is_sysadmin=lambda user: get_user_profile(user)["sysadmin"],
            load_team_mapping=lambda: load_team_mapping(),
            load_team_groups=lambda: load_team_groups(),
            load_user_roles=lambda: load_user_roles(),
            load_rescore_rules=lambda: load_rescore_rules(),
            get_team_mapping_path=lambda: get_team_mapping_path(),
            get_team_groups_path=lambda: get_team_groups_path(),
            get_user_roles_path=lambda: get_user_roles_path(),
            get_rescore_rules_path=lambda: get_rescore_rules_path(),
            write_settings_file=write_settings_file,
            managed_matches_changed=schedule_managed_matches,
            mapping_report=lambda **kwargs: mapping_report_service.current(**kwargs),
            load_team_mapping_document=lambda: load_team_mapping_document(),
            mapping_tree=lambda *args: mapping_report_service.tree(*args),
            mapping_preview=lambda *args: mapping_report_service.preview(*args),
        ),
        forbidden_response=FORBIDDEN_RESPONSE,
        current_user_dependency=get_current_user,
    )
)



async def run_grouped_vuln_task_cleanup_loop() -> None:
    while True:
        await asyncio.sleep(system_timers.seconds("grouped_task_cleanup"))
        with system_timers.tick("grouped_task_cleanup"):
            await prune_archive_tasks(
                project_archive_tasks,
                ttl_seconds=_get_grouped_vuln_task_ttl_seconds(),
                max_retained=_get_grouped_vuln_task_max_retained(),
                logger=logger,
            )
            removed = prune_grouped_vuln_tasks_impl(
                tasks,
                ttl_seconds=_get_grouped_vuln_task_ttl_seconds(),
                max_terminal_tasks=_get_grouped_vuln_task_max_retained(),
                max_rows=_snapshot_row_limit(),
            )
            for task_id in removed:
                task_event_hub.forget(task_id)
            if removed:
                logger.info(
                    "Removed %d expired or evicted grouped-vulnerability task(s)",
                    len(removed),
                )


async def run_project_archive_snapshot_loop() -> None:
    while True:
        interval_seconds = system_timers.seconds("project_archive_snapshot")
        if project_archive_snapshots_enabled():
            try:
                with system_timers.tick("project_archive_snapshot"):
                    settings = DTSettings()
                    async with DTClient(
                        settings.api_url, api_key=settings.api_key,
                        allow_http=settings.MOSA_DT_ALLOW_HTTP,
                    ) as client:
                        # Every backend's projects, as in the project list.
                        results = await run_project_archive_snapshot_once(
                            project_archive_service_deps,
                            managed_backends(client),
                        )
                    success_count = sum(
                        1 for result in results if result.get("status") == "success"
                    )
                    if success_count:
                        logger.info(
                            "Project archive snapshot created %d archive(s)",
                            success_count,
                        )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning(
                    "Project archive snapshot loop failed: %s", type(exc).__name__
                )
        await asyncio.sleep(interval_seconds)


startup_service_deps = build_startup_service_deps(
    logger=logger,
    version=VERSION,
    build_commit=BUILD_COMMIT,
    initialize_cache_manager=lambda: cache_manager.initialize(),
    migrate_code_evidence=code_evidence_store.migrate_existing,
    run_background_sync_loop=lambda: cache_manager.background_sync_loop(),
)




api_router.include_router(
    create_code_evidence_router(code_evidence_store, lambda user: get_user_role(user), get_current_user)
)

def can_manage_sboms(user: str) -> bool:
    """Who may upload, remove and edit the SBOMs of direct projects in the
    browser (ADR 0038): sysadmins and reviewers. A CI pipeline uploads with
    the token of an automation user instead (ADR 0025)."""
    return get_user_profile(user)["sysadmin"] or get_user_role(user).upper() == "REVIEWER"


api_router.include_router(
    create_access_token_router(
        access_token_store,
        session_user_dependency=get_session_user,
        get_user_role=lambda user: get_user_role(user),
    )
)

api_router.include_router(
    create_automation_token_router(
        access_token_store,
        session_user_dependency=get_session_user,
        is_sysadmin=lambda user: get_user_profile(user)["sysadmin"],
        automation_users=lambda: automation_users(),
        is_direct_project=lambda name: asyncio.to_thread(sbom_upload_store.is_direct, name),
    )
)


api_router.include_router(
    create_saved_view_router(
        saved_view_store,
        current_user_dependency=get_current_user,
        get_user_role=lambda user: get_user_role(user),
    )
)


api_router.include_router(
    create_sync_router(
        lambda: cache_manager.sync_state,
        current_user_dependency=get_current_user,
        scheduler_status=source_sync.status,
        review_markers_kept=lambda: cache_manager.recreated_review_kept,
        scheduler=source_sync,
        is_reviewer=lambda user: get_user_role(user).upper() == "REVIEWER",
    )
)


async def _remote_project_names() -> set[str]:
    """Project names held by Dependency-Track (the remote system, ADR 0038)."""
    client = await get_shared_client()
    projects = await client.get_projects()
    return {project["name"] for project in projects if project.get("name")}


api_router.include_router(
    create_direct_project_router(
        store=sbom_upload_store,
        get_session_user=get_session_user,
        get_current_user=get_current_user,
        authenticate_token=authenticate_access_token,
        is_sysadmin=lambda user: get_user_profile(user)["sysadmin"],
        remote_project_names=_remote_project_names,
        can_manage=lambda user: can_manage_sboms(user),
        is_automation_user=lambda user: is_automation_user(user),
        max_bytes=SBOM_LIMITS["max_bytes"],
        version_changed=lambda project_uuid, user: source_sync.local_version_changed(project_uuid, by=user),
        version_removed=source_sync.forget_version,
    )
)


api_router.include_router(
    create_advisory_feed_router(
        advisory_mirror,
        get_session_user=get_session_user,
        is_sysadmin=lambda user: get_user_profile(user)["sysadmin"],
        interval_hours=advisory_scheduler.interval.total_seconds() / 3600,
        recheck=lambda user: source_sync.request_local_reads(by=user),
    )
)


api_router.include_router(
    create_event_router(
        EventRouteDeps(
            hub=event_hub,
            authenticate=get_current_user,
            get_user_role=lambda user: get_user_role(user),
            build=(
                f"{VERSION}+{BUILD_COMMIT}"
                if BUILD_COMMIT and BUILD_COMMIT != "unknown"
                else VERSION
            ),
            source_state=source_state_tracker.snapshot,
            interest=product_interest,
        )
    )
)


app.include_router(api_router, prefix=context_path)


mcp_endpoint = McpEndpoint(
    McpServerDeps(
        route_deps=general_api_route_deps,
        token_store=access_token_store,
        get_dt_client=get_shared_client,
        logger=logger,
        note_request=product_interest.note_request,
    )
)
# Registered before the frontend catch-all; answers 404 while tokens are
# disabled. Exact paths only: MCP clients are configured with one URL.
mcp_path = f"{context_path}/mcp"
for path in (mcp_path, f"{mcp_path}/"):
    app.router.routes.append(Route(path, endpoint=mcp_endpoint))

_generate_openapi = app.openapi


def openapi_with_mcp() -> dict[str, Any]:
    return describe_mcp_endpoint(_generate_openapi(), mcp_path)


app.openapi = openapi_with_mcp

register_frontend_routes(
    app,
    build_frontend_route_deps(
        frontend_dist_dir="frontend/dist",
        get_context_path=lambda: context_path,
        get_frontend_url=lambda: auth_settings.FRONTEND_URL or "",
        get_dev_disable_auth=lambda: auth_settings.DEV_DISABLE_AUTH,
        get_default_project_filter=lambda: os.getenv("MOSA_DEFAULT_PROJECT_FILTER", ""),
        get_cutoff_preset_days=lambda: os.getenv(
            "MOSA_CUTOFF_PRESET_DAYS",
            "7d,14d,28d",
        ),
        get_jira_create_url=lambda: os.getenv("MOSA_JIRA_CREATE_URL", ""),
        read_text=read_text_impl,
    ),
)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("mosa.boot:app", host="127.0.0.1", port=8000, reload=True)
