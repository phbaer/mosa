import asyncio
import dataclasses
import logging
import os
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import (
    Any,
)

from fastapi import (
    APIRouter,
    FastAPI,
    Request,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware
from starlette.routing import Route

from . import production_security, system_timers
from .access_token_routes import create_access_token_router
from .access_token_services import access_token_store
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
    get_current_user,
    get_session_user,
    session_config,
)
from .auth import router as auth_router
from .backup.instance_check import run_check
from .backup.maintenance import report_startup
from .backup.schedule import get_backup_status, run_backup_loop
from .code_evidence_routes import create_code_evidence_router
from .code_evidence_services import CodeEvidenceStore
from .database_maintenance import run_maintenance_loop
from .dt_cache import cache_manager
from .dt_client import (
    DTClient,
    DTSettings,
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
    calculate_aggregated_state,
    get_rescore_rules_path,
    get_team_groups_path,
    get_team_mapping_path,
    get_user_profile,
    get_user_role,
    get_user_roles_path,
    group_vulnerabilities,
    load_rescore_rules,
    load_team_groups,
    load_team_mapping,
    load_team_mapping_document,
    load_user_roles,
    process_assessment_details,
)
from .mcp_openapi import describe_mcp_endpoint
from .mcp_server import McpEndpoint, McpServerDeps
from .product_interest import ProductInterest
from .project_archive_routes import create_project_archive_router, prune_archive_tasks
from .project_archive_services import (
    get_project_archive_path,
    project_archive_snapshots_enabled,
    run_project_archive_snapshot_once,
)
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
from .runtime_value_services import get_env_int_with_floor
from .saved_view_routes import create_saved_view_router
from .saved_view_services import saved_view_store
from .settings_files import write_settings_file
from .settings_routes import create_settings_router
from .shutdown_signals import chain_shutdown_signals
from .source_sync import SourceSync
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
    event_hub.reopen()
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


app = FastAPI(title="mosa", version=VERSION, lifespan=lifespan)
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


@app.exception_handler(QueryCapacityError)
async def busy_response(request: Request, exc: QueryCapacityError):
    return JSONResponse({"detail": str(exc)}, status_code=429, headers={"Retry-After": "1"})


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


@app.middleware("http")
async def handle_request(request: Request, call_next):
    # Share a single Starlette request/response boundary for startup,
    # session renewal and diagnostics, including streaming responses.
    async def dispatch(request: Request):
        response = await runtime_startup_gate(request, call_next)
        apply_session_refresh(request, response)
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
# The background owner of every Dependency-Track read (ADR 0004 step 5).
source_sync = SourceSync(
    cache_manager,
    hub=event_hub,
    interest=product_interest,
    source_state=source_state_tracker,
)
cache_manager.attach_scheduler(source_sync)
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

project_archive_service_deps = build_project_archive_service_deps(
    cache_manager=cache_manager,
    logger=logger,
    sort_projects_by_version=sort_projects_by_version,
    version=VERSION,
    build_commit=BUILD_COMMIT,
    archive_path_provider=get_project_archive_path,
    code_evidence_store=code_evidence_store,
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
assessment_events = AssessmentEventProducer(event_hub, cache_manager.get_cached_project_versions)
# Opening a project, polling its task and MCP project tools renew interest.
general_api_route_deps = dataclasses.replace(
    general_api_route_deps, note_interest=product_interest.touch, build_capacity=build_capacity,
    publish_local_save=assessment_events, review_capacity=review_capacity,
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

api_router.include_router(
    create_general_api_router(
        general_api_route_deps,
        current_user_dependency=get_current_user,
        client_dependency=get_client,
    )
)


api_router.include_router(
    create_project_archive_router(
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
                        results = await run_project_archive_snapshot_once(
                            project_archive_service_deps,
                            client,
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
    run_background_sync_loop=lambda: cache_manager.background_sync_loop(),
)




api_router.include_router(
    create_code_evidence_router(code_evidence_store, lambda user: get_user_role(user), get_current_user)
)

api_router.include_router(
    create_access_token_router(
        access_token_store,
        session_user_dependency=get_session_user,
        get_user_role=lambda user: get_user_role(user),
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
