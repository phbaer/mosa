import asyncio
import threading
from typing import Any, Awaitable, Callable

from fastapi import HTTPException

from .app_info_routes import AppInfoRouteDeps
from .assessment_services import (
    AssessmentServiceDeps,
    apply_assessment_payloads,
    build_assessment_payloads,
    collect_assessment_conflicts,
    fetch_current_assessment_analyses,
    finalize_assessment_results,
)
from .dt_client import DTClient
from .frontend_routes import FrontendRouteDeps
from .general_api_routes import GeneralApiRouteDeps
from .grouped_vuln_services import GroupedVulnServiceDeps
from .grouped_vuln_services import (
    collect_version_snapshots as collect_grouped_vuln_version_snapshots,
)
from .grouped_vuln_services import (
    process_grouped_vulns_task as process_grouped_vulns_task_impl,
)
from .logic import calculate_statistics, group_vulnerabilities, load_team_mapping
from .project_archive_routes import ProjectArchiveRouteDeps
from .project_archive_services import ProjectArchiveServiceDeps
from .vulnerability_support_services import sort_projects_by_version
from .settings_routes import SettingsRouteDeps
from .startup_services import StartupServiceDeps
from .startup_services import build_startup_runtime_details
from .startup_services import create_tracked_task as create_tracked_task_impl


def build_grouped_vuln_service_deps(
    *,
    cache_manager: Any,
    logger: Any,
    tasks: dict[str, Any],
    bom_analysis_cache_cls: type,
    get_version_fetch_concurrency: Callable[[], int],
    merge_vulnerability_details: Callable[..., Any],
    sort_projects_by_version: Callable[..., Any],
    load_team_mapping: Callable[[], dict[str, Any]],
    group_vulnerabilities: Callable[..., Any],
    summary_index: Any = None,
    summary_index_cache_revision: Callable[..., Any] | None = None,
    notify_task_update: Callable[[str], None] | None = None,
    run_cpu_bound: Callable[..., Awaitable[Any]] | None = None,
) -> GroupedVulnServiceDeps:
    return GroupedVulnServiceDeps(
        cache_manager=cache_manager,
        logger=logger,
        tasks=tasks,
        bom_analysis_cache_cls=bom_analysis_cache_cls,
        get_version_fetch_concurrency=get_version_fetch_concurrency,
        merge_vulnerability_details=merge_vulnerability_details,
        sort_projects_by_version=sort_projects_by_version,
        load_team_mapping=lambda: load_team_mapping(),
        group_vulnerabilities=group_vulnerabilities,
        summary_index=summary_index,
        summary_index_cache_revision=(
            summary_index_cache_revision or (lambda **_kwargs: None)
        ),
        notify_task_update=notify_task_update or (lambda _task_id: None),
        run_cpu_bound=run_cpu_bound or asyncio.to_thread,
    )


def build_assessment_service_deps(
    *,
    cache_manager: Any,
    logger: Any,
    calculate_aggregated_state: Callable[[str], str],
    process_assessment_details: Callable[..., tuple[str, str]],
) -> AssessmentServiceDeps:
    return AssessmentServiceDeps(
        cache_manager=cache_manager,
        logger=logger,
        calculate_aggregated_state=calculate_aggregated_state,
        process_assessment_details=process_assessment_details,
    )


def build_general_api_route_deps(
    *,
    cache_manager: Any,
    logger: Any,
    tasks: dict[str, Any],
    background_tasks: set[asyncio.Task[Any]],
    grouped_vuln_service_deps: GroupedVulnServiceDeps,
    assessment_service_deps: AssessmentServiceDeps,
    dt_settings_cls: Callable[[], Any],
    get_dt_client_cls: Callable[[], type],
    get_user_role: Callable[[str], str],
    load_rescore_rules: Callable[[], dict[str, Any] | None],
    get_bom_analysis_cache_cls: Callable[[], type],
    default_dependency_chain_limit: int,
    service_unavailable_response: dict[int | str, dict[str, Any]],
    not_found_response: dict[int | str, dict[str, Any]],
    code_evidence_store: Any = None,
    load_team_groups: Callable[[], dict[str, Any]] | None = None,
    get_grouped_vuln_cache_revision: Callable[..., Any] | None = None,
    group_query_executor: Any = None,
    detail_executor: Any = None,
    task_event_hub: Any = None,
    load_team_mapping_document: Callable[[], dict[str, Any]] | None = None,
) -> GeneralApiRouteDeps:
    return GeneralApiRouteDeps(
        cache_manager=cache_manager,
        logger=logger,
        tasks=tasks,
        dt_settings_cls=dt_settings_cls,
        get_dt_client_cls=get_dt_client_cls,
        create_tracked_task=lambda coro: create_tracked_task_impl(
            background_tasks,
            asyncio.create_task,
            coro,
        ),
        process_grouped_vulns_task=lambda task_id, name, cve, client, response_mode="full": (
            process_grouped_vulns_task_impl(
                grouped_vuln_service_deps,
                task_id,
                name,
                cve,
                client,
                response_mode,
            )
        ),
        sort_projects_by_version=sort_projects_by_version,
        load_team_mapping=lambda: load_team_mapping(),
        load_team_groups=load_team_groups or (lambda: {}),
        load_rescore_rules=load_rescore_rules,
        collect_version_snapshots=lambda versions, client, cve, team_mapping, progress_callback=None: (
            collect_grouped_vuln_version_snapshots(
                grouped_vuln_service_deps,
                versions,
                client,
                cve,
                team_mapping,
                progress_callback=progress_callback,
            )
        ),
        group_vulnerabilities=group_vulnerabilities,
        calculate_statistics=calculate_statistics,
        run_group_build=grouped_vuln_service_deps.run_cpu_bound,
        get_user_role=get_user_role,
        fetch_current_assessment_analyses=lambda req, client: (
            fetch_current_assessment_analyses(assessment_service_deps, req, client)
        ),
        collect_assessment_conflicts=lambda req, analyses: collect_assessment_conflicts(
            assessment_service_deps, req, analyses
        ),
        build_assessment_payloads=lambda req, user, role: build_assessment_payloads(
            assessment_service_deps,
            req,
            user,
            role,
        ),
        apply_assessment_payloads=(
            lambda client, payloads, progress_callback=None: apply_assessment_payloads(
                assessment_service_deps,
                client,
                payloads,
                progress_callback=progress_callback,
            )
        ),
        finalize_assessment_results=lambda api_results: finalize_assessment_results(
            assessment_service_deps,
            api_results,
        ),
        get_bom_analysis_cache_cls=get_bom_analysis_cache_cls,
        default_dependency_chain_limit=default_dependency_chain_limit,
        service_unavailable_response=service_unavailable_response,
        not_found_response=not_found_response,
        code_evidence_store=code_evidence_store,
        get_grouped_vuln_cache_revision=(
            get_grouped_vuln_cache_revision or (lambda **_kwargs: None)
        ),
        group_query_executor=group_query_executor,
        detail_executor=detail_executor,
        task_event_hub=task_event_hub,
        load_team_mapping_document=load_team_mapping_document,
    )


def build_frontend_route_deps(
    *,
    frontend_dist_dir: str,
    get_context_path: Callable[[], str],
    get_frontend_url: Callable[[], str],
    get_dev_disable_auth: Callable[[], bool],
    get_default_project_filter: Callable[[], str],
    get_cutoff_preset_days: Callable[[], str],
    get_jira_create_url: Callable[[], str],
    read_text: Callable[[str], str],
) -> FrontendRouteDeps:
    return FrontendRouteDeps(
        frontend_dist_dir=frontend_dist_dir,
        get_context_path=get_context_path,
        get_frontend_url=get_frontend_url,
        get_dev_disable_auth=get_dev_disable_auth,
        get_default_project_filter=get_default_project_filter,
        get_cutoff_preset_days=get_cutoff_preset_days,
        get_jira_create_url=get_jira_create_url,
        read_text=read_text,
    )


def build_app_info_route_deps(
    *,
    version: str,
    build_commit: str,
    cache_manager: Any,
    load_pyproject_metadata: Callable[[], dict[str, Any] | None],
    load_changelog_content: Callable[[], str],
    get_sbom_path: Callable[[str], str | None],
    read_text: Callable[[str], str],
    build_sbom_html: Callable[[str], str],
    backend_sbom_filename: str,
    frontend_sbom_filename: str,
    html_sbom_filename: str,
    media_type_json: str,
    get_performance_status: Callable[[], dict[str, Any]] | None = None,
    get_runtime_status: Callable[[], dict[str, Any]] | None = None,
    load_release_notes: Callable[[], list[dict[str, Any]]] | None = None,
) -> AppInfoRouteDeps:
    return AppInfoRouteDeps(
        version=version,
        build_commit=build_commit,
        load_pyproject_metadata=load_pyproject_metadata,
        get_cache_status=lambda: cache_manager.get_cache_status(),
        load_changelog_content=load_changelog_content,
        get_sbom_path=get_sbom_path,
        read_text=read_text,
        build_sbom_html=build_sbom_html,
        backend_sbom_filename=backend_sbom_filename,
        frontend_sbom_filename=frontend_sbom_filename,
        html_sbom_filename=html_sbom_filename,
        media_type_json=media_type_json,
        get_performance_status=get_performance_status or (lambda: {}),
        get_runtime_status=get_runtime_status or (lambda: {}),
        load_release_notes=load_release_notes or (lambda: []),
    )


def build_settings_route_deps(
    *,
    is_sysadmin: Callable[[str], bool],
    load_team_mapping: Callable[[], dict[str, Any]],
    load_team_groups: Callable[[], dict[str, Any]],
    load_user_roles: Callable[[], dict[str, Any] | None],
    load_rescore_rules: Callable[[], dict[str, Any] | None],
    get_team_mapping_path: Callable[[], str],
    get_team_groups_path: Callable[[], str],
    get_user_roles_path: Callable[[], str],
    get_rescore_rules_path: Callable[[], str],
    write_settings_file: Callable[..., str],
    connected_users: Callable[[], list[str]] = list,
    mapping_report: Callable[..., Any] | None = None,
    load_team_mapping_document: Callable[[], dict[str, Any]] | None = None,
    mapping_tree: Callable[..., Any] | None = None,
    mapping_preview: Callable[..., Any] | None = None,
) -> SettingsRouteDeps:
    return SettingsRouteDeps(
        is_sysadmin=is_sysadmin,
        load_team_mapping=load_team_mapping,
        load_team_groups=load_team_groups,
        load_user_roles=load_user_roles,
        load_rescore_rules=load_rescore_rules,
        get_team_mapping_path=get_team_mapping_path,
        get_team_groups_path=get_team_groups_path,
        get_user_roles_path=get_user_roles_path,
        get_rescore_rules_path=get_rescore_rules_path,
        write_settings_file=write_settings_file,
        connected_users=connected_users,
        mapping_report=mapping_report,
        load_team_mapping_document=load_team_mapping_document,
        mapping_tree=mapping_tree,
        mapping_preview=mapping_preview,
    )


def build_project_archive_service_deps(
    *,
    cache_manager: Any,
    logger: Any,
    sort_projects_by_version: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
    version: str,
    build_commit: str,
    archive_path_provider: Callable[[], str],
    code_evidence_store: Any = None,
) -> ProjectArchiveServiceDeps:
    return ProjectArchiveServiceDeps(
        cache_manager=cache_manager,
        logger=logger,
        sort_projects_by_version=sort_projects_by_version,
        version=version,
        build_commit=build_commit,
        archive_path_provider=archive_path_provider,
        code_evidence_store=code_evidence_store,
    )


def build_project_archive_route_deps(
    *,
    archive_tasks: dict[str, dict[str, Any]],
    service_deps: ProjectArchiveServiceDeps,
    logger: Any,
    background_tasks: set[asyncio.Task[Any]],
    get_user_role: Callable[[str], str],
    dt_settings_cls: Callable[[], Any],
    get_dt_client_cls: Callable[[], type],
    archive_path_provider: Callable[[], str],
) -> ProjectArchiveRouteDeps:
    return ProjectArchiveRouteDeps(
        archive_tasks=archive_tasks,
        service_deps=service_deps,
        logger=logger,
        get_user_role=get_user_role,
        dt_settings_cls=dt_settings_cls,
        get_dt_client_cls=get_dt_client_cls,
        create_tracked_task=lambda coro: create_tracked_task_impl(
            background_tasks,
            asyncio.create_task,
            coro,
        ),
        archive_path_provider=archive_path_provider,
    )


def build_startup_service_deps(
    *,
    logger: Any,
    version: str,
    build_commit: str,
    initialize_cache_manager: Callable[[], Any],
    run_background_sync_loop: Callable[[], Any],
    runtime_details_provider: Callable[[], dict[str, dict[str, Any]]] = (
        build_startup_runtime_details
    ),
) -> StartupServiceDeps:
    return StartupServiceDeps(
        logger=logger,
        version=version,
        build_commit=build_commit,
        runtime_details_provider=runtime_details_provider,
        initialize_cache_manager=initialize_cache_manager,
        run_background_sync_loop=run_background_sync_loop,
        create_task=asyncio.create_task,
    )
