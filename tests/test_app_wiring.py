from mosa.app_wiring import build_general_api_route_deps
from mosa.assessment_services import AssessmentServiceDeps
from mosa.dt_client import DTClient, DTSettings
from mosa.grouped_vuln_services import GroupedVulnServiceDeps
from mosa.logic import BOMAnalysisCache


def test_build_general_api_route_deps_preserves_provider_contracts():
    grouped_vuln_service_deps = GroupedVulnServiceDeps(
        cache_manager=object(),
        logger=object(),
        tasks={},
        bom_analysis_cache_cls=BOMAnalysisCache,
        get_version_fetch_concurrency=lambda: 1,
        merge_vulnerability_details=lambda _findings, _full_vulns: {},
        sort_projects_by_version=lambda versions: versions,
        load_team_mapping=lambda: {},
        group_vulnerabilities=lambda *args, **kwargs: [],
    )
    assessment_service_deps = AssessmentServiceDeps(
        cache_manager=object(),
        logger=object(),
        calculate_aggregated_state=lambda state: state,
        process_assessment_details=lambda *args, **kwargs: ("", ""),
    )
    deps = build_general_api_route_deps(
        cache_manager=object(),
        logger=object(),
        tasks={},
        background_tasks=set(),
        grouped_vuln_service_deps=grouped_vuln_service_deps,
        assessment_service_deps=assessment_service_deps,
        dt_settings_cls=DTSettings,
        get_dt_client_cls=lambda: DTClient,
        get_user_role=lambda _user: "ANALYST",
        load_rescore_rules=lambda: {"metric_rules": {}, "transitions": []},
        get_bom_analysis_cache_cls=lambda: BOMAnalysisCache,
        default_dependency_chain_limit=100,
        service_unavailable_response={},
        not_found_response={},
    )

    assert isinstance(deps.dt_settings_cls(), DTSettings)
    assert deps.get_dt_client_cls() is DTClient
    assert deps.get_bom_analysis_cache_cls() is BOMAnalysisCache
