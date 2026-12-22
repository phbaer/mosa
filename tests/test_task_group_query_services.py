import threading
import time
from array import array
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from urllib.parse import parse_qs, urlencode

import pytest

from mosa import general_api_routes
from mosa import task_group_query_services as query_services
from mosa.general_api_routes import _query_task_group_window, _task_for_user
from mosa.saved_view_services import SavedViewError, canonical_query
from mosa.ssvc_enrichment_services import SOURCES, SsvcEnrichmentService


def _group(index: int) -> dict:
    return {
        "id": f"CVE-2026-{index:04d}",
        "title": f"Concurrent finding {index}",
        "aliases": [],
        "tags": [],
        "assignees": [],
        "list_metadata": {
            "lifecycle": "OPEN",
            "is_open": True,
            "is_pending": False,
            "technical_state": "NOT_SET",
            "component_names": [f"library-{index}"],
            "versions": ["1.0.0"],
            "dependency_relationship": "DIRECT",
            "cvss_version_mismatch": False,
        },
        "affected_versions": [],
    }


def test_visible_lifecycle_categories_partition_results_and_include_legacy():
    states = ["OPEN", "INCOMPLETE", "INCONSISTENT", "NEEDS_APPROVAL", "ASSESSED", "ASSESSED_LEGACY"]
    groups = []
    for number, state in enumerate(states):
        group = _group(number)
        group["list_metadata"].update({
            "lifecycle": state,
            "is_pending": state in {"INCOMPLETE", "INCONSISTENT", "NEEDS_APPROVAL"},
            "is_approval_ready": state == "NEEDS_APPROVAL",
        })
        groups.append(group)
    index = query_services.build_task_group_query_index(groups)
    categories = ["OPEN", "INCOMPLETE", "INCONSISTENT", "READY_FOR_APPROVAL", "ASSESSED"]
    all_counts = _query(index)["counts"]["all"]["lifecycle"]
    assert sum(all_counts[category] for category in categories) == len(groups)
    seen = []
    for category in categories:
        result = _query(index, lifecycle=[category])
        assert result["filtered"] == all_counts[category]
        seen.extend(item["id"] for item in result["items"])
    assert len(seen) == len(set(seen)) == len(groups)
    assert all_counts["ASSESSED"] == 2


def _query(index: dict, **overrides) -> dict:
    options = {
        "q": "finding",
        "lifecycle": [],
        "inconsistency_reason": [],
        "analysis": [],
        "tag": "",
        "team": "",
        "vuln_id": "",
        "component": "",
        "assignee": "",
        "dependency": [],
        "versions": [],
        "cvss_mismatch": False,
        "attributed_before_days": None,
        "attribution_mode": "older",
        "sort_by": "id",
        "sort_order": "asc",
        "offset": 0,
        "limit": 25,
    }
    options.update(overrides)
    return query_services.query_task_groups(index, **options)


def test_id_alternatives_match_ids_or_aliases_with_other_filters():
    groups = [_group(i) for i in range(3)]
    groups[1]["aliases"] = ["GHSA-second"]
    index = query_services.build_task_group_query_index(groups)
    ids = "CVE-2026-0000 ghsa-second"
    result = _query(index, vuln_id=ids)
    assert [item["id"] for item in result["items"]] == [group["id"] for group in groups[:2]]
    assert result["counts"]["filtered"]["total"] == 2
    assert _query(index, vuln_id=ids, component="library-1")["filtered"] == 1


def test_repeated_search_values_are_alternatives_and_preserve_phrases():
    groups = [_group(i) for i in range(3)]
    groups[0]["assignees"] = ["Alice Smith"]
    groups[1]["assignees"] = ["Bob"]
    groups[2]["assignees"] = ["Alice Jones"]
    index = query_services.build_task_group_query_index(groups)
    result = _query(index, q="absent finding", component="library-0 library-2",
                    assignee='"alice smith" bob')
    assert [item["id"] for item in result["items"]] == [groups[0]["id"]]


def test_analysis_sort_keeps_unassessed_work_ahead_and_false_positive_last():
    expected = ["EXPLOITABLE", "IN_TRIAGE", "NOT_SET", "RESOLVED", "NOT_AFFECTED", "FALSE_POSITIVE"]
    groups = []
    for number, state in enumerate(reversed(expected)):
        group = _group(number)
        group["list_metadata"]["technical_state"] = state
        groups.append(group)
    index = query_services.build_task_group_query_index(groups)
    for order, states in (("asc", expected), ("desc", list(reversed(expected)))):
        result = _query(index, sort_by="analysis", sort_order=order)
        assert [item["list_metadata"]["technical_state"] for item in result["items"]] == states


def test_changes_requested_filter_has_independent_counts_and_cache_keys():
    groups = [_group(i) for i in range(3)]
    groups[0]["list_metadata"]["changes_requested_teams"] = ["Team A"]
    groups[1]["list_metadata"].update({"is_pending": True, "lifecycle": "NEEDS_APPROVAL"})
    index = query_services.build_task_group_query_index(groups)
    assert _query(index)["filtered"] == 3
    result = _query(index, changes_requested=True)
    assert [item["id"] for item in result["items"]] == [groups[0]["id"]]
    assert result["counts"]["facets"]["changes_requested"] == 1
    assert _query(index, awaiting_review=True)["items"][0]["id"] == groups[1]["id"]
    assert _query(index, changes_requested=True, awaiting_review=True)["filtered"] == 0
    assert _query(index, changes_requested=True, q="not-found")["counts"]["facets"]["changes_requested"] == 0
    assert _query(index, changes_requested=False)["filtered"] == 3
    bulk = general_api_routes._filter_bulk_workflow_groups(
        index, general_api_routes.BulkWorkflowFilters(changes_requested=True)
    )
    assert [group["id"] for group in bulk] == [groups[0]["id"]]


def test_mcp_assessments_filter_has_independent_counts_and_cache_keys():
    groups = [_group(i) for i in range(3)]
    groups[0]["list_metadata"]["mcp_assessment_teams"] = ["Team A"]
    groups[1]["list_metadata"].update({"is_pending": True, "lifecycle": "NEEDS_APPROVAL"})
    index = query_services.build_task_group_query_index(groups)
    assert _query(index)["filtered"] == 3
    result = _query(index, mcp_assessments=True)
    assert [item["id"] for item in result["items"]] == [groups[0]["id"]]
    assert result["counts"]["facets"]["mcp_assessments"] == 1
    assert _query(index, awaiting_review=True)["items"][0]["id"] == groups[1]["id"]
    assert _query(index, mcp_assessments=True, awaiting_review=True)["filtered"] == 0
    assert _query(index, mcp_assessments=True, q="not-found")["counts"]["facets"]["mcp_assessments"] == 0
    assert _query(index, mcp_assessments=False)["filtered"] == 3
    bulk = general_api_routes._filter_bulk_workflow_groups(
        index, general_api_routes.BulkWorkflowFilters(mcp_assessments=True)
    )
    assert [group["id"] for group in bulk] == [groups[0]["id"]]


def test_non_compliant_filter_matches_team_and_global_flags_across_lifecycles():
    groups = [_group(i) for i in range(3)]
    for group, lifecycle, team in zip(groups, ["OPEN", "INCOMPLETE"], ["Core", "General"]):
        group["list_metadata"]["lifecycle"] = lifecycle
        group["non_compliant_assessment_teams"] = [team]
    index = query_services.build_task_group_query_index(groups)
    result = _query(index, non_compliant=True)
    assert {item["id"] for item in result["items"]} == {group["id"] for group in groups[:2]}
    assert result["counts"]["facets"]["non_compliant"] == 2
    assert _query(index, non_compliant=True, lifecycle=["OPEN"])["filtered"] == 1
    assert _query(index)["filtered"] == 3


def test_component_sort_uses_first_name_across_pages():
    groups = [_group(i) for i in range(3)]
    for group, names in zip(groups, [["zlib", "Alpha"], ["beta"], ["ALPHA"]]):
        group["list_metadata"]["component_names"] = names
    index = query_services.build_task_group_query_index(groups)
    for order, expected in [("asc", [0, 2, 1]), ("desc", [1, 2, 0])]:
        for offset, position in enumerate(expected):
            page = _query(index, sort_by="component", sort_order=order, offset=offset, limit=1)
            assert [row["id"] for row in page["items"]] == [groups[position]["id"]]


def test_card_flag_union_combines_with_status_and_excludes_own_filter_from_facets():
    groups = [_group(i) for i in range(3)]
    groups[0]["non_compliant_assessment_teams"] = ["Core"]
    groups[1]["list_metadata"].update(lifecycle="INCOMPLETE", changes_requested_teams=["Infra"])
    groups[2]["list_metadata"].update(lifecycle="OPEN", technical_state="NOT_SET", mcp_assessment_teams=["Core"])
    index = query_services.build_task_group_query_index(groups)
    result = _query(index, flags=["NON_COMPLIANT", "CHANGES_REQUESTED"])
    assert {row["id"] for row in result["items"]} == {group["id"] for group in groups[:2]}
    assert result["counts"]["facets"]["flags"]["MCP_ASSESSMENTS"] == 1
    assert _query(index, flags=["MCP_ASSESSMENTS"])["filtered"] == 1
    assert _query(index, flags=["MCP_ASSESSMENTS", "NON_COMPLIANT"])["filtered"] == 2
    assert _query(index, flags=["CHANGES_REQUESTED"], lifecycle=["OPEN"])["filtered"] == 0


def test_identical_concurrent_queries_share_one_computation(monkeypatch):
    groups = [_group(index) for index in range(100)]
    query_index = query_services.build_task_group_query_index(groups)
    original_matcher = query_services._matches_task_group_fields
    call_count = 0
    count_lock = threading.Lock()
    query_threads: set[int] = set()
    start = threading.Barrier(2, timeout=5)

    def counting_matcher(*args, **kwargs):
        nonlocal call_count
        # The matcher is patched module-wide. Worker threads left over from
        # earlier tests in the same process may still run queries of their
        # own; only the two queries issued here are counted.
        if threading.get_ident() not in query_threads:
            return original_matcher(*args, **kwargs)
        with count_lock:
            call_count += 1
            first_call = call_count == 1
        if first_call:
            time.sleep(0.05)
        return original_matcher(*args, **kwargs)

    def tracked_query(index):
        query_threads.add(threading.get_ident())
        start.wait()
        return _query(index)

    monkeypatch.setattr(
        query_services,
        "_matches_task_group_fields",
        counting_matcher,
    )

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(tracked_query, query_index)
        second = executor.submit(tracked_query, query_index)
        first_result = first.result()
        second_result = second.result()

    assert call_count == len(groups)
    assert first_result == second_result


def test_save_during_index_rebuild_cannot_publish_stale_rows(monkeypatch):
    task = {"result": [_group(0)]}
    entered = threading.Event()
    release = threading.Event()
    build = query_services.build_task_group_query_index

    def slow_build(*args, **kwargs):
        entered.set()
        assert release.wait(5)
        return build(*args, **kwargs)

    monkeypatch.setattr(query_services, "build_task_group_query_index", slow_build)
    get = query_services.get_or_build_task_group_query_index
    with ThreadPoolExecutor(max_workers=1) as pool:
        reader = pool.submit(get, task)
        assert entered.wait(5)
        with query_services.TASK_SNAPSHOT_REFRESH_LOCK:
            task["result"][0] = _group(1)
            query_services.invalidate_patched_index(task)
        assert get(task, cache_only=True) is None
        release.set()
        assert reader.result()["rows"][0]["group"]["id"] == _group(0)["id"]
    assert get(task, cache_only=True) is None
    assert get(task)["rows"][0]["group"]["id"] == _group(1)["id"]


def test_evidence_filters_counts_bulk_and_cache_invalidation(tmp_path, monkeypatch):
    now = [1_800_000_000.0]
    service = SsvcEnrichmentService(str(tmp_path / "sources.sqlite3"), clock=lambda: now[0])
    monkeypatch.setattr(query_services, "get_ssvc_enrichment_service", lambda: service)
    groups = [_group(i) for i in range(4)]
    groups[0].update(id="GHSA-alias", aliases=["CVE-2026-1000", "CVE-2026-1000"])
    index = query_services.build_task_group_query_index(groups)
    empty = _query(index, evidence=["KEV"])
    assert empty["filtered"] == 0
    assert empty["counts"]["all"]["flags"].get("KEV", 0) == 0
    service._cache("kev", {"checked": now[0], "data": {"CVE-2026-1000": {"value": "A"}}})
    service._cache(groups[1]["id"], {"checked": now[0], "data": {"value": "N"}})
    service._cache(groups[2]["id"], {"checked": now[0], "data": None})
    result = _query(index, evidence=["kev", "CISA_SSVC"], limit=1)
    assert result["filtered"] == 2
    assert result["counts"]["all"]["flags"]["KEV"] == 1
    assert result["items"][0]["id"] == groups[1]["id"]
    assert result["items"][0]["evidence_sources"] == ["CISA_SSVC"]
    assert result["counts"]["all"]["evidence"] == {
        "KEV": 1, "CISA_SSVC": 1, "NOT_CHECKED": 2, "NO_DATA": 1,
        "STALE": 0, "UNAVAILABLE": 0, "NO_CVE": 0,
    }
    assert result["counts"]["filtered"]["evidence"]["NO_DATA"] == 0
    assert _query(index, evidence=["KEV"], ssvc=["UNASSESSED"])["filtered"] == 1
    assert _query(index, evidence=["KEV"], ssvc=["IMMEDIATE"])["filtered"] == 0
    assert _query(index, evidence=["KEV", "CISA_SSVC"], offset=1)["items"][0]["id"] == groups[0]["id"]
    assert "evidence_sources" not in groups[0]
    bulk = general_api_routes._filter_bulk_workflow_groups(
        index, general_api_routes.BulkWorkflowFilters(evidence=["KEV", "CISA_SSVC"])
    )
    assert {item["id"] for item in bulk} == {groups[0]["id"], groups[1]["id"]}
    now[0] += SOURCES["kev"]["ttl_seconds"]
    assert _query(index, evidence=["NO_DATA"])["filtered"] == 0
    assert _query(index, evidence=["KEV"])["items"][0]["evidence_sources"] == ["KEV", "NOT_CHECKED", "STALE"]
    service._cache(groups[3]["id"], {"checked": now[0], "data": {"value": "P"}})
    assert _query(index, evidence=["CISA_SSVC"])["filtered"] == 2


def test_original_severity_and_ssvc_facets_filter_before_pagination_and_cache():
    groups = [
        {**_group(1), "cvss_score": 9.8, "severity": "LOW", "rescored_cvss": 1, "ssvc_summary": {"status": "IMMEDIATE"}},
        {**_group(2), "original_severity": "HIGH", "ssvc_summary": {"status": "SCHEDULED"}},
        {**_group(3), "cvss_score": 0},
    ]
    index = query_services.build_task_group_query_index(groups)
    first = _query(index, original_severity=["critical", "HIGH"], ssvc=["IMMEDIATE"], limit=1)
    assert [group["id"] for group in first["items"]] == [groups[0]["id"]]
    assert first["filtered"] == 1
    assert first["counts"]["all"]["original_severity"]["INFO"] == 1
    assert first["counts"]["filtered"]["ssvc"]["IMMEDIATE"] == 1
    assert first["counts"]["filtered"]["original_severity"]["CRITICAL"] == 1
    second = _query(index, original_severity=["INFO"], ssvc=["UNASSESSED"])
    assert [group["id"] for group in second["items"]] == [groups[2]["id"]]
    assert _query(index, original_severity=["LOW"])["filtered"] == 0
    assert _query(index)["total"] == 3


def test_unfiltered_queries_reuse_the_same_sort_order(monkeypatch):
    groups = [_group(index) for index in range(100)]
    query_index = query_services.build_task_group_query_index(groups)
    original_sort_key = query_services._task_group_sort_key
    call_count = 0
    count_lock = threading.Lock()

    def counting_sort_key(row, sort_by, exploitation=None):
        nonlocal call_count
        with count_lock:
            call_count += 1
            first_call = call_count == 1
        if first_call:
            time.sleep(0.05)
        return original_sort_key(row, sort_by, exploitation)

    monkeypatch.setattr(
        query_services,
        "_task_group_sort_key",
        counting_sort_key,
    )

    with ThreadPoolExecutor(max_workers=2) as executor:
        first_request = executor.submit(
            _query,
            query_index,
            q="",
            dynamic_context_key="one",
        )
        second_request = executor.submit(
            _query,
            query_index,
            q="",
            dynamic_context_key="two",
        )
        first = first_request.result()
        second = second_request.result()

    assert call_count == len(groups)
    assert [item["id"] for item in first["items"]] == [
        item["id"] for item in second["items"]
    ]


def test_countless_page_reuses_full_query_cache_entry():
    query_index = query_services.build_task_group_query_index(
        [_group(index) for index in range(3)]
    )

    first = _query(query_index, offset=0, limit=1)
    second = _query(
        query_index,
        offset=1,
        limit=1,
        include_counts=False,
    )

    assert "counts" in first
    assert "counts" not in second
    assert len(query_index["query_cache"]) == 1


def test_full_query_upgrades_countless_cached_filter(monkeypatch):
    query_index = query_services.build_task_group_query_index(
        [_group(index) for index in range(3)]
    )
    original_matcher = query_services._matches_task_group_fields
    call_count = 0

    def counting_matcher(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        return original_matcher(*args, **kwargs)

    monkeypatch.setattr(
        query_services,
        "_matches_task_group_fields",
        counting_matcher,
    )

    assert _query(query_index, cache_only=True) is None
    assert not query_index.get("_query_inflight")
    countless = _query(query_index, include_counts=False)
    assert _query(query_index, cache_only=True) is None
    assert _query(query_index, cache_only=True, include_counts=False) == countless
    counted = _query(query_index, include_counts=True)
    assert _query(query_index, cache_only=True) == counted
    assert _query(query_index, cache_only=True, dynamic_context_key="changed") is None

    assert "counts" not in countless
    assert counted["counts"]["filtered"]["total"] == 3
    assert call_count == 3
    assert len(query_index["query_cache"]) == 1


def test_exact_team_filter_only_evaluates_indexed_candidates(monkeypatch):
    groups = [_group(index) for index in range(100)]
    for index, group in enumerate(groups):
        group["tags"] = ["Platform"] if index % 10 == 0 else ["Runtime"]
    query_index = query_services.build_task_group_query_index(groups)
    original_matcher = query_services._matches_task_group_fields
    call_count = 0

    def counting_matcher(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        return original_matcher(*args, **kwargs)

    monkeypatch.setattr(
        query_services,
        "_matches_task_group_fields",
        counting_matcher,
    )

    result = _query(query_index, q="", team="platform")

    assert result["filtered"] == 10
    assert all(item["tags"] == ["Platform"] for item in result["items"])
    assert call_count == 10




def test_query_cache_uses_packed_indices_and_entry_budget(monkeypatch):
    monkeypatch.setenv("MOSA_GROUP_QUERY_CACHE_ENTRIES", "2")
    monkeypatch.setenv("MOSA_GROUP_QUERY_CACHE_BYTES", "1000000")
    query_index = query_services.build_task_group_query_index(
        [_group(index) for index in range(10)]
    )

    _query(query_index, q="library-0")
    _query(query_index, q="library-1")
    _query(query_index, q="library-0")
    _query(query_index, q="library-2")

    assert len(query_index["query_cache"]) == 2
    assert {key[0] for key in query_index["query_cache"]} == {
        "library-0",
        "library-2",
    }
    assert all(
        isinstance(entry["indices"], array)
        for entry in query_index["query_cache"].values()
    )


def test_query_cache_evicts_old_entries_over_byte_budget(monkeypatch):
    monkeypatch.setenv("MOSA_GROUP_QUERY_CACHE_ENTRIES", "32")
    monkeypatch.setenv("MOSA_GROUP_QUERY_CACHE_BYTES", "1")
    query_index = query_services.build_task_group_query_index(
        [_group(index) for index in range(10)]
    )

    _query(query_index, q="library-1")
    _query(query_index, q="library-2")

    assert len(query_index["query_cache"]) == 1




def test_team_alias_counts_are_grouped_without_duplicate_vulnerabilities():
    canonical_and_alias = _group(1)
    canonical_and_alias["tags"] = ["Platform Security", "Platform"]
    alias_only_assessed = _group(2)
    alias_only_assessed["tags"] = ["Platform"]
    alias_only_assessed["list_metadata"]["is_open"] = False
    alias_only_assessed["list_metadata"]["assessed_teams"] = ["Platform Security"]
    other_team = _group(3)
    other_team["tags"] = ["Runtime"]
    query_index = query_services.build_task_group_query_index(
        [canonical_and_alias, alias_only_assessed, other_team]
    )

    response = _query(
        query_index,
        q="",
        team_aliases={
            "platform security": "Platform Security",
            "platform": "Platform Security",
            "runtime": "Runtime",
        },
    )

    assert response["counts"]["all"]["team_tags"] == {
        "Platform Security": {"open": 1, "assessed": 0},
        "Platform": {"open": 1, "assessed": 1},
        "Runtime": {"open": 1, "assessed": 0},
    }
    assert response["counts"]["all"]["canonical_team_tags"] == {
        "Platform Security": {"open": 1, "assessed": 1},
        "Runtime": {"open": 1, "assessed": 0},
    }


def test_team_group_counts_include_subteams_without_duplicate_vulnerabilities():
    parent_and_subteam = _group(1)
    parent_and_subteam["tags"] = ["Core-MUC", "Third Party Legacy"]
    subteam_assessed = _group(2)
    subteam_assessed["tags"] = ["3rd Party"]
    subteam_assessed["list_metadata"]["is_open"] = False
    subteam_assessed["list_metadata"]["assessed_teams"] = ["Third Party Legacy"]
    runtime = _group(3)
    runtime["tags"] = ["Runtime"]
    query_index = query_services.build_task_group_query_index(
        [parent_and_subteam, subteam_assessed, runtime]
    )

    response = _query(
        query_index,
        q="",
        team_aliases={
            "core-muc": "Core-MUC",
            "3rd party": "3rd Party",
            "third party legacy": "3rd Party",
            "runtime": "Runtime",
        },
        team_groups={
            "Core-MUC": ["Core-MUC", "3rd Party"],
            "Product Engineering": ["Core-MUC", "3rd Party", "Runtime"],
        },
        team_group_structure={
            "Core-MUC": {
                "teams": ["Core-MUC", "3rd Party"],
                "groups": [],
            },
            "Product Engineering": {
                "teams": ["Runtime"],
                "groups": ["Core-MUC"],
            },
        },
    )

    assert response["counts"]["all"]["team_groups"] == {
        "Core-MUC": {"open": 1, "assessed": 1},
        "Product Engineering": {"open": 2, "assessed": 1},
    }
    assert response["counts"]["all"]["team_group_structure"] == {
        "Core-MUC": {
            "teams": ["Core-MUC", "3rd Party"],
            "groups": [],
        },
        "Product Engineering": {
            "teams": ["Runtime"],
            "groups": ["Core-MUC"],
        },
    }
    assert response["counts"]["all"]["canonical_team_tags"] == {
        "Core-MUC": {"open": 1, "assessed": 0},
        "3rd Party": {"open": 1, "assessed": 1},
        "Runtime": {"open": 1, "assessed": 0},
    }


def test_filtered_team_statistics_use_coverage_and_reviewer_closure_across_all_pages():
    partial, complete, approved, unrelated = [_group(i) for i in range(4)]
    for group in [partial, complete]:
        group["title"] = "Chosen finding"
        group["tags"] = ["Security", "Sec", "Platform"]
        group["list_metadata"].update(is_open=True, is_pending=True)
    partial["list_metadata"].update(lifecycle="INCOMPLETE", assessed_teams=["Sec"])
    complete["list_metadata"].update(
        lifecycle="NEEDS_APPROVAL", is_approval_ready=True,
        assessed_teams=["Security", "Platform"],
    )
    approved["title"] = "Chosen finding"
    approved["tags"] = ["Platform"]
    approved["list_metadata"].update(lifecycle="ASSESSED", is_open=False, assessed_teams=[])
    unrelated["tags"] = ["Runtime"]
    index = query_services.build_task_group_query_index([partial, complete, approved, unrelated])
    options = dict(q="chosen", limit=1, team_aliases={"sec": "Security"},
                   team_groups={"Security only": ["Security"], "Engineering": ["Security", "Platform"]})

    result = _query(index, **options)
    assert result["filtered"] == 3
    assert len(result["items"]) == 1
    assert result["counts"]["filtered"]["canonical_team_tags"] == {
        "Security": {"open": 0, "assessed": 2},
        "Platform": {"open": 1, "assessed": 2},
    }
    assert result["counts"]["filtered"]["team_groups"] == {
        "Security only": {"open": 0, "assessed": 2},
        "Engineering": {"open": 1, "assessed": 2},
    }
    pending = _query(index, **options, lifecycle=["READY_FOR_APPROVAL"])
    assert pending["counts"]["filtered"]["team_groups"]["Engineering"] == {"open": 0, "assessed": 1}
    missing = _query(index, **options, team="Platform", team_assessment="MISSING")
    # One rule for the filter and the statistics (ADR 0014): the closed
    # finding counts as assessed for Platform, so it is not missing.
    assert missing["filtered"] == 1
    assert missing["counts"]["filtered"]["canonical_team_tags"]["Platform"] == {"open": 1, "assessed": 0}


def test_team_and_version_filters_require_ownership_in_the_same_release():
    from mosa.grouped_vuln_services import summarize_grouped_vulnerabilities

    groups = [_group(i) for i in range(4)]
    for group, first_tags in zip(groups, [["Platform"], ["SEC"], ["Security", "Platform"], []]):
        group["tags"] = ["Security", "Platform"]
        group["affected_versions"] = [
            {"project_version": "1.0", "components": [{"component_name": "lib", "tags": first_tags}]},
            {"project_version": "2.0", "components": [{"component_name": "lib", "tags": ["Security"]}]},
        ]
    groups = summarize_grouped_vulnerabilities(groups, {"lib": ["Security", "Sec"]})
    index = query_services.build_task_group_query_index(groups)
    aliases = {"sec": "Security"}
    result = _query(index, q="", teams=["Security"], versions=["1.0"], team_aliases=aliases, limit=1)
    assert result["filtered"] == 2
    assert result["counts"]["filtered"]["total"] == 2
    assert result["items"][0]["id"] == groups[1]["id"]
    next_page = _query(index, q="", teams=["Security"], versions=["1.0"], team_aliases=aliases,
                       cursor=result["next_cursor"], limit=1)
    assert next_page["items"][0]["id"] == groups[2]["id"]
    assert _query(index, q="", teams=["Security"], versions=["1.0", "2.0"], team_aliases=aliases)["filtered"] == 4
    assert _query(index, q="", teams=["Security", "Platform"], versions=["1.0"], team_aliases=aliases)["filtered"] == 3
    bulk = general_api_routes._filter_bulk_workflow_groups(
        index, general_api_routes.BulkWorkflowFilters(teams=["Security"], versions=["1.0"]),
        team_aliases=aliases,
    )
    assert [group["id"] for group in bulk] == [groups[1]["id"], groups[2]["id"]]
    range_result = _query(
        index, q="", teams=["Security"], version_ranges=[">=1.0 <2.0"], team_aliases=aliases,
    )
    assert [group["id"] for group in range_result["items"]] == [groups[1]["id"], groups[2]["id"]]
    assert range_result["counts"]["filtered"] == result["counts"]["filtered"]


def test_version_ranges_union_exact_versions_and_keep_empty_scope():
    labels = ["5.9.9", "6.15.5", "6.15.6", "6.15.10", "7.0.0", "7.1.0", "7.1.1", "nightly"]
    groups = [_group(i) for i in range(len(labels))]
    for group, label in zip(groups, labels):
        group["list_metadata"]["versions"] = [label]
    index = query_services.build_task_group_query_index(groups)
    ranges = [">=6.0.0 <=6.15.6", ">7.0.0 <7.1.1"]
    exact = ["NIGHTLY"]
    expected = [groups[i]["id"] for i in [1, 2, 5, 7]]
    result = _query(index, version_ranges=ranges, versions=exact)
    assert [group["id"] for group in result["items"]] == expected
    bulk = general_api_routes._filter_bulk_workflow_groups(
        index, general_api_routes.BulkWorkflowFilters(versions=exact, version_ranges=ranges),
    )
    assert [group["id"] for group in bulk] == expected
    assert _query(index, version_ranges=[">9.0.0"])["counts"]["filtered"]["total"] == 0
    assert _query(index)["filtered"] == len(groups)
    assert _query(index, versions=["6.15.6"])["filtered"] == 1
    upper_bounds = _query(index, version_ranges=["<=6.15.6 <=7.1.0"])
    assert [group["id"] for group in upper_bounds["items"]] == [groups[i]["id"] for i in [0, 1, 2]]
    lower_bounds = _query(index, version_ranges=[">=7.1.0 >=7.0.0"])
    assert [group["id"] for group in lower_bounds["items"]] == [groups[i]["id"] for i in [5, 6]]
    query = urlencode({"versions": "NIGHTLY", "version_ranges": ranges}, doseq=True)
    assert parse_qs(canonical_query(query)) == {"versions": ["NIGHTLY"], "version_ranges": sorted(ranges)}
    with pytest.raises(SavedViewError, match="range is empty"):
        canonical_query(urlencode({"version_ranges": ">=6.15.6 <6.15.6"}))


def test_group_window_query_enforces_task_ownership_and_returns_local_items():
    groups = [_group(1)]
    groups[0]["tags"] = ["Core-MUC"]
    task = {
        "_owner": "alice",
        "status": "completed",
        "result_mode": "summary",
        "result": groups,
    }
    deps = SimpleNamespace(
        tasks={"task-1": task},
        code_analysis_result_store=None,
        logger=SimpleNamespace(warning=lambda *_args, **_kwargs: None),
        load_team_mapping=lambda: {
            "core-component": "Core-MUC",
            "vendor-component": "3rd Party",
        },
        load_team_groups=lambda: {
            "Core-MUC": {
                "teams": ["Core-MUC", "3rd Party"],
                "groups": [],
            },
        },
    )

    assert _task_for_user(deps, "task-1", "alice") is task
    assert _task_for_user(deps, "task-1", "bob") is None

    response = _query_task_group_window(
        deps,
        task,
        {
            "q": "",
            "lifecycle": [],
            "inconsistency_reason": [],
            "analysis": [],
            "tag": "",
            "team": "",
            "vuln_id": "",
            "component": "",
            "assignee": "",
            "dependency": [],
            "versions": [],
            "cvss_mismatch": False,
            "attributed_before_days": None,
            "attribution_mode": "older",
            "sort_by": "id",
            "sort_order": "asc",
            "offset": 0,
            "limit": 25,
            "cursor": "",
        },
    )

    assert response["items"][0] is not groups[0]
    assert response["counts"]["filtered"]["team_groups"]["Core-MUC"] == {
        "open": 1,
        "assessed": 0,
    }
    assert response["counts"]["filtered"]["team_group_structure"] == {
        "Core-MUC": {
            "teams": ["Core-MUC", "3rd Party"],
            "groups": [],
        },
    }
    response["items"][0]["title"] = "request-local change"
    assert groups[0]["title"] == "Concurrent finding 1"


def test_incomplete_is_global_with_any_team_coverage_and_counts_are_stable():
    groups = [_group(i) for i in range(3)]
    for group, assessed in zip(groups, [["Team A"], ["Team B"], ["Team A", "Team B"]]):
        group["tags"] = ["Team A", "Team B", "Alias A"]
        group["list_metadata"].update(lifecycle="INCOMPLETE", assessed_teams=assessed)
    index = query_services.build_task_group_query_index(groups)
    for scope in [{"team": "Team A"}, {"tag": "Alias"}, {"tag": "Team A"}, {"q": "Team A"}]:
        def query(coverage, scope=scope):
            return _query(index, lifecycle=["INCOMPLETE"], team_assessment=coverage,
                          team_aliases={"alias a": "Team A"}, **scope)
        initial = query("ANY")
        assert initial["filtered"] == 3
        assert initial["counts"]["all"]["lifecycle"]["INCOMPLETE"] == 3
        assert initial["counts"]["filtered"]["lifecycle"]["INCOMPLETE"] == 3
        assert query("MISSING")["filtered"] == (1 if "team" in scope else 3)
        assert query("DOCUMENTED")["filtered"] == (2 if "team" in scope else 3)
        assert query("ANY") == initial
    bulk = general_api_routes._filter_bulk_workflow_groups(
        index, general_api_routes.BulkWorkflowFilters(team="Team A", lifecycle=["INCOMPLETE"])
    )
    assert [item["id"] for item in bulk] == [group["id"] for group in groups]


def test_plain_team_search_does_not_change_incomplete_lifecycle():
    groups = [_group(i) for i in range(3)]
    for group in groups:
        group["tags"] = ["Security", "Platform"]
        group["list_metadata"].update(lifecycle="INCOMPLETE", assessed_teams=["Security"])
    groups[1]["list_metadata"]["assessed_teams"] = ["Platform"]
    groups[2]["tags"] = ["Other"]
    groups[2]["title"] = "Security issue"
    index = query_services.build_task_group_query_index(groups)
    result = _query(index, q="Security", lifecycle=["INCOMPLETE"])
    assert result["filtered"] == 3
    assert result["counts"]["filtered"]["lifecycle"]["INCOMPLETE"] == 3
    assert _query(index, q="Security", lifecycle=["INCOMPLETE"], team_assessment="MISSING")["filtered"] == 3


def test_team_documentation_is_independent_of_lifecycle_and_pagination():
    groups = [_group(i) for i in range(6)]
    for group, lifecycle in zip(groups, ["INCOMPLETE", "NEEDS_APPROVAL", "INCONSISTENT", "OPEN", "ASSESSED", "ASSESSED_LEGACY"]):
        group["tags"] = ["Security", "Platform", "Sec"]
        group["list_metadata"].update(
            lifecycle=lifecycle, assessed_teams=["Security"], is_pending=True,
        )
    groups[3]["list_metadata"]["assessed_teams"] = []
    groups[4]["list_metadata"]["assessed_teams"] = ["Security", "Platform"]
    groups[5]["tags"] = ["Unassigned"]
    groups[5]["list_metadata"]["assessed_teams"] = []
    index = query_services.build_task_group_query_index(groups)
    aliases = {"sec": "Security"}
    def query(**kwargs):
        return _query(index, team_aliases=aliases, **kwargs)

    result = query(team="Security", team_assessment="DOCUMENTED", limit=2)
    assert result["filtered"] == 4
    assert result["counts"]["filtered"]["team_assessment"] == {"MISSING": 0, "DOCUMENTED": 4}
    assert result["counts"]["all"]["team_assessment"] == {"MISSING": 1, "DOCUMENTED": 4}
    assert [item["id"] for item in result["items"]] == [groups[0]["id"], groups[1]["id"]]
    next_page = query(team="Security", team_assessment="DOCUMENTED", cursor=result["next_cursor"], limit=2)
    assert [item["id"] for item in next_page["items"]] == [groups[2]["id"], groups[4]["id"]]
    assert query(team="Security", team_assessment="DOCUMENTED", lifecycle=["INCOMPLETE"])["filtered"] == 1
    assert query(q="Security", team_assessment="DOCUMENTED")["filtered"] == 5
    assert query(tag="Sec", team_assessment="DOCUMENTED")["filtered"] == 5
    assert query(team="Security", team_assessment="MISSING")["filtered"] == 1
    assert query(team="Platform", team_assessment="MISSING")["filtered"] == 4
    assert query(teams=["Security", "Platform"], team_assessment="DOCUMENTED")["filtered"] == 1
    assert query(team_assessment="DOCUMENTED")["filtered"] == 6
    assert query(team="Unassigned", team_assessment="DOCUMENTED")["filtered"] == 0
    assert query(team="Unassigned", team_assessment="ANY")["filtered"] == 1
    assert query(team="Security", team_assessment="ANY")["filtered"] == 5
    assert query(team="Security", lifecycle=["INCOMPLETE"])["filtered"] == 1
    bulk = general_api_routes._filter_bulk_workflow_groups(
        index, general_api_routes.BulkWorkflowFilters(teams=["Security"], team_assessment="DOCUMENTED"),
        team_aliases=aliases,
    )
    assert [item["id"] for item in bulk] == [groups[i]["id"] for i in [0, 1, 2, 4]]


def test_multiple_teams_use_only_responsible_teams_and_bulk_matches():
    groups = [_group(i) for i in range(4)]
    for group, tags, assessed in zip(groups,
        [["Sec"], ["Platform"], ["Security", "Platform"], ["Other"]],
        [["Security"], [], ["Security"], []],
    ):
        group["tags"] = tags
        group["list_metadata"].update(lifecycle="INCOMPLETE", assessed_teams=assessed)
    index = query_services.build_task_group_query_index(groups)
    options = dict(teams=["SECURITY", "Platform"], team_aliases={"sec": "Security"})
    recorded = _query(index, **options, team_assessment="DOCUMENTED")
    assert [item["id"] for item in recorded["items"]] == [groups[0]["id"]]
    missing = _query(index, **options, team_assessment="MISSING")
    assert [item["id"] for item in missing["items"]] == [groups[1]["id"], groups[2]["id"]]
    assert recorded["counts"]["facets"]["team_assessment"] == {"MISSING": 2, "DOCUMENTED": 1}
    bulk = general_api_routes._filter_bulk_workflow_groups(index,
        general_api_routes.BulkWorkflowFilters(teams=options["teams"], team_assessment="DOCUMENTED"),
        team_aliases=options["team_aliases"],
    )
    assert [item["id"] for item in bulk] == [groups[0]["id"]]
    assert _query(index, **options, team_assessment="DOCUMENTED") == recorded


def test_facet_counts_exclude_own_filter_and_preserve_other_filters():
    groups = [_group(i) for i in range(3)]
    for group, team, lifecycle, assessed in zip(groups,
        ["Security", "Security", "Platform"],
        ["OPEN", "INCOMPLETE", "INCOMPLETE"],
        [[], ["Security"], []],
    ):
        group["tags"] = [team]
        group["list_metadata"].update(lifecycle=lifecycle, assessed_teams=assessed)
    index = query_services.build_task_group_query_index(groups)
    result = _query(index, teams=["Security"], lifecycle=["INCOMPLETE"], team_assessment="MISSING")
    assert result["filtered"] == 0
    facets = result["counts"]["facets"]
    assert facets["lifecycle"]["OPEN"] == 1
    assert facets["lifecycle"]["INCOMPLETE"] == 0
    assert facets["team_assessment"] == {"MISSING": 0, "DOCUMENTED": 1}
    assert facets["dependency_relationship"]["direct"] == 0


def test_not_rescored_filter_matches_groups_without_rescored_score_or_vector():
    groups = [_group(index) for index in range(4)]
    groups[1]["rescored_cvss"] = 0.0
    groups[2]["rescored_vector"] = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N/MAV:L"
    groups[3]["rescored_cvss"] = None
    groups[3]["rescored_vector"] = "  "
    groups[3]["list_metadata"]["lifecycle"] = "ASSESSED"
    index = query_services.build_task_group_query_index(groups)

    unfiltered = _query(index)
    assert unfiltered["counts"]["all"]["not_rescored"] == 2

    result = _query(index, not_rescored=True)
    assert [item["id"] for item in result["items"]] == [
        "CVE-2026-0000",
        "CVE-2026-0003",
    ]
    assert result["counts"]["filtered"]["not_rescored"] == 2

    combined = _query(index, not_rescored=True, lifecycle=["ASSESSED"])
    assert [item["id"] for item in combined["items"]] == ["CVE-2026-0003"]
    # The facet count ignores its own restriction but keeps the lifecycle one.
    assert combined["counts"]["facets"]["not_rescored"] == 1
    assert _query(index, lifecycle=["OPEN"])["counts"]["filtered"]["not_rescored"] == 1


def test_new_findings_filter_matches_groups_with_a_new_finding():
    groups = [_group(index) for index in range(3)]
    groups[1]["list_metadata"]["new_finding_count"] = 2
    groups[2]["list_metadata"]["new_finding_count"] = 1
    groups[2]["list_metadata"]["lifecycle"] = "INCOMPLETE"
    index = query_services.build_task_group_query_index(groups)

    assert _query(index)["counts"]["all"]["new_findings"] == 2

    result = _query(index, new_findings=True)
    assert [item["id"] for item in result["items"]] == [
        "CVE-2026-0001",
        "CVE-2026-0002",
    ]

    combined = _query(index, new_findings=True, lifecycle=["INCOMPLETE"])
    assert [item["id"] for item in combined["items"]] == ["CVE-2026-0002"]
    assert combined["counts"]["facets"]["new_findings"] == 1


def _review_group(vuln_id: str, tags: list[str], details: list[str]) -> dict:
    """A vulnerability with one finding per assessment text."""
    return {
        "id": vuln_id,
        "title": f"Review finding {vuln_id}",
        "tags": tags,
        "affected_versions": [
            {
                "project_version": "1.0",
                "components": [
                    {
                        "component_name": f"lib-{number}",
                        "analysis_state": "NOT_SET" if not text else "NOT_AFFECTED",
                        "analysis_details": text,
                        "tags": [tags[number % len(tags)]],
                    }
                    for number, text in enumerate(details)
                ],
            }
        ],
    }


def test_awaiting_review_covers_every_submission_not_yet_approved():
    from mosa.grouped_vuln_services import summarize_grouped_vulnerabilities

    pending = "\n[Status: Pending Review]"
    team_a = "--- [Team: TeamA] [State: NOT_AFFECTED] ---\nNot reachable."
    team_b = "--- [Team: TeamB] [State: NOT_AFFECTED] ---\nNot reachable."
    groups = [
        # Both teams submitted, not approved: Ready for approval.
        _review_group("CVE-2026-1000", ["TeamA", "TeamB"],
                      [team_a + "\n" + team_b + pending] * 2),
        # TeamA submitted while TeamB is still open: Incomplete, yet waiting
        # for a reviewer.
        _review_group("CVE-2026-1001", ["TeamA", "TeamB"],
                      [team_a + pending, team_a + pending]),
        # A proposal saved pending review (a carry-over, an agent's draft).
        _review_group("CVE-2026-1002", ["TeamA"], [team_a + pending]),
        # Approved: nothing to review.
        _review_group("CVE-2026-1003", ["TeamA"], [team_a]),
        # Nobody assessed yet.
        _review_group("CVE-2026-1004", ["TeamA"], [""]),
    ]
    summaries = summarize_grouped_vulnerabilities(groups, {})
    lifecycles = {s["id"]: s["list_metadata"]["lifecycle"] for s in summaries}
    assert lifecycles == {
        "CVE-2026-1000": "NEEDS_APPROVAL",
        "CVE-2026-1001": "INCOMPLETE",
        "CVE-2026-1002": "NEEDS_APPROVAL",
        "CVE-2026-1003": "ASSESSED",
        "CVE-2026-1004": "OPEN",
    }
    index = query_services.build_task_group_query_index(summaries)
    review = {"q": "", "awaiting_review": True}

    result = _query(index, **review)
    assert [item["id"] for item in result["items"]] == [
        "CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002",
    ]
    assert result["filtered"] == 3
    assert result["counts"]["all"]["awaiting_review"] == 3
    assert result["counts"]["filtered"]["awaiting_review"] == 3
    # Ready for approval is the complete subset; the team submission with
    # another team open is not in it, but is awaiting review.
    ready = _query(index, q="", lifecycle=["READY_FOR_APPROVAL"])
    assert [item["id"] for item in ready["items"]] == ["CVE-2026-1000", "CVE-2026-1002"]

    # Combined with a lifecycle it narrows (AND); the facet count leaves out
    # its own restriction and keeps the lifecycle one.
    incomplete = _query(index, **review, lifecycle=["INCOMPLETE", "INCONSISTENT"])
    assert [item["id"] for item in incomplete["items"]] == ["CVE-2026-1001"]
    assert incomplete["counts"]["facets"]["awaiting_review"] == 1
    # The lifecycle facet shows how the waiting ones split up.
    lifecycle_facet = result["counts"]["facets"]["lifecycle"]
    assert lifecycle_facet["READY_FOR_APPROVAL"] == 2
    assert lifecycle_facet["INCOMPLETE"] == 1
    assert lifecycle_facet["OPEN"] == 0
    # Without the restriction the facet still counts what it would add.
    assert _query(index, q="")["counts"]["facets"]["awaiting_review"] == 3

    # The sidebar sends every status and analysis state; their chips then
    # count the waiting vulnerabilities, not all of them.
    as_sent = _query(
        index,
        **review,
        lifecycle=["OPEN", "INCOMPLETE", "INCONSISTENT", "READY_FOR_APPROVAL", "ASSESSED"],
        analysis=["NOT_SET", "EXPLOITABLE", "IN_TRIAGE", "RESOLVED", "FALSE_POSITIVE", "NOT_AFFECTED"],
    )
    assert as_sent["filtered"] == 3
    facets = as_sent["counts"]["facets"]
    assert facets["lifecycle"]["READY_FOR_APPROVAL"] == 2
    assert facets["lifecycle"]["INCOMPLETE"] == 1
    assert facets["lifecycle"]["OPEN"] == 0
    assert facets["lifecycle"]["ASSESSED"] == 0
    assert facets["analysis"]["NOT_AFFECTED"] == 3
    assert facets["analysis"]["NOT_SET"] == 0
    everything = _query(index, q="", analysis=["NOT_SET", "NOT_AFFECTED"])["counts"]["facets"]
    assert everything["analysis"] == {**everything["analysis"], "NOT_AFFECTED": 4, "NOT_SET": 1}

    # A selected team with the filter: what waits in that team's scope.
    team_b_only = _query(index, **review, teams=["TeamB"])
    assert [item["id"] for item in team_b_only["items"]] == [
        "CVE-2026-1000", "CVE-2026-1001",
    ]

    # Bulk Changes candidates follow the same filter.
    bulk = general_api_routes._filter_bulk_workflow_groups(
        index, general_api_routes.BulkWorkflowFilters(awaiting_review=True)
    )
    assert [group["id"] for group in bulk] == [
        "CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002",
    ]


def test_awaiting_review_is_part_of_the_query_cache_key():
    groups = [_group(index) for index in range(2)]
    groups[1]["list_metadata"]["is_pending"] = True
    index = query_services.build_task_group_query_index(groups)
    assert _query(index)["filtered"] == 2
    assert _query(index, awaiting_review=True)["filtered"] == 1
    assert _query(index)["filtered"] == 2


def test_team_with_review_feedback_is_missing_despite_global_coverage():
    group = _group(1)
    group["tags"] = ["Core", "Platform"]
    group["list_metadata"].update(
        lifecycle="INCOMPLETE", covers_all_teams=True, assessed_teams=["Core"],
        changes_requested_teams=["Core Team"],
    )
    index = query_services.build_task_group_query_index([group])
    aliases = {"core team": "Core"}

    assert _query(index, team="Core", team_assessment="MISSING", team_aliases=aliases)["filtered"] == 1
    assert _query(index, team="Core", team_assessment="DOCUMENTED", team_aliases=aliases)["filtered"] == 0
    assert _query(index, team="Platform", team_assessment="DOCUMENTED", team_aliases=aliases)["filtered"] == 1


def test_reopened_filter_reason_facets_and_bulk_share_the_predicate():
    groups = [_group(i) for i in range(3)]
    for group, code in zip(groups, ['assessment_changed', 'team_removed', None], strict=True):
        group['list_metadata'].update(reopened=bool(code), reopen_reasons=[code] if code else [])
    index = query_services.build_task_group_query_index(groups)
    assert _query(index, reopened=True)['filtered'] == 2
    changed = _query(index, reopened=True, reopen_reason='assessment_changed')
    assert [group['id'] for group in changed['items']] == [groups[0]['id']]
    assert changed['counts']['facets']['reopen_reason']['team_removed'] == 1
    assert _query(index, reopen_reason='team_removed')['filtered'] == 1
    assert _query(index)['filtered'] == 3  # Separate cache entry.
    bulk = general_api_routes._filter_bulk_workflow_groups(
        index, general_api_routes.BulkWorkflowFilters(reopened=True, reopen_reason='team_removed'))
    assert [group['id'] for group in bulk] == [groups[1]['id']]


def test_product_component_and_library_filters_combine_and_cache_separately():
    groups = [_group(n) for n in range(3)]
    groups[0]["list_metadata"]["product_components"] = ["Gateway Module"]
    groups[1]["list_metadata"]["product_components"] = ["Worker"]
    index = query_services.build_task_group_query_index(groups)
    assert _query(index)["filtered"] == 3
    result = _query(index, product_component="GATEWAY mod", component="library-0")
    assert [item["id"] for item in result["items"]] == [groups[0]["id"]]
    assert _query(index, product_component="Gateway", component="library-1")["filtered"] == 0
    assert _query(index, product_component="Worker")["filtered"] == 1
    assert _query(index, product_component="library")["filtered"] == 0
    bulk = general_api_routes._filter_bulk_workflow_groups(
        index, general_api_routes.BulkWorkflowFilters(product_component="gateway", component="library-0")
    )
    assert [group["id"] for group in bulk] == [groups[0]["id"]]
    assert _query(index)["filtered"] == 3


class _FakeEvidence:
    def __init__(self, kev_ids):
        self.kev_ids = set(kev_ids)

    def filter_snapshot(self):
        return {
            "unavailable": False,
            "now": 0,
            "entries": {"kev": {"data": {cve: {"value": "A"} for cve in self.kev_ids}, "checked": 0}},
            "revision": ("kev", tuple(sorted(self.kev_ids))),
        }


class _FakeEpss:
    def __init__(self, scores):
        self.scores = scores
        self.generation = 0

    def snapshot(self):
        return {"scores": self.scores, "percentiles": getattr(self, "percentiles", {}), "revision": ("epss", self.generation)}


def _exploitation_groups():
    groups = [_group(i) for i in range(4)]
    groups[0]["id"], groups[1]["id"], groups[2]["id"], groups[3]["id"] = (
        "CVE-2026-0000", "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003",
    )
    # An advisory whose CVE alias carries the EPSS score.
    groups[2]["id"] = "GHSA-alias-only"
    groups[2]["aliases"] = ["CVE-2026-0002"]
    return groups


def _install_exploitation(monkeypatch, kev_ids, scores):
    epss = _FakeEpss(scores)
    monkeypatch.setattr(query_services, "get_ssvc_enrichment_service", lambda: _FakeEvidence(kev_ids))
    monkeypatch.setattr(query_services, "get_epss_service", lambda: epss)
    return epss


def test_exploitation_order_puts_kev_first_then_epss_then_missing_default(monkeypatch):
    groups = _exploitation_groups()
    _install_exploitation(
        monkeypatch,
        kev_ids={"CVE-2026-0001"},
        scores={"CVE-2026-0000": 0.9, "CVE-2026-0002": 0.5},
    )
    index = query_services.build_task_group_query_index(groups)
    desc = [item["id"] for item in _query(index, sort_by="exploitation", sort_order="desc")["items"]]
    # KEV (even with a low EPSS) first; then EPSS 0.9, 0.5 (alias), then the unscored 0.05.
    assert desc == ["CVE-2026-0001", "CVE-2026-0000", "GHSA-alias-only", "CVE-2026-0003"]
    asc = [item["id"] for item in _query(index, sort_by="exploitation", sort_order="asc")["items"]]
    assert asc == list(reversed(desc))


def test_exploitation_order_follows_a_new_epss_snapshot_without_rebuilding_the_index(monkeypatch):
    groups = _exploitation_groups()
    epss = _install_exploitation(monkeypatch, kev_ids=set(), scores={"CVE-2026-0000": 0.1})
    index = query_services.build_task_group_query_index(groups)
    first = [item["id"] for item in _query(index, q="", sort_by="exploitation", sort_order="desc")["items"]]
    assert first[0] == "CVE-2026-0000"
    epss.scores = {"CVE-2026-0002": 0.8}
    epss.generation += 1
    second = [item["id"] for item in _query(index, q="", sort_by="exploitation", sort_order="desc")["items"]]
    assert second[0] == "GHSA-alias-only"
    # Only the current revision's order is kept for this sort.
    kept = [key for key in index["sort_cache"] if key[0] == "exploitation"]
    assert len(kept) == 1
