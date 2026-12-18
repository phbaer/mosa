"""The "Found by" filter: groups with a finding from the chosen source (ADR 0023, decision 15)."""

import pytest

from mosa.grouped_vuln_services import summarize_grouped_vulnerabilities
from mosa.task_group_query_services import (
    build_task_group_query_index,
    query_task_groups,
)


def _group(vuln_id, found_by):
    group = {
        "id": vuln_id, "title": vuln_id, "severity": "HIGH", "tags": [],
        "affected_versions": [{
            "project_uuid": "p1", "project_name": "App", "project_version": "1.0",
            "components": [{
                "project_uuid": "p1", "project_name": "App", "project_version": "1.0",
                "component_name": "lib", "component_version": "1.0", "component_uuid": "c",
                "vulnerability_uuid": "v", "analysis_state": "NOT_SET", "tags": [],
                "found_by": found_by,
            }],
        }],
    }
    if found_by:
        group["mosaFoundBy"] = sorted({source for source in found_by})
    return group


def _index():
    groups = [
        _group("CVE-DT", ["dependency-track"]),
        _group("CVE-FEED", ["feeds"]),
        _group("CVE-BOTH", ["dependency-track", "feeds"]),
    ]
    return build_task_group_query_index(summarize_grouped_vulnerabilities(groups, {}))


def _query(index, **filters):
    options = dict(
        q="", lifecycle=[], analysis=[], tag="", vuln_id="", component="",
        assignee="", dependency=[], versions=[], cvss_mismatch=False,
        sort_by="id", sort_order="asc", offset=0, limit=50,
    )
    options.update(filters)
    return query_task_groups(index, **options)


def _ids(response):
    return sorted(item["id"] for item in response["items"])


@pytest.mark.parametrize("found_by, expected", [
    ([], ["CVE-BOTH", "CVE-DT", "CVE-FEED"]),
    (["dependency-track"], ["CVE-BOTH", "CVE-DT"]),
    (["feeds"], ["CVE-BOTH", "CVE-FEED"]),
    (["both"], ["CVE-BOTH"]),
    (["feeds", "dependency-track"], ["CVE-BOTH", "CVE-DT", "CVE-FEED"]),
])
def test_the_filter_selects_the_groups_with_a_finding_from_each_source(found_by, expected):
    assert _ids(_query(_index(), found_by=found_by)) == expected


def test_the_group_takes_the_marks_of_its_findings_end_to_end():
    """The mark is on the finding (as the cache manager sets it), not its vulnerability."""
    from mosa.logic import group_vulnerabilities

    finding = {
        "uuid": "f1", "mosaFoundBy": ["feeds"],
        "component": {"uuid": "c1", "name": "lib", "version": "1.0", "purl": "pkg:pypi/lib@1.0"},
        "vulnerability": {"uuid": "v1", "vulnId": "CVE-2026-9", "source": "OSV", "aliases": []},
        "analysis": {"state": "NOT_SET", "isSuppressed": False},
    }
    data = [{"version": {"uuid": "p1", "name": "App", "version": "1.0"}, "vulnerabilities": [finding]}]

    groups = group_vulnerabilities(data)

    assert groups[0]["mosaFoundBy"] == ["feeds"]
    index = build_task_group_query_index(summarize_grouped_vulnerabilities(groups, {}))
    assert _ids(_query(index, found_by=["feeds"])) == ["CVE-2026-9"]
    assert _ids(_query(index, found_by=["dependency-track"])) == []
