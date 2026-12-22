"""Assessment scopes (ADR 0033): helpers and aggregates. The lifecycle per
scope is tested with the shared cases in test_assessment_comparison.py."""

import pytest

from mosa.assessment_scopes import (
    BASE,
    Version,
    assessment_scopes,
    combine_lifecycles,
    decisive_details,
    duplicate_listing,
    is_untouched,
)
from mosa.logic import calculate_aggregated_state, calculate_statistics

PENDING = "[Status: Pending Review]"


def _block(state, *, team="TeamB", versions="", text="Text."):
    listed = f" [Decides Versions: {versions}]" if versions else ""
    return f"--- [Team: {team}] [State: {state}] [Assessed By: bob] [Justification: NOT_SET]{listed} ---\n{text}"


NA = _block("NOT_AFFECTED", text="Not shipped.")


def _record(versions):
    return _block("EXPLOITABLE", versions=versions, text="old build")


def _finding(project, state="NOT_SET", details="", component="c1"):
    return {
        "project_uuid": project, "component_uuid": component, "vulnerability_uuid": "v1",
        "analysis_state": state, "analysis_details": details,
    }


def _group(*findings):
    versions: dict[str, list] = {}
    for finding in findings:
        versions.setdefault(finding["project_uuid"], []).append(finding)
    return {
        "id": "CVE-1",
        "severity": "HIGH",
        "affected_versions": [
            {"project_uuid": uuid, "project_version": uuid, "components": components}
            for uuid, components in versions.items()
        ],
    }


def test_untouched_ignores_only_the_coverage_and_pending_tags():
    assert is_untouched(_finding("p1"))
    assert is_untouched(_finding("p1", details=f"[Version Coverage: yes] {PENDING}"))
    assert not is_untouched(_finding("p1", details="Looked at it."))
    assert not is_untouched(_finding("p1", "IN_TRIAGE"))


def test_the_decisive_text_keeps_the_pending_marker():
    """The marker follows the last block, which may not decide the version."""
    text = f"{NA}\n\n{_record('p2')}\n\n{PENDING}"

    assert decisive_details(text, Version("p1")).endswith(PENDING)
    assert "old build" not in decisive_details(text, Version("p1"))


def test_the_state_of_a_finding_comes_from_the_blocks_that_decide_its_version():
    text = f"{NA}\n\n{_record('p2')}"

    assert calculate_aggregated_state(text, "p1") == "NOT_AFFECTED"
    assert calculate_aggregated_state(text, "p2") == "EXPLOITABLE"


def test_the_worst_decision_is_the_state_of_the_whole_text():
    assert calculate_aggregated_state(f"{NA}\n\n{_record('p2')}") == "EXPLOITABLE"


@pytest.mark.parametrize("second, duplicate", [
    (_record("p2, p3"), "TeamB"),
    (_record("p3"), None),
    (_block("EXPLOITABLE", team="TeamA", versions="p2"), None),
    (_record("p2").replace(" ---", " [Historical: yes] ---"), None),
])
def test_one_team_lists_a_version_once(second, duplicate):
    assert duplicate_listing(f"{_record('p2')}\n\n{second}") == duplicate


def test_each_listed_version_is_a_scope_of_its_own():
    text = f"{NA}\n\n{_record('p2, p3')}"
    view = assessment_scopes(_group(
        _finding("p1", "NOT_AFFECTED", NA),
        _finding("p2", "EXPLOITABLE", text),
        _finding("p3", "EXPLOITABLE", text),
    ))

    assert [scope.name for scope in view.scopes] == [BASE, "p2", "p3"]
    assert view.primary.name == BASE
    assert view.scopes[1].reason == "old build"


def test_the_primary_scope_without_a_default_is_the_one_with_the_most_findings():
    view = assessment_scopes(_group(
        _finding("p1", "EXPLOITABLE", _record("p1")),
        _finding("p2", "EXPLOITABLE", _record("p2")),
        _finding("p2", "EXPLOITABLE", _record("p2"), component="c2"),
    ))

    assert view.primary.name == "p2"


@pytest.mark.parametrize("lifecycles, expected", [
    (["ASSESSED", "INCONSISTENT"], "INCONSISTENT"),
    (["ASSESSED", "INCOMPLETE"], "INCOMPLETE"),
    (["OPEN", "ASSESSED"], "INCOMPLETE"),
    (["ASSESSED", "NEEDS_APPROVAL"], "NEEDS_APPROVAL"),
    (["OPEN", "OPEN"], "OPEN"),
    (["ASSESSED", "ASSESSED_LEGACY"], "ASSESSED_LEGACY"),
    (["ASSESSED", "ASSESSED"], "ASSESSED"),
])
def test_scope_lifecycles_combine_in_order(lifecycles, expected):
    assert combine_lifecycles(lifecycles) == expected


def test_statistics_count_a_dedicated_record_once_and_not_as_inconsistent():
    dedicated = _group(
        _finding("p1", "NOT_AFFECTED", NA),
        _finding("p2", "EXPLOITABLE", f"{NA}\n\n{_record('p2')}"),
    )
    conflicting = _group(
        _finding("p1", "NOT_AFFECTED", NA),
        _finding("p2", "EXPLOITABLE", _block("EXPLOITABLE")),
    )
    conflicting["id"] = "CVE-2"

    stats = calculate_statistics([dedicated, conflicting])

    assert stats["state_counts"] == {"NOT_AFFECTED": 1, "INCONSISTENT": 1}
    assert stats["groups_with_dedicated_records"] == 1
