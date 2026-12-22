"""Dedicated assessments: team blocks that name the versions they decide (ADR 0033)."""

import pytest

from mosa.assessment_scopes import (
    Version,
    assessment_scopes,
    decisive_details,
    records_version,
)
from mosa.assessment_use_cases import (
    AssessmentRequest,
    AssessmentValidationError,
    _validate_decides_versions,
)
from mosa.logic import (
    keep_team_records,
    parse_assessment_blocks,
    process_assessment_details,
)

DEFAULT = (
    "--- [Team: TeamA] [State: NOT_AFFECTED] [Assessed By: ann] [Justification: NOT_SET] ---\n"
    "Shared decision."
)


def _blocks(text):
    _shared, blocks = parse_assessment_blocks(text)
    return [(b["team"], b.get("decides_versions"), bool(b.get("historical"))) for b in blocks]


def test_a_dedicated_save_adds_its_own_block_beside_the_team_default():
    text, _state = process_assessment_details(
        "Only the second version ships it.", "ann", "ANALYST", "TeamA", "EXPLOITABLE", DEFAULT,
        decides_versions="p2",
    )

    assert ("TeamA", "p2", False) in _blocks(text)
    assert ("TeamA", None, False) in _blocks(text)


def test_a_default_save_does_not_retire_the_dedicated_block():
    stored, _ = process_assessment_details(
        "Only the second version ships it.", "ann", "ANALYST", "TeamA", "EXPLOITABLE", DEFAULT,
        decides_versions="p2",
    )
    # A client that saw only the default block saves its own decision.
    client_view = DEFAULT
    new, _ = process_assessment_details(
        "Still not shipped.", "ann", "ANALYST", "TeamA", "NOT_AFFECTED", client_view,
    )

    kept = keep_team_records(stored, new, saved_team="TeamA")

    assert ("TeamA", "p2", False) in _blocks(kept)
    assert not any(historical for _team, _coverage, historical in _blocks(kept) if _coverage == "p2")


def test_the_validation_refuses_a_coverage_that_is_not_the_save_findings():
    request = AssessmentRequest(
        instances=[{"project_uuid": "p1", "component_uuid": "c", "vulnerability_uuid": "v"}],
        state="NOT_AFFECTED",
        details="x",
        decides_versions="p2",
    )
    with pytest.raises(AssessmentValidationError):
        _validate_decides_versions(request)


def test_the_validation_accepts_a_coverage_that_matches_the_findings():
    request = AssessmentRequest(
        instances=[
            {"project_uuid": "p1", "component_uuid": "c", "vulnerability_uuid": "v"},
            {"project_uuid": "p2", "component_uuid": "c", "vulnerability_uuid": "v"},
        ],
        state="NOT_AFFECTED",
        details="x",
        decides_versions="p1, p2",
    )
    _validate_decides_versions(request)


def test_the_validation_refuses_a_version_listed_twice():
    request = AssessmentRequest(
        instances=[{"project_uuid": "p1", "component_uuid": "c", "vulnerability_uuid": "v"}],
        state="NOT_AFFECTED",
        details="x",
        decides_versions="p1, p1",
    )
    with pytest.raises(AssessmentValidationError):
        _validate_decides_versions(request)


def test_a_version_is_decided_by_its_listed_block_else_by_the_default():
    text, _ = process_assessment_details(
        "Only the second version ships it.", "ann", "ANALYST", "TeamA", "EXPLOITABLE", DEFAULT,
        decides_versions="p2",
    )
    second = Version("p2", "2.0")
    first = Version("p1", "1.0")

    assert records_version(text, second)
    assert not records_version(text, first)
    assert "Only the second version ships it." in decisive_details(text, second)
    assert "Shared decision." not in decisive_details(text, second)
    assert "Only the second version ships it." not in decisive_details(text, first)
    assert "Shared decision." in decisive_details(text, first)


def _finding(project, details):
    return {
        "project_uuid": project,
        "component_uuid": "c1",
        "vulnerability_uuid": "v1",
        "analysis_state": "NOT_AFFECTED",
        "analysis_details": details,
    }


def test_a_version_with_a_dedicated_block_is_a_scope_of_its_own():
    text, _ = process_assessment_details(
        "Only the second version ships it.", "ann", "ANALYST", "TeamA", "EXPLOITABLE", DEFAULT,
        decides_versions="p2",
    )
    group = {
        "affected_versions": [
            {"project_uuid": "p1", "project_version": "1.0", "components": [_finding("p1", DEFAULT)]},
            {
                "project_uuid": "p2",
                "project_version": "2.0",
                "components": [_finding("p2", text)],
            },
        ]
    }
    view = assessment_scopes(group)

    assert [scope.name for scope in view.scopes] == ["base", "p2"]
    assert view.version_scopes == {"p1": "base", "p2": "p2"}
    assert view.scopes[1].label == "2.0"
    assert view.scopes[1].reason == "Only the second version ships it."
    assert view.has_dedicated


def test_a_group_without_coverage_has_only_the_base_scope():
    group = {
        "affected_versions": [
            {"project_uuid": "p1", "project_version": "1.0", "components": [_finding("p1", DEFAULT)]},
            {"project_uuid": "p2", "project_version": "2.0", "components": [_finding("p2", DEFAULT)]},
        ]
    }
    view = assessment_scopes(group)

    assert [scope.name for scope in view.scopes] == ["base"]
    assert not view.has_dedicated
