"""What a save may change depends on the role, not on what the client sends."""

import logging
from types import SimpleNamespace

import pytest

from mosa import dt_cache
from mosa.assessment_services import (
    AssessmentServiceDeps,
    build_assessment_payloads,
    collect_assessment_conflicts,
    fetch_current_assessment_analyses,
)
from mosa.assessment_use_cases import (
    MAX_ASSESSMENT_CHARACTERS,
    AssessmentPermissionError,
    AssessmentRequest,
    AssessmentValidationError,
    clean_up_assessment,
    save_assessment,
)
from mosa.logic import (
    calculate_aggregated_state,
    parse_assessment_blocks,
    process_assessment_details,
)

FIRST = {"project_uuid": "p1", "component_uuid": "c1", "vulnerability_uuid": "v1", "finding_uuid": "f1"}
SECOND = {"project_uuid": "p2", "component_uuid": "c1", "vulnerability_uuid": "v1", "finding_uuid": "f2"}
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
RESCORED = f"[Rescored: 5.3] [Rescored Vector: {VECTOR}]"
APPROVED = (
    "--- [Team: General] [State: NOT_AFFECTED] [Assessed By: rita] [Reviewed By: rita] "
    "[Date: 1794561289026] [Justification: CODE_NOT_REACHABLE] [Ticket: EXP-1] ---\nNot reachable."
)
PROPOSED = APPROVED.replace(" [Reviewed By: rita]", "")
TEAM_B = (
    "--- [Team: Team B] [State: NOT_AFFECTED] [Assessed By: bob] [Date: 1794561289027] "
    "[Justification: CODE_NOT_REACHABLE] [Ticket: EXP-7] ---\nTeam B agrees."
)


def _deps(role):
    service = AssessmentServiceDeps(
        cache_manager=dt_cache.cache_manager,
        logger=logging.getLogger("test"),
        calculate_aggregated_state=calculate_aggregated_state,
        process_assessment_details=process_assessment_details,
    )
    return SimpleNamespace(
        cache_manager=dt_cache.cache_manager,
        logger=service.logger,
        code_analysis_result_store=None,
        get_user_role=lambda _user: role,
        fetch_current_assessment_analyses=lambda req, client: (
            fetch_current_assessment_analyses(service, req, client)
        ),
        collect_assessment_conflicts=lambda req, analyses: (
            collect_assessment_conflicts(service, req, analyses)
        ),
        build_assessment_payloads=lambda req, user, role: (
            build_assessment_payloads(service, req, user, role)
        ),
    )


async def _store(finding, details, *, suppressed=False, state="NOT_AFFECTED"):
    await dt_cache.cache_manager.persist_assessment_updates(
        [{**finding, "state": state, "details": details, "suppressed": suppressed}]
    )


def _stored(finding=FIRST):
    return dt_cache.cache_manager.get_assessment_overlay(
        finding["project_uuid"], finding["component_uuid"], finding["vulnerability_uuid"]
    )


def _blocks(finding=FIRST):
    return {
        block["team"]: block
        for block in parse_assessment_blocks(_stored(finding)["analysisDetails"])[1]
    }


async def _save(role="ANALYST", findings=(FIRST,), user="alice", **values):
    request = {
        "instances": [dict(finding) for finding in findings],
        "state": "NOT_AFFECTED", "justification": "CODE_NOT_REACHABLE",
        "details": "Team A checked it.", "team": "Team A", "ticket": "EXP-9", **values,
    }
    return await save_assessment(
        _deps(role), AssessmentRequest(**request), user=user, client=None
    )


@pytest.mark.parametrize(("role", "sent"), [
    ("ANALYST", None), ("ANALYST", True), ("ANALYST", False), ("REVIEWER", None),
])
async def test_a_save_that_may_not_change_suppression_keeps_each_findings_own(role, sent):
    await _store(FIRST, TEAM_B, suppressed=True)
    await _store(SECOND, TEAM_B, suppressed=False)

    results = await _save(role, (FIRST, SECOND), suppressed=sent)

    assert [result["suppressed"] for result in results] == [True, False]
    assert [_stored(finding)["isSuppressed"] for finding in (FIRST, SECOND)] == [True, False]


@pytest.mark.parametrize("sent", [True, False])
async def test_a_reviewer_changes_suppression_by_sending_it(sent):
    await _store(FIRST, TEAM_B, suppressed=not sent)
    [result] = await _save("REVIEWER", suppressed=sent)
    assert result["suppressed"] is sent
    assert _stored()["isSuppressed"] is sent


async def test_an_analyst_cannot_change_an_approved_global_assessment():
    await _store(FIRST, APPROVED)
    with pytest.raises(AssessmentPermissionError):
        await _save(team="General", details="Changed.")
    assert _stored()["analysisDetails"] == APPROVED

    # A proposal that nobody approved yet may be changed, and waits for review.
    await _store(SECOND, PROPOSED)
    await _save(findings=(SECOND,), team="General", details="Changed.")
    assert "Changed." in _stored(SECOND)["analysisDetails"]
    assert "[Status: Pending Review]" in _stored(SECOND)["analysisDetails"]


async def test_an_analysts_team_save_keeps_the_rescoring_and_the_global_assessment():
    await _store(FIRST, f"{RESCORED}\n\n{APPROVED}\n\n{TEAM_B}")
    await _save(fields={
        "rescored_score": 0.0,
        "teams": [
            {"team": "General", "state": "FALSE_POSITIVE", "assessed_by": "rita",
             "reviewed_by": "rita", "justification": "CODE_NOT_PRESENT", "details": "Forged."},
            {"team": "Team A", "state": "NOT_AFFECTED", "assessed_by": "alice",
             "justification": "CODE_NOT_REACHABLE", "ticket": "EXP-9", "details": "Checked."},
        ],
    })
    details = _stored()["analysisDetails"]
    assert RESCORED in details
    assert "[Rescored: 0.0]" not in details
    assert "Forged." not in details
    assert _blocks()["General"]["state"] == "NOT_AFFECTED"
    assert "Checked." in details


async def test_an_analyst_cannot_write_in_someone_elses_name():
    await _store(FIRST, TEAM_B)
    await _save(fields={"teams": [
        {"team": "Team A", "state": "NOT_AFFECTED", "assessed_by": "bob",
         "justification": "CODE_NOT_REACHABLE", "ticket": "EXP-9", "details": "Not by Bob."},
        {"team": "Team B", "state": "NOT_AFFECTED", "assessed_by": "alice",
         "justification": "CODE_NOT_REACHABLE", "ticket": "EXP-7", "details": "Team B agrees."},
        {"team": "Team C", "state": "EXPLOITABLE", "assessed_by": "bob", "historical": True,
         "details": "Never recorded."},
    ]})
    blocks = _blocks()
    assert blocks["Team A"]["user"] == "alice"
    assert "Never recorded." not in _stored()["analysisDetails"]


async def test_a_reviewer_still_rescores():
    await _store(FIRST, TEAM_B)
    await _save("REVIEWER", user="rita", team="General", fields={
        "rescored_score": 5.3, "rescored_vector": VECTOR,
        "teams": [{"team": "General", "state": "NOT_AFFECTED", "assessed_by": "rita",
                   "justification": "CODE_NOT_REACHABLE", "details": "Not reachable."}],
    })
    assert "[Rescored: 5.3]" in _stored()["analysisDetails"]


@pytest.mark.parametrize("value", [None, "", 7, "..", "a/b", "a?b", "x" * 201])
def test_a_finding_needs_valid_ids(value):
    with pytest.raises(ValueError, match="project_uuid"):
        AssessmentRequest(
            instances=[{**FIRST, "project_uuid": value}], state="IN_TRIAGE", details=""
        )


async def test_an_unknown_state_and_a_text_without_limit_are_refused():
    with pytest.raises(AssessmentValidationError, match="state must be one of"):
        await _save(state="FINE")
    with pytest.raises(AssessmentValidationError, match="characters"):
        await _save(details="x" * (MAX_ASSESSMENT_CHARACTERS + 1))


@pytest.mark.parametrize(("role", "approved"), [("ANALYST", False), ("REVIEWER", True)])
async def test_a_cleanup_by_an_analyst_does_not_copy_an_approval(role, approved):
    await _store(FIRST, TEAM_B.replace("[Assessed By: bob]", "[Assessed By: bob] [Reviewed By: rita]"))
    await _store(SECOND, PROPOSED)
    await clean_up_assessment(
        _deps(role), [dict(SECOND)], action="apply", team="Team B",
        source=dict(FIRST), user="alice", role=role,
    )
    block = _blocks(SECOND)["Team B"]
    assert bool(block.get("reviewer")) is approved
    assert ("[Status: Pending Review]" in _stored(SECOND)["analysisDetails"]) is not approved
