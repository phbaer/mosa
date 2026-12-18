"""The migration of former version overrides to dedicated records (ADR 0033)."""

from mosa.assessment_scopes import assessment_scopes
from mosa.bulk_workflows.base import BulkWorkflowContext
from mosa.bulk_workflows.version_override_migration import (
    migrate_version_overrides_workflow as workflow,
)

TAGS = "[Version Override: legacy] [Override Reason: old build]"


def _block(state, text="Text.", extra=""):
    return f"--- [Team: Core] [State: {state}] [Assessed By: bob]{extra} ---\n{text}"


def _finding(project, state, details, component="c1"):
    return {
        "project_uuid": project, "component_uuid": component, "vulnerability_uuid": "v1",
        "analysis_state": state, "analysis_details": details, "is_suppressed": False,
    }


def _group(*findings):
    versions: dict[str, list] = {}
    for finding in findings:
        versions.setdefault(finding["project_uuid"], []).append(finding)
    return {"id": "CVE-1", "affected_versions": [
        {"project_uuid": uuid, "project_version": uuid, "components": components}
        for uuid, components in versions.items()
    ]}


def _run(group):
    context = BulkWorkflowContext(task_id="t", user="rita", groups=[group])
    preview = workflow.preview(context)
    payloads, _skipped = workflow.build_payloads(context, [group["id"]])
    return preview, {(i["project_uuid"], i["component_uuid"]): p for i, p in payloads}


def test_a_scope_becomes_a_dedicated_record_listing_its_versions():
    base = _finding("p1", "NOT_AFFECTED", _block("NOT_AFFECTED"))
    marked = f"{TAGS}\n\n{_block('EXPLOITABLE', 'Ships it.')}\n\n[Status: Pending Review]"
    group = _group(base, _finding("p2", "EXPLOITABLE", marked), _finding("p3", "EXPLOITABLE", marked))

    preview, payloads = _run(group)

    assert preview["items"][0]["scopes"] == ["legacy (2 versions)"]
    assert set(payloads) == {("p2", "c1"), ("p3", "c1")}
    payload = payloads["p2", "c1"]
    assert payload["state"] == "EXPLOITABLE"
    assert payload["details"] == (
        "--- [Team: Core] [State: EXPLOITABLE] [Assessed By: bob] [Decides Versions: p2, p3] ---\n"
        "old build\nShips it.\n\n[Status: Pending Review]"
    )


def test_a_gap_stays_a_gap_and_the_migration_does_not_repeat():
    marked = _finding("p2", "EXPLOITABLE", f"{TAGS}\n\n{_block('EXPLOITABLE')}")
    gap = _finding("p2", "NOT_SET", "", component="c2")
    group = _group(_finding("p1", "NOT_AFFECTED", _block("NOT_AFFECTED")), marked, gap)

    _preview, payloads = _run(group)
    assert set(payloads) == {("p2", "c1")}

    marked.update(analysis_details=payloads["p2", "c1"]["details"])
    assert [scope.name for scope in assessment_scopes(group).scopes] == ["base", "p2"]
    assert workflow.preview(BulkWorkflowContext(task_id="t", user="rita", groups=[group]))["items"] == []


def test_two_labels_in_one_version_are_left_for_a_person():
    other = "[Version Override: fork] [Override Reason: fork]"
    group = _group(
        _finding("p2", "EXPLOITABLE", f"{TAGS}\n\n{_block('EXPLOITABLE')}"),
        _finding("p2", "EXPLOITABLE", f"{other}\n\n{_block('EXPLOITABLE')}", component="c2"),
    )

    preview, payloads = _run(group)

    assert preview["items"][0]["conflicting_versions"] == 1
    assert payloads == {}


def test_a_finding_with_only_the_tags_keeps_its_state():
    group = _group(_finding("p2", "IN_TRIAGE", TAGS))

    _preview, payloads = _run(group)

    assert payloads["p2", "c1"]["state"] == "IN_TRIAGE"
    assert payloads["p2", "c1"]["details"] == ""
