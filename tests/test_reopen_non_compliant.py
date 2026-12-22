from mosa.bulk_workflows.base import BulkWorkflowContext, group_fingerprints
from mosa.bulk_workflows.non_compliant_approvals import (
    reopen_non_compliant_workflow as workflow,
)


def test_reopens_only_self_approved_scopes_and_keeps_team_records(monkeypatch):
    def finding(version, text):
        return {"project_uuid": version, "component_uuid": "component", "vulnerability_uuid": "vuln",
                "analysis_state": "NOT_AFFECTED", "analysis_details": text, "is_suppressed": True}

    def block(team, author):
        return f"--- [Team: {team}] [State: NOT_AFFECTED] [Assessed By: {author}] [Reviewed By: reviewer] ---\nEvidence"

    general = block("General", "reviewer")
    historical = block("Former", "former").replace(" ---", " [Historical: yes] ---")
    base = finding("1", "\n\n".join([general, block("Core", "reviewer"), historical]))
    def dedicated(version, author):
        return block("Core", author).replace(" ---", f" [Decides Versions: {version}] ---")

    independent = finding("2", general + "\n\n" + dedicated("2", "other"))
    own_record = finding("3", general + "\n\n" + dedicated("3", "reviewer"))
    group = {"id": "vuln", "affected_versions": [
        {"project_uuid": i["project_uuid"], "components": [i]} for i in [base, independent, own_record]
    ]}
    context = BulkWorkflowContext(task_id="task", user="reviewer", groups=[group])
    monkeypatch.setenv("MOSA_FLAG_SELF_APPROVED_ASSESSMENTS", "false")
    assert workflow.preview(context)["items"] == []
    monkeypatch.setenv("MOSA_FLAG_SELF_APPROVED_ASSESSMENTS", "true")
    preview = workflow.preview(context)
    item, = preview["items"]
    assert item["requires_review"] and set(item["scopes"]) == {"Base", "3"}
    assert workflow.build_payloads(context, [])[0] == []
    base["analysis_details"] += " revised evidence"
    assert group_fingerprints(workflow.preview(context)) != group_fingerprints(preview)
    changes, _ = workflow.build_payloads(context, ["vuln"])
    by_version = {i["project_uuid"]: p for i, p in changes}
    assert set(by_version) == {"1", "3"}
    assert by_version["3"]["state"] == "NOT_AFFECTED"
    assert "[Team: General]" not in by_version["3"]["details"]
    assert "[Decides Versions: 3]" in by_version["3"]["details"]
    assert "[Reviewed By:" not in by_version["3"]["details"]
    kept = by_version["1"]["details"]
    assert "[Team: General]" not in kept and historical in kept
    assert block("Core", "reviewer").replace(" [Reviewed By: reviewer]", "") in kept
    assert "[Status: Pending Review]" in kept and by_version["1"]["state"] == "NOT_AFFECTED"
    for instance, payload in changes:
        assert payload["suppressed"] is False
        instance.update(analysis_state=payload["state"], analysis_details=payload["details"], is_suppressed=False)
    assert workflow.preview(context)["items"] == []
