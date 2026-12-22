"""Reopen approvals that violate the configured separation-of-duties rule."""

import hashlib
import json

from ..assessment_scopes import BASE
from ..logic import non_compliant_approval_scopes, reopen_global_assessment
from .assessment_restore import selected_groups
from .base import BulkWorkflowPlugin


def _plans(groups):
    for group in groups:
        changes = []
        scopes = []
        sources = []
        for scope, _ in non_compliant_approval_scopes(group):
            scopes.append("Base" if scope.name == BASE else scope.label or scope.name)
            for instance in scope.instances:
                details = instance.get("analysis_details") or instance.get("analysisDetails") or ""
                state = instance.get("analysis_state") or instance.get("analysisState") or "NOT_SET"
                suppressed = bool(instance.get("is_suppressed"))
                identity = {key: instance.get(key) for key in ("project_uuid", "component_uuid", "vulnerability_uuid")}
                sources.append(json.dumps([identity, details, state, suppressed, instance.get("justification")], sort_keys=True))
                new_state, kept = reopen_global_assessment(details, identity["project_uuid"])
                if kept == details and state == new_state and not suppressed:
                    continue
                changes.append((instance, {
                    **identity, "state": new_state, "details": kept, "suppressed": False, "justification": None,
                }))
        if changes:
            yield {
                "group_id": group["id"], "title": group.get("title"), "severity": group.get("severity"),
                "scopes": scopes, "finding_count": len(changes), "requires_review": True,
                "source_digest": hashlib.sha256(json.dumps(sorted(sources)).encode()).hexdigest(),
            }, changes


def _preview(context):
    items = [item for item, _ in _plans(context.groups)]
    return {"items": items, "summary": {"groups": len(items), "findings": sum(i["finding_count"] for i in items)}}


def _payloads(context, group_ids):
    payloads = []
    skipped = {"missing_identity": 0}
    for _, changes in _plans(selected_groups(context.groups, group_ids)):
        for instance, payload in changes:
            if all(payload[key] for key in ("project_uuid", "component_uuid", "vulnerability_uuid")):
                payloads.append((instance, payload))
            else:
                skipped["missing_identity"] += 1
    return payloads, skipped


reopen_non_compliant_workflow = BulkWorkflowPlugin(
    id="reopen-non-compliant",
    label="Reopen non-compliant approvals",
    description="Clear Global in each flagged scope. Existing team decisions return to review. Global-only assessments reopen.",
    preview_builder=_preview,
    payload_builder=_payloads,
)
