"""Add synthetic code evidence to the local development stack."""

from pathlib import Path

from mosa.code_evidence_services import (
    CodeEvidenceStore,
    normalize_evidence_input,
    resolve_targets,
)
from mosa.logic import group_vulnerabilities
from test_setup import mock_dt

DEMO_ID = "MOSA-DEMO-MCP-PARTIAL"


def seed(store: CodeEvidenceStore) -> tuple[dict, bool]:
    project = next(p for p in mock_dt.mock_projects if p.uuid == mock_dt.PROJECT_UUID)
    finding = next(
        item for item in mock_dt.get_findings(project.uuid)
        if item["vulnerability"]["vulnId"] == DEMO_ID
    )
    [group] = group_vulnerabilities([{
        "version": project.model_dump(),
        "vulnerabilities": [finding],
    }])
    scope, targets = resolve_targets(group, finding_uuids=[finding["matrix"]])
    evidence = normalize_evidence_input(
        title="Inventory imports bypass the affected parser",
        body_markdown=(
            "## InventoryTeam · synthetic example\n\n"
            "In version 1.0.0, `InventoryImport.read` passes stock updates directly to "
            "`StockReader.decode`. The legacy parser is bundled but has no caller on this path.\n\n"
            "### Call path\n\n"
            "```text\nInventoryImport.read (InventoryImport.java:42)\n"
            "  -> StockReader.decode (StockReader.java:18)\n```\n\n"
            "The payment import path was outside this review."
        ),
        assessment_summary="Inventory imports use StockReader directly and cannot reach the affected parser.",
        suggested_state="NOT_AFFECTED",
        suggested_justification="CODE_NOT_REACHABLE",
        confidence="high",
        idempotency_key="demo-inventory-import-v1",
    )
    return store.add(
        project_name=project.name, vuln_id=DEMO_ID, vuln_ids=[DEMO_ID],
        scope=scope, targets=targets, author_username="alex", agent_label="Demo agent",
        token_id="local-demo-inventory", **evidence,
    )


if __name__ == "__main__":
    # Only the checkout's mock stack. Never follow a configured external store.
    path = Path(__file__).resolve().parents[1] / "data" / "code_analysis_results.sqlite"
    _, created = seed(CodeEvidenceStore(path_provider=lambda: str(path)))
    print(DEMO_ID, "evidence added" if created else "evidence already seeded")
