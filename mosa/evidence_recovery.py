"""Deliver revision-bound evidence links without repeating the assessment save."""

import asyncio
import json
import logging
import sqlite3
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .assessment_outbox_services import AssessmentOutboxStore
    from .code_evidence_services import CodeEvidenceStore


def _apply(row: sqlite3.Row, store: CodeEvidenceStore) -> None:
    intent = json.loads(row["pending_evidence"])
    finding = intent["finding_uuid"]
    for team, choice in intent["selections"].items():
        # A partial attempt may already have written some links at this
        # revision. Only the preceding selection can supply inherited IDs.
        previous = set(store.current_selection(finding, team, before_revision=row["revision"]))
        selected = previous if choice is None else set(choice)
        for evidence_id in sorted(previous | selected):
            record = store.get(evidence_id)
            if record is None:
                raise RuntimeError("Evidence missing for saved revision")
            if record["scope"] != "vulnerability" and not any(
                target.get("finding_uuid") == finding for target in record["targets"]
            ):
                continue
            store.record_application(
                evidence_id=evidence_id, finding_uuid=finding, team=team,
                assessment_revision=row["revision"], selected=evidence_id in selected,
                applied_by=row["author"], committed_at=row["created_at"],
                workflow_id=row["origin"], status="queued",
            )


def _deliver(outbox: AssessmentOutboxStore, store: CodeEvidenceStore,
             rows: list[sqlite3.Row], logger: logging.Logger) -> int:
    completed = []
    for row in rows:
        try:
            _apply(row, store)
        except Exception as exc:
            logger.error("Evidence links pending for assessment revision_id=%d (%s)",
                         row["revision_id"], type(exc).__name__)
        else:
            completed.append(row["revision_id"])
    outbox.acknowledge_evidence(completed)
    return len(completed)


def deliver_saved_evidence(outbox: AssessmentOutboxStore, store: CodeEvidenceStore,
                           ids: list[int], logger: logging.Logger) -> bool:
    """Attempt just this save. Earlier unacknowledged revisions take precedence."""
    complete = True
    try:
        for start in range(0, len(ids), 100):
            batch = ids[start:start + 100]
            rows = outbox.pending_evidence(ids=batch)
            if _deliver(outbox, store, rows, logger) != len(batch) and outbox.has_pending_evidence(batch):
                complete = False
    except Exception as exc:
        logger.error("Could not confirm evidence links after assessment save (%s)", type(exc).__name__)
        return False
    return complete


async def recover_evidence_once(outbox: AssessmentOutboxStore, store: CodeEvidenceStore,
                                logger: logging.Logger) -> None:
    """Scan in bounded pages. A broken finding must not starve unrelated work."""
    after = 0
    while rows := await asyncio.to_thread(outbox.pending_evidence, after=after):
        after = rows[-1]["revision_id"]
        count = await asyncio.to_thread(_deliver, outbox, store, rows, logger)
        logger.info("Evidence reconciliation completed=%d pending=%d", count, len(rows) - count)


async def recover_evidence_loop(outbox: AssessmentOutboxStore, store: CodeEvidenceStore,
                                logger: logging.Logger) -> None:
    while True:
        try:
            await recover_evidence_once(outbox, store, logger)
        except Exception as exc:
            logger.error("Evidence reconciliation interrupted, retrying in 60 seconds (%s)", type(exc).__name__)
        await asyncio.sleep(60)
