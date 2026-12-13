"""Commit only the bulk targets that still match the reviewed revisions."""
from typing import Any

from ..assessment_outbox_services import assessment_key

Change = tuple[dict[str, Any], dict[str, Any]]


async def persist_bulk_changes(
    manager: Any, changes: list[Change], *, author: str | None,
) -> tuple[list[dict[str, Any]], list[Change], int]:
    # The origin belongs to the revision. Carried decisions retain theirs.
    batches: dict[str, list[Change]] = {}
    for instance, original in changes:
        payload = original.copy()
        origin = str(payload.pop("origin", None) or "bulk-workflow")
        batches.setdefault(origin, []).append((instance, payload))

    persisted = []
    written = []
    for origin, batch in batches.items():
        expected = {}
        for _, payload in batch:
            revision = payload.pop("expected_revision", None)
            if revision is not None:
                expected[assessment_key(payload)] = int(revision)
        records = await manager.persist_assessment_updates(
            [payload for _, payload in batch], author=author, origin=origin,
            replace=True, expected_revisions=expected, skip_changed=True,
        )
        saved = {assessment_key(record["payload"]) for record in records}
        persisted.extend(records)
        written.extend(item for item in batch if assessment_key(item[1]) in saved)

    return persisted, written, len(changes) - len(written)
