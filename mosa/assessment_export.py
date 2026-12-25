"""Deliver queued assessment revisions and reconcile uncertain or failed writes."""

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from .assessment_model import with_analysis_response
from .assessment_outbox_services import (
    AssessmentKey,
    AssessmentOutboxStore,
    assessment_key,
)
from .assessment_routing import AssessmentRoutingService, Destination
from .dt_client import source_error_text
from .finding_lifecycle_services import REASON_MISSING_AT_EXPORT, FindingLifecycleStore
from .ports import AssessmentSink
from .project_exchange import ExchangeGate
from .request_diagnostics import trace_operation

logger = logging.getLogger(__name__)


def _is_missing_finding_error(exc: Exception) -> bool:
    return (
        isinstance(exc, httpx.HTTPStatusError)
        and exc.response is not None
        and exc.response.status_code == 404
    )


def export_retry_delay_seconds(attempts: int) -> int:
    """How long to wait before retrying a failed export.

    Doubles from one second to a minute, as before, to ride out a short
    outage. An export that keeps failing after that is not going to be
    fixed by the next minute either: it backs off further, to 15 minutes,
    instead of asking the source twice a minute indefinitely.
    """
    if attempts <= 10:
        return min(60, 2 ** min(max(attempts, 1) - 1, 6))
    return min(900, 60 * 2 ** min(attempts - 10, 4))


@dataclass
class ExportRun:
    """What one export run did: the queue entries whose write was attempted,
    and the findings whose value is now recorded as exported."""

    attempted: set[str] = field(default_factory=set)
    exported: list[AssessmentKey] = field(default_factory=list)


class AssessmentExportService:
    def __init__(
        self, outbox: AssessmentOutboxStore, lifecycle: FindingLifecycleStore, *,
        routing: AssessmentRoutingService, gate: Callable[[str], ExchangeGate],
        record_delivery: Callable[[dict[str, Any]], Awaitable[None]],
    ):
        self.routing = routing
        self.gate = gate
        self.record_delivery = record_delivery
        self.assessment_outbox = outbox
        self.finding_lifecycle = lifecycle

    async def dispatch(
        self, entries: list[dict[str, Any]], local: Mapping[str, AssessmentSink],
        client: AssessmentSink | None, *, enabled: bool, concurrency: int,
    ) -> ExportRun:
        """Resolve a batch once. Legacy entries need positive ownership evidence."""
        run = ExportRun()
        pending = {
            key: entry for entry in entries
            if (key := assessment_key(entry["payload"])) and
            self.assessment_outbox.pending_revision(key) == entry["revision"]
        }
        remote = {
            key for key, entry in pending.items()
            if key[0] not in local and entry.get("destination") != Destination.LOCAL
        }
        uncertain = {key for key in remote if pending[key].get("destination") in (None, Destination.UNKNOWN)}
        routes = await asyncio.to_thread(self.routing.classify, remote, enabled=enabled, uncertain=uncertain)
        waiting = iter(pending.items())

        async def worker() -> None:
            for key, entry in waiting:
                owner = local.get(key[0])
                destination = routes.get(key, entry.get("destination"))
                if destination == Destination.LOCAL or getattr(owner, "native_assessments", False):
                    await self.acknowledge_local(entry, run)
                    continue
                if owner is None and destination == Destination.UNKNOWN:
                    logger.info("Assessment held for version %s until its source is known", key[0])
                    continue
                sink = owner if owner is not None else client
                if sink is not None and await self.deliver(entry, key, sink, self.gate(key[0]), run):
                    await self.record_delivery(entry["payload"])
                    run.exported.append(key)

        await asyncio.gather(*(worker() for _ in range(min(concurrency, len(pending)))))
        return run

    async def acknowledge_local(self, entry: dict[str, Any], run: ExportRun) -> None:
        """Recover a local revision queued by an older release."""
        key = assessment_key(entry["payload"])
        if key and await asyncio.to_thread(self.assessment_outbox.mark_synced, key, entry["revision"]):
            run.exported.append(key)

    async def deliver(
        self, entry: dict[str, Any], key: AssessmentKey, sink: AssessmentSink,
        gate: ExchangeGate, run: ExportRun,
    ) -> bool:
        """Return whether the acknowledged revision is still current."""
        payload = entry["payload"]
        revision = int(entry["revision"])
        try:
            # The write and its record as exported, together: a findings
            # read of the project waits (see ``import_findings``).
            if gate.read_pending():
                # Its project is being read: it goes with the next batch
                # instead of holding this one up.
                return False
            async with gate.write():
                # A save may replace this entry while the gate is acquired.
                # Never export the superseded revision.
                if self.assessment_outbox.pending_revision(key) != revision:
                    return False
                run.attempted.add(str(entry["id"]))
                with trace_operation("assessment_export", count=1):
                    await sink.update_analysis(**with_analysis_response(payload))
                marked = await asyncio.to_thread(
                    self.assessment_outbox.mark_synced, key, revision
                )
                if not marked:
                    # Saved again while the write was in flight: the source
                    # now holds this older value of ours. Recorded before a
                    # read may compare.
                    await asyncio.to_thread(
                        self.assessment_outbox.note_exported, key, payload
                    )
            return marked
        except Exception as exc:
            await self._export_failed(entry, key, revision, sink, exc)
            return False

    async def _export_failed(
        self,
        entry: dict[str, Any],
        key: AssessmentKey,
        revision: int,
        sink: AssessmentSink,
        exc: Exception,
    ) -> None:
        """A write the sink refused. An entry whose finding the sink no
        longer has is dropped; any other is tried again after a delay."""
        failure_message = source_error_text(exc)
        if _is_missing_finding_error(exc):
            try:
                finding_exists = await sink.finding_exists(
                    project_uuid=key[0],
                    component_uuid=key[1],
                    vulnerability_uuid=key[2],
                )
            except Exception as verification_exc:
                failure_message = (
                    f"{source_error_text(exc)}; could not verify the exact finding "
                    f"through Dependency-Track: {source_error_text(verification_exc)}"
                )
            else:
                if not finding_exists:
                    dropped = await asyncio.to_thread(
                        self.assessment_outbox.drop_missing_finding, key, revision
                    )
                    if dropped:
                        logger.info(
                            "Dropped pending DT update %s after confirming its "
                            "exact finding no longer exists",
                            entry.get("id"),
                        )
                        await asyncio.to_thread(
                            self.finding_lifecycle.mark_gone,
                            key,
                            reason=REASON_MISSING_AT_EXPORT,
                            at=datetime.now(UTC).isoformat(),
                        )
                    return
                failure_message = (
                    f"{exc}; Dependency-Track findings API is "
                    "reachable and the exact finding still exists"
                )
        attempts = int(entry.get("attempts") or 0) + 1
        retry_delay = export_retry_delay_seconds(attempts)
        next_attempt_at = (
            datetime.now(UTC) + timedelta(seconds=retry_delay)
        ).isoformat()
        await asyncio.to_thread(
            self.assessment_outbox.mark_failed,
            key,
            revision,
            failure_message,
            next_attempt_at=next_attempt_at,
        )
        logger.warning(
            "DT export failed (%s), attempt %d, retry in %d seconds",
            type(exc).__name__,
            attempts,
            retry_delay,
        )
