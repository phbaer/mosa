"""Coordinate lifecycle transitions for an imported findings list."""

import asyncio
import concurrent.futures
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .assessment_outbox_services import (
    AssessmentKey,
    AssessmentOutboxStore,
)
from .dt_client import DTClient
from .finding_lifecycle_services import (
    AUTOMATIC_ORIGINS,
    ORIGIN_CARRIED_OVER,
    ORIGIN_CARRIED_OVER_BY_VULNERABILITY,
    ORIGIN_CARRIED_OVER_RECREATED,
    BomIndex,
    FindingLifecycleStore,
    follow_findings_plan,
    index_bom,
    own_assessments_to_supersede,
    plan_recreated_reviews,
    record_carry_over,
    vuln_ids_by_uuid,
)
from .ports import (
    VulnerabilitySource,
)
from .source_assessments import (
    _is_incomplete_source_assessment,
    _mark_assessment_for_review,
    _source_assessment_value,
)

logger = logging.getLogger(__name__)

# Project archives a findings read parses at most to name gone components;
# parsed archives are kept for every project, so this only bounds the first
# reads after a start.
ARCHIVE_READS_PER_FINDINGS_READ = 3


@dataclass
class FindingImportService:
    finding_lifecycle: FindingLifecycleStore
    assessment_outbox: AssessmentOutboxStore
    stored_bom: Callable[[str], dict | None]
    stored_findings: Callable[[str], list[dict] | None]
    stored_sources: Callable[[str], tuple[list[dict], list[dict]]]
    save_bom: Callable[[str, dict], bool]
    persist_assessment_updates: Callable[..., Awaitable[list]]
    recreated_review_kept: dict[str, dict[str, int]]

    async def follow(
        self,
        client: VulnerabilitySource,
        project_uuid: str,
        findings: list[Any],
        source_analyses: dict[AssessmentKey, Any],
        started_at: datetime,
    ) -> Any:
        """Record the findings of a read, mark what went and carry
        assessments over. See ``finding_lifecycle_services``."""
        loop = asyncio.get_running_loop()
        bom_state: dict[str, BomIndex | None] = {}

        def previous_bom() -> BomIndex | None:
            # The BOM stored before this read, which may still list
            # components the source no longer has.
            if "previous" not in bom_state:
                bom_state["previous"] = index_bom(self.stored_bom(project_uuid))
            return bom_state["previous"]

        def read_bom() -> BomIndex | None:
            # Called from the worker thread; read once, only when needed.
            if "index" not in bom_state:
                previous_bom()  # before the read replaces it
                try:
                    bom = asyncio.run_coroutine_threadsafe(
                        client.get_bom(project_uuid), loop
                    ).result()
                except concurrent.futures.CancelledError as exc:
                    raise asyncio.CancelledError from exc
                except Exception as exc:
                    logger.warning(
                        "Could not read the BOM of %s: %s",
                        project_uuid,
                        type(exc).__name__,
                    )
                    bom = None
                if isinstance(bom, dict):
                    self.save_bom(project_uuid, bom)
                bom_state["index"] = index_bom(bom) if isinstance(bom, dict) else None
            return bom_state["index"]

        def has_source_value(key: AssessmentKey) -> bool:
            analysis = source_analyses.get(key)
            if _is_incomplete_source_assessment(analysis):
                return True
            value = _source_assessment_value(analysis)
            return not (
                value["state"] == "NOT_SET"
                and not value["details"].strip()
                and not value["suppressed"]
            )

        # Rows made for old records know only the vulnerability's UUID: name
        # it from what the source said of it (findings and vulnerability
        # records, stored or just read), so aliases can be matched.
        reference_of = getattr(type(client), "vulnerability_reference", None) or (
            DTClient.vulnerability_reference
        )

        def name_vulnerabilities() -> None:
            lifecycle = self.finding_lifecycle
            unnamed = {
                row["vulnerability_uuid"]
                for row in lifecycle.presence(project_uuid).values()
                if not row.get("vuln_id")
            }
            if not unnamed:
                return
            ids = vuln_ids_by_uuid(
                reference_of,
                findings,
                *self.stored_sources(project_uuid),
            )
            lifecycle.fill_vuln_ids(
                project_uuid, {uuid: ids[uuid] for uuid in unnamed if uuid in ids}
            )

        await asyncio.to_thread(name_vulnerabilities)

        def name_components() -> None:
            # Gone rows without a component (made for records from before
            # tracking) get it from local sources before they are
            # classified: the stored BOM, then project archives, newest
            # first, each parsed once per process and only until all are
            # found; a read parses at most a few new archives, the next read
            # goes on.
            # With the identity known, a row whose vulnerability is reported
            # on the same component under a new ID is classified as replaced
            # and counted as recreated, not as gone.
            from .gone_component_names import resolve_gone_component_names
            from .project_archive_services import get_project_archive_path

            stats: dict[str, Any] = {}
            try:
                resolve_gone_component_names(
                    self.finding_lifecycle,
                    project_uuid,
                    stored_bom=lambda: self.stored_bom(project_uuid),
                    stored_findings=lambda: self.stored_findings(project_uuid),
                    archive_dir=get_project_archive_path(),
                    max_archive_reads=ARCHIVE_READS_PER_FINDINGS_READ,
                    stats=stats,
                )
            except Exception:
                logger.exception(
                    "Could not look up gone components of %s", project_uuid
                )
            if stats.get("looked_up"):
                found = stats.get("found") or {}
                logger.info(
                    "Gone components of %s: %d looked up; found %d in the stored BOM, "
                    "%d in the stored findings, %d in archived BOMs; %d without identity "
                    "stay undetermined",
                    project_uuid,
                    stats["looked_up"],
                    found.get("stored_bom", 0),
                    found.get("stored_findings", 0),
                    found.get("archived_boms", 0),
                    stats.get("unknown", 0),
                )

        await asyncio.to_thread(name_components)
        plan = await asyncio.to_thread(
            lambda: follow_findings_plan(
                project_uuid=project_uuid,
                findings=findings,
                has_source_value=has_source_value,
                started_at=started_at,
                lifecycle=self.finding_lifecycle,
                outbox=self.assessment_outbox,
                bom=read_bom,
                previous_bom=previous_bom,
            )
        )
        carried = []
        for origin in (
            ORIGIN_CARRIED_OVER,
            ORIGIN_CARRIED_OVER_RECREATED,
            ORIGIN_CARRIED_OVER_BY_VULNERABILITY,
        ):
            group = [carry for carry in plan.carry.carries if carry.origin == origin]
            if not group:
                continue
            payloads = [
                {
                    "project_uuid": carry.target[0],
                    "component_uuid": carry.target[1],
                    "vulnerability_uuid": carry.target[2],
                    "state": carry.value["state"],
                    # A recreated component is the same one: its assessment
                    # stays as it was (approved stays approved).
                    "details": carry.value["details"]
                    if carry.recreated
                    else _mark_assessment_for_review(
                        {
                            "analysisState": carry.value["state"],
                            "analysisDetails": carry.value["details"],
                            "isSuppressed": carry.value["suppressed"],
                        }
                    )["analysisDetails"],
                    "suppressed": carry.value["suppressed"],
                }
                for carry in group
            ]
            # The plan was made from a snapshot of the records. A target
            # assessed, or a candidate saved again, since then keeps its
            # value: that carry is left out, for the next read to decide.
            expected: dict[AssessmentKey, int | None] = {}
            for carry in group:
                expected[carry.target] = None
                for candidate in carry.candidates:
                    expected[candidate] = int(
                        (plan.records.get(candidate) or {}).get("revision") or 0
                    )
            entries = await self.persist_assessment_updates(
                payloads,
                origin=origin,
                author=None,
                replace=False,
                supersedes={carry.target: carry.candidates for carry in group},
                expected_records=expected,
                skip_changed=True,
            )
            saved = {
                (
                    str(entry["payload"]["project_uuid"]),
                    str(entry["payload"]["component_uuid"]),
                    str(entry["payload"]["vulnerability_uuid"]),
                )
                for entry in entries
            }
            skipped = [carry.target for carry in group if carry.target not in saved]
            if skipped:
                logger.warning(
                    "%d assessment(s) of %s not carried over: the finding or "
                    "the record changed during the read",
                    len(skipped),
                    project_uuid,
                )
            carried.extend(carry for carry in group if carry.target in saved)
        if carried:
            logger.info(
                "Carried %d assessment(s) of %s over to the findings that "
                "replaced theirs (%d onto a recreated component, unchanged; "
                "the others pending review)",
                len(carried),
                project_uuid,
                sum(1 for carry in carried if carry.recreated),
            )
        record_carry_over(plan, carried, has_source_value=has_source_value)
        await self._settle_earlier_carries(plan)
        return plan

    async def _settle_earlier_carries(self, plan: Any) -> None:
        """Bring carries of earlier reads in line with today's rules; every
        read, idempotent.

        - A carry onto a recreated component that an earlier build marked
          for review, untouched since, gets its value back without the
          marker (origin ``carried-over-recreated``).
        - The record of a gone finding whose successor has an approved
          assessment of its own is superseded, so it is no carry candidate
          at the next recreation.
        """
        project_uuid = plan.project_uuid
        # Either kind of carry: later builds carry a marked value on
        # unchanged (``carried-over-recreated``).
        # Still the carried value: every revision since the last carry is a
        # carry or an automatic write that changed only historical blocks.
        carried_last = await asyncio.to_thread(
            self.assessment_outbox.keys_untouched_since_carry,
            project_uuid,
            [ORIGIN_CARRIED_OVER, ORIGIN_CARRIED_OVER_RECREATED],
            list(AUTOMATIC_ORIGINS),
        )
        kept: dict[str, int] = {}
        reviews = plan_recreated_reviews(
            project_uuid,
            plan.presence.rows,
            plan.records,
            plan.reported,
            carried_last,
            kept=kept,
        )
        if kept:
            # Why marked carries keep their marker: a person saved since, or
            # the chain does not lead back to an approved value.
            logger.info(
                "Kept the review marker of carried assessments of %s: %s",
                project_uuid,
                ", ".join(
                    f"{reason}={count}" for reason, count in sorted(kept.items())
                ),
            )
        self.recreated_review_kept[project_uuid] = dict(sorted(kept.items()))
        if reviews:
            entries = await self.persist_assessment_updates(
                [
                    {
                        "project_uuid": key[0],
                        "component_uuid": key[1],
                        "vulnerability_uuid": key[2],
                        "state": value["state"],
                        "details": value["details"],
                        "suppressed": value["suppressed"],
                    }
                    for key, value, _revision in reviews
                ],
                origin=ORIGIN_CARRIED_OVER_RECREATED,
                author=None,
                replace=True,
                expected_records={key: revision for key, _value, revision in reviews},
                skip_changed=True,
            )
            if entries:
                logger.info(
                    "Took back the review marker of %d assessment(s) of %s "
                    "carried onto recreated components",
                    len(entries),
                    project_uuid,
                )
        stale = own_assessments_to_supersede(
            project_uuid, plan.presence.rows, plan.records
        )
        if stale:
            superseded = await asyncio.to_thread(
                self.assessment_outbox.supersede_many, stale
            )
            if superseded:
                logger.info(
                    "Superseded %d record(s) of gone findings of %s whose "
                    "successor has an approved assessment of its own",
                    len(superseded),
                    project_uuid,
                )
