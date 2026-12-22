"""Read assessment histories and overlay local decisions on project findings."""

import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .assessment_outbox_services import (
    AssessmentKey,
    AssessmentOutboxStore,
)
from .finding_lifecycle_services import (
    FindingLifecycleStore,
)
from .local_store import (
    MISSING,
    LocalStore,
)
from .same_issue import unknown_component_records
from .source_assessments import (
    _get_analysis_suppressed,
)

logger = logging.getLogger(__name__)


def finding_analysis_key(
    project_uuid: str, finding: dict[str, Any]
) -> tuple[str, str, str] | None:
    component_uuid = (finding.get("component", {}) or {}).get("uuid")
    vulnerability_uuid = (finding.get("vulnerability", {}) or {}).get("uuid")
    if not component_uuid or not vulnerability_uuid:
        return None
    return project_uuid, component_uuid, vulnerability_uuid


@dataclass
class AssessmentReader:
    store: LocalStore
    assessment_outbox: AssessmentOutboxStore
    finding_lifecycle: FindingLifecycleStore
    stored_findings: Callable[[str], list[dict] | None]

    def project_analysis_reader(self, project_uuid: str) -> Callable[..., Any]:
        """Like ``_load_project_cache`` for the stored assessments of one
        project, but fetching everything not yet in memory with one query
        instead of one lookup per finding."""
        stored: dict[tuple[str, str], Any] | None = None

        def read(
            component_uuid: str,
            vulnerability_uuid: str,
            default: Any = None,
        ) -> Any:
            nonlocal stored
            if stored is None:
                try:
                    stored = self.store.read_project_analyses(project_uuid)
                except Exception as exc:
                    logger.warning(
                        "Failed to read stored assessments of %s: %s",
                        project_uuid,
                        exc,
                    )
                    stored = {}
            value = stored.get((component_uuid, vulnerability_uuid), MISSING)
            return default if value is MISSING else value

        return read

    def get_assessment_history(
        self,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
        *,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        return self.assessment_outbox.list_revisions(
            (project_uuid, component_uuid, vulnerability_uuid),
            limit=limit,
            include_approvals=True,
        )

    def unknown_component_records(self, project_uuid: str) -> dict[str, dict[str, Any]]:
        """Per vulnerability of a project version: the assessed gone findings
        whose component mosa never knew, and the findings of the same
        vulnerability reported now (``same_issue.unknown_component_records``)."""
        rows = self.finding_lifecycle.presence(project_uuid)
        return unknown_component_records(
            rows,
            lambda row: self.assessment_outbox.get_overlay(
                (project_uuid, row["component_uuid"], row["vulnerability_uuid"])
            ),
        )

    def get_ticket_histories(self) -> dict[AssessmentKey, list[dict[str, Any]]]:
        """The versions of every assessment that ever named a ticket."""
        return self.assessment_outbox.list_ticket_histories()

    def get_assessment_fields(
        self,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
    ) -> dict[str, Any] | None:
        """The assessment of a finding as atomic fields; ``None`` when the
        finding has no local record."""
        return self.assessment_outbox.get_fields(
            (project_uuid, component_uuid, vulnerability_uuid)
        )

    def get_assessment_overlay(
        self,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
    ) -> dict[str, Any] | None:
        key = (project_uuid, component_uuid, vulnerability_uuid)
        overlay = self.assessment_outbox.get_overlay(key)
        if overlay is None:
            return None
        if (
            int(overlay.get("revision") or 0) == 0
            and overlay.get("sync_status") == "synced"
        ):
            # Adopted from the source and never changed here: the imported
            # analysis is the same value and carries the source's other
            # fields (justification, response, comments) as well.
            return None
        fields = self._overlay_fields(overlay)
        remote = overlay.get("remote")
        if remote is not None and overlay.get("sync_status") in ("pending", "error"):
            # What the source holds while the local value waits for export.
            fields["mosaRemote"] = {
                "analysisState": remote["state"],
                "analysisDetails": remote["details"],
                "isSuppressed": remote["suppressed"],
            }
        gone = self.finding_lifecycle.gone_row(key)
        if gone is not None:
            # The source no longer reports the finding: why, and where its
            # assessment went.
            fields["mosaGoneReason"] = gone.get("gone_reason")
            fields["mosaSupersededBy"] = gone.get("successor_component_uuid")
        return fields

    @staticmethod
    def _overlay_fields(overlay: dict[str, Any]) -> dict[str, Any]:
        return {
            "analysisState": overlay.get("analysisState") or "NOT_SET",
            "analysisDetails": overlay.get("analysisDetails") or "",
            "isSuppressed": bool(overlay.get("isSuppressed", False)),
            "mosaRevision": int(overlay.get("revision") or 0),
            "mosaSyncStatus": overlay.get("sync_status") or "synced",
            "mosaUpdateId": overlay.get("update_id"),
            "mosaSyncError": overlay.get("last_error"),
        }

    def get_cached_assessments(
        self, instances: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """The stored assessment of each finding, looked up by its
        project/component/vulnerability identity only.

        Reads local state without fetching Dependency-Track. Use this, never
        caller-supplied text, as the base of a write.
        """
        finding_analyses: dict[str, dict[tuple[str, str, str], dict]] = {}
        readers: dict[str, Callable[..., Any]] = {}
        result = []
        for instance in instances:
            key = tuple(
                instance[name]
                for name in ("project_uuid", "component_uuid", "vulnerability_uuid")
            )
            analysis = self.get_assessment_overlay(*key)
            recorded = analysis is not None
            if analysis is None:
                if key[0] not in readers:
                    readers[key[0]] = self.project_analysis_reader(key[0])
                analysis = readers[key[0]](key[1], key[2], None)
            if analysis is None:
                project_uuid = key[0]
                if project_uuid not in finding_analyses:
                    findings = self.stored_findings(project_uuid) or []
                    finding_analyses[project_uuid] = {
                        finding_analysis_key(project_uuid, finding): finding.get(
                            "analysis"
                        )
                        or {}
                        for finding in findings
                    }
                analysis = finding_analyses[project_uuid].get(key, {})
            result.append(
                {
                    "state": str(
                        analysis.get("analysisState")
                        or analysis.get("analysis_state")
                        or analysis.get("state")
                        or "NOT_SET"
                    ),
                    "details": analysis.get("analysisDetails")
                    or analysis.get("analysis_details")
                    or "",
                    "suppressed": _get_analysis_suppressed(analysis),
                    "revision": int(analysis.get("mosaRevision") or 0),
                    "sync_status": analysis.get("mosaSyncStatus") or "synced",
                    # Whether mosa holds a record of the finding, as opposed
                    # to a value read from the source's findings.
                    "recorded": recorded,
                }
            )
        return result

    def get_cached_assessment_details(
        self, instances: list[dict[str, Any]]
    ) -> list[str]:
        """Read trusted metadata without fetching Dependency-Track on the write path."""
        return [
            assessment["details"]
            for assessment in self.get_cached_assessments(instances)
        ]

    @staticmethod
    def snapshot_row(row: dict) -> dict:
        analysis = row.get("analysis")
        if not isinstance(analysis, dict) or "mosaSyncStatus" not in analysis:
            return row
        stable = analysis.copy()
        for field in ("mosaSyncStatus", "mosaUpdateId", "mosaSyncError", "mosaRemote"):
            stable.pop(field, None)
        return {**row, "analysis": stable}

    def overlay_local_analysis(
        self,
        project_uuid: str,
        findings: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        if not findings:
            return findings

        read_analysis = self.project_analysis_reader(project_uuid)
        for finding in findings:
            component = finding.get("component", {})
            vulnerability = finding.get("vulnerability", {})
            comp_uuid = component.get("uuid")
            vuln_uuid = vulnerability.get("uuid")
            if comp_uuid and vuln_uuid:
                analysis = self.get_assessment_overlay(
                    project_uuid, comp_uuid, vuln_uuid
                )
                if analysis is None:
                    analysis = read_analysis(comp_uuid, vuln_uuid, None)
                if analysis is None:
                    analysis = self.assessment_outbox.pending_analysis(
                        (project_uuid, comp_uuid, vuln_uuid)
                    )
                if analysis is not None:
                    finding["analysis"] = analysis
        return findings
