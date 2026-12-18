"""Managed inventory results. Only synchronization materializes new matches."""

from collections.abc import Callable
from typing import Any

from .finding_composition import ProjectOwner, compose, is_direct
from .matching_service import MatchingService


class MatchPending(RuntimeError):
    """The managed inventory cannot yet be reviewed as a complete result."""

    def __init__(self) -> None:
        super().__init__(
            "Vulnerability matching is incomplete. Retry after synchronization."
        )


class FeedFindings:
    def __init__(
        self,
        matching: MatchingService,
        enabled: Callable[[], bool],
        *,
        current_bom: Callable[[str], dict | None],
        compare: Callable[[], bool] = lambda: False,
    ) -> None:
        self.matching = matching
        self.enabled = enabled
        self.current_bom = current_bom
        self.compare = compare

    def read(self, project: str, revision: str | None) -> dict | None:
        if revision is None:
            return None
        result = self.matching.store().matches.read(
            project, ProjectOwner.DEPENDENCY_TRACK, revision
        )
        if result is None or self.current_revision(project) != revision:
            return None
        return result

    def current_revision(self, project: str) -> str | None:
        inventory = self.matching.store().matches.inventory(project)
        return self.matching.revision(inventory) if inventory is not None else None

    def refresh(self, project: str) -> bool:
        """Return whether a scan ran. Retry once on change, never across deletion."""
        matches = self.matching.store().matches
        generation = matches.generation(project)
        for _ in range(2):
            if (
                not (self.enabled() or self.compare())
                or matches.generation(project) != generation
            ):
                return False
            token = matches.inventory(project)
            if token is None:
                return False
            revision = self.matching.revision(token)
            if self.matching.reusable(
                project, ProjectOwner.DEPENDENCY_TRACK, revision, generation
            ):
                if revision == self.current_revision(project):
                    # No new findings to announce or project metadata to rewrite.
                    return False
                continue
            bom = self.current_bom(project)
            if bom is None:
                return False
            result = self.matching.managed(
                project,
                bom,
                revision,
                lambda: self.current_revision(project),
                generation,
                token,
            )
            if result is not None and revision == self.current_revision(project):
                return True
        raise RuntimeError("Inventory or advisories changed during matching")

    def revision_marker(self) -> tuple[Any, ...]:
        return (self.matching.marker(), True) if self.enabled() else (False,)

    def origins(self, project: str, findings: list[dict]) -> list[dict]:
        if not self.enabled() or any(is_direct(finding) for finding in findings):
            return compose(findings, [], None)
        revision = self.current_revision(project)
        result = self.read(project, revision)
        if result is None:
            raise MatchPending()
        # Component placement only needs the BOM when there are feed findings.
        bom = self.current_bom(project) if result["findings"] else None
        if result["findings"] and bom is None:
            raise MatchPending()
        rows = compose(findings, result["findings"], bom)
        if result["revision"] != self.current_revision(project):
            raise MatchPending()
        return rows
