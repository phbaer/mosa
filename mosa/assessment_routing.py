"""Resolve assessment destinations once per version and batch (ADR 0038)."""

from collections import defaultdict
from collections.abc import Callable, Iterable
from enum import StrEnum
from typing import Any

from .assessment_outbox_services import AssessmentKey
from .finding_composition import FOUND_BY, FindingOrigin, is_direct


class Destination(StrEnum):
    LOCAL = "local"
    SOURCE = "source"
    UNKNOWN = "unknown"


class AssessmentRoutingService:
    def __init__(
        self, read: Callable[[str], list[dict[str, Any]] | None],
        known: Callable[[str, set[str]], set[AssessmentKey]],
    ) -> None:
        self.read = read
        self.known = known

    def classify(
        self, keys: Iterable[AssessmentKey], *, enabled: bool, uncertain: set[AssessmentKey] | None = None,
    ) -> dict[AssessmentKey, Destination]:
        projects = defaultdict(set)
        result = {}
        for key in keys:
            projects[key[0]].add(key)
        for project, requested in projects.items():
            known = self.known(project, {key[2] for key in requested})
            generated = {key[2] for key in known}
            for key in requested:
                if key in known:
                    result[key] = Destination.LOCAL
                elif enabled or key[2] in generated or key in (uncertain or ()):
                    result[key] = Destination.UNKNOWN
                else:
                    result[key] = Destination.SOURCE
            if not enabled and not known and not requested.intersection(uncertain or ()):
                continue
            findings = self.read(project)
            for finding in findings or ():
                vulnerability = finding.get("vulnerability") or {}
                key = (project, (finding.get("component") or {}).get("uuid"), vulnerability.get("uuid"))
                if key in requested:
                    local = finding.get(FOUND_BY) == [FindingOrigin.FEEDS] and not is_direct(finding)
                    result[key] = Destination.LOCAL if local else Destination.SOURCE
        return result
