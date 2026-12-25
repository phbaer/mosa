"""Decision scopes of a vulnerability group (ADR 0033).

A team records one assessment for all versions. A team block that carries
``[Decides Versions: <version ids>]`` decides only the versions it lists; a
block without the tag decides every version. For a version V, a team's
decision is its block that lists V, else its block without coverage.

A version that has a block listing it is a dedicated scope: its findings are
judged by the decisive blocks for it. All other versions form the base scope,
as before. The lifecycle rules run inside each scope and the scopes are
combined (``combine_lifecycles``): the group state is the worst of its
versions' states.

The tag is ``[Decides Versions: <ids>]``, listing project version ids (``project_uuid``). A name that matches a
version's label is accepted as well, for text written before ids were used.

The web client derives scopes the same way (``assessmentScopes.ts``); both are
tested against ``frontend/src/lib/__tests__/fixtures/assessment_scope_cases.json``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .ssvc_services import strip_details as strip_ssvc_details

BASE = "base"

# Blocks start at ``--- [Team:``; the header is the block's first line.
_BLOCK_START = re.compile(r"(?=---\s*\[Team:)")
_TEAM = re.compile(r"\[Team: ([^\]]*)\]")
_COVERAGE = re.compile(r"\[Decides Versions: ([^\]]*)\]")
_HISTORICAL = re.compile(r"\[Historical: yes\]")
_TRAILING_PENDING = re.compile(r"\n[^\S\n]*\[Status: Pending Review\]\s*$")
_IGNORED_FOR_UNTOUCHED = re.compile(
    r"\[(?:Version Coverage|Status: Pending Review)[^\]]*\]"
)

PENDING_REVIEW_MARKER = "[Status: Pending Review]"


def has_pending_review_marker(details: str) -> bool:
    """Whether an assessment text waits for review: the marker outside the
    SSVC details. The web client reads it the same way
    (``hasPendingReviewMarker`` in assessmentScopes.ts)."""
    return PENDING_REVIEW_MARKER in details and PENDING_REVIEW_MARKER in strip_ssvc_details(details)


def _state(instance: Mapping[str, Any]) -> str:
    return str(instance.get("analysis_state") or instance.get("analysisState") or "NOT_SET")


def _details(instance: Mapping[str, Any]) -> str:
    return str(instance.get("analysis_details") or instance.get("analysisDetails") or "")


def is_untouched(instance: Mapping[str, Any]) -> bool:
    """No state and no text other than the coverage and pending tags: a
    finding nobody assessed yet (a new or inherited finding)."""
    if _state(instance) != "NOT_SET":
        return False
    return not _IGNORED_FOR_UNTOUCHED.sub("", _details(instance)).strip()


def _version_key(version: Mapping[str, Any], instance: Mapping[str, Any]) -> str:
    return str(
        instance.get("project_uuid")
        or version.get("project_uuid")
        or version.get("project_version")
        or version.get("version")
        or ""
    )


def finding_key(instance: Mapping[str, Any]) -> str:
    return ":".join(
        str(instance.get(name) or "")
        for name in ("project_uuid", "component_uuid", "vulnerability_uuid")
    )


@dataclass(frozen=True)
class Version:
    """A project version as coverage names it: its id and its label."""

    key: str
    label: str | None = None

    def covered_by(self, coverage: Iterable[str]) -> bool:
        for item in coverage:
            if item == self.key:
                return True
            if self.label and item.casefold() == self.label.casefold():
                return True
        return False


@dataclass
class _Block:
    index: int
    team: str
    coverage: tuple[str, ...]
    historical: bool
    text: str


def coverage_of(value: str | None) -> tuple[str, ...]:
    """The version ids (or legacy labels) a coverage tag lists."""
    return tuple(item.strip() for item in str(value or "").split(",") if item.strip())


def _team_key(team: str) -> str:
    return " ".join(team.split()).casefold()


def _split_blocks(details: str) -> tuple[str, list[_Block]]:
    """The text ahead of the team blocks, and the blocks in order. Joined
    again, the parts give the same text."""
    parts = _BLOCK_START.split(details)
    head = parts[0]
    blocks: list[_Block] = []
    for index, text in enumerate(parts[1:]):
        header = text.split("\n", 1)[0]
        team = _TEAM.search(header)
        coverage = _COVERAGE.search(header)
        blocks.append(
            _Block(
                index=index,
                team=team.group(1).strip() if team else "",
                coverage=coverage_of(coverage.group(1)) if coverage else (),
                historical=bool(_HISTORICAL.search(header)),
                text=text,
            )
        )
    return head, blocks


def _decisive_of(blocks: list[_Block], version: Version) -> set[int]:
    """Indexes of the blocks that decide ``version``. A team's block that lists
    the version wins over its block without coverage."""
    listed: dict[str, int] = {}
    for block in blocks:
        if block.historical or not block.coverage or not version.covered_by(block.coverage):
            continue
        listed.setdefault(_team_key(block.team), block.index)
    decisive: set[int] = set()
    for block in blocks:
        if block.historical:
            decisive.add(block.index)
        elif block.coverage:
            if listed.get(_team_key(block.team)) == block.index:
                decisive.add(block.index)
        elif _team_key(block.team) not in listed:
            decisive.add(block.index)
    return decisive


def decisive_details(details: str, version: Version) -> str:
    """The assessment text ``version`` is judged by: the blocks that decide it.
    Text without coverage tags is returned unchanged."""
    head, blocks = _split_blocks(details)
    if not any(block.coverage for block in blocks):
        return details
    decisive = _decisive_of(blocks, version)
    result = head + "".join(block.text for block in blocks if block.index in decisive)
    # The pending marker belongs to the finding, not to the last block.
    marker = _TRAILING_PENDING.search(details)
    if marker and not _TRAILING_PENDING.search(result):
        result = f"{result.rstrip()}\n\n{PENDING_REVIEW_MARKER}"
    return result


def records_version(details: str, version: Version) -> bool:
    """Whether a finding's text holds a current block that lists ``version``."""
    _head, blocks = _split_blocks(details)
    return any(
        not block.historical and block.coverage and version.covered_by(block.coverage)
        for block in blocks
    )


def unlisted_records(details: str, version: Version) -> list[tuple[str, str]]:
    """The team and coverage of each current dedicated block that does not
    list ``version``: a finding of that version does not hold such a block."""
    _head, blocks = _split_blocks(details)
    return [
        (block.team, ", ".join(block.coverage))
        for block in blocks
        if not block.historical and block.coverage and not version.covered_by(block.coverage)
    ]


def listed_records(details: str, version: Version) -> list[tuple[str, str]]:
    """The team and coverage of each current dedicated block that lists
    ``version``."""
    _head, blocks = _split_blocks(details)
    return [
        (block.team, ", ".join(block.coverage))
        for block in blocks
        if not block.historical and block.coverage and version.covered_by(block.coverage)
    ]


def duplicate_listing(details: str) -> str | None:
    """The team whose current blocks list one version twice, if any."""
    _head, blocks = _split_blocks(details)
    listed: dict[str, set[str]] = {}
    for block in blocks:
        if block.historical or not block.coverage:
            continue
        seen = listed.setdefault(_team_key(block.team), set())
        versions = {item.casefold() for item in block.coverage}
        if seen & versions:
            return block.team
        seen |= versions
    return None


def record_reason(details: str, version: Version) -> str | None:
    """The reason of a dedicated scope: the first line of the body of the
    block that lists the version."""
    _head, blocks = _split_blocks(details)
    for block in blocks:
        if block.historical or not block.coverage or not version.covered_by(block.coverage):
            continue
        body = block.text.split("\n", 1)[1] if "\n" in block.text else ""
        for line in body.splitlines():
            if line.strip():
                return line.strip()
    return None


@dataclass
class Scope:
    name: str
    label: str | None = None
    # The reason a dedicated scope's record gives; None for base.
    reason: str | None = None
    versions: list[dict[str, Any]] = field(default_factory=list)
    instances: list[dict[str, Any]] = field(default_factory=list)

    @property
    def pending(self) -> bool:
        return any(has_pending_review_marker(_details(i)) for i in self.instances)


@dataclass
class ScopeView:
    scopes: list[Scope]
    version_scopes: dict[str, str]

    @property
    def has_dedicated(self) -> bool:
        return any(s.name != BASE for s in self.scopes)

    @property
    def primary(self) -> Scope | None:
        """``base`` when it has findings, else the scope with the most
        findings (label order breaks ties)."""
        base = next((s for s in self.scopes if s.name == BASE and s.instances), None)
        if base is not None:
            return base
        ranked = sorted(
            (s for s in self.scopes if s.instances),
            key=lambda s: (-len(s.instances), (s.label or "").casefold()),
        )
        return ranked[0] if ranked else None


def assessment_scopes(group: Mapping[str, Any]) -> ScopeView:
    """The scopes of ``group``: a version with a block that lists it is a
    scope of its own; the other versions form the base scope."""
    by_version: dict[str, tuple[dict[str, Any], list[dict[str, Any]]]] = {}
    for affected in group.get("affected_versions") or []:
        for instance in affected.get("components") or []:
            if not isinstance(instance, dict):
                continue
            key = _version_key(affected, instance)
            by_version.setdefault(key, (affected, []))[1].append(instance)

    scopes: dict[str, Scope] = {BASE: Scope(name=BASE)}
    version_scopes: dict[str, str] = {}
    for key, (affected, instances) in by_version.items():
        label = affected.get("project_version") or affected.get("version")
        version = Version(key, label)
        version_entry = {"project_uuid": key, "version": label}
        dedicated = [i for i in instances if records_version(_details(i), version)]
        if dedicated:
            reason = next(
                (r for r in (record_reason(_details(i), version) for i in dedicated) if r),
                None,
            )
            scope = scopes.setdefault(key, Scope(name=key, label=label, reason=reason))
            if reason and scope.reason is None:
                scope.reason = reason
        else:
            scope = scopes[BASE]
        version_scopes[key] = scope.name
        scope.versions.append(version_entry)
        scope.instances.extend(instances)

    ordered = [scopes.pop(BASE)] + sorted(
        scopes.values(), key=lambda s: (s.label or "").casefold()
    )
    return ScopeView(scopes=ordered, version_scopes=version_scopes)


def has_dedicated_records(group: Mapping[str, Any]) -> bool:
    """Whether any version of ``group`` has a dedicated record."""
    return assessment_scopes(group).has_dedicated


def scoped_group(group: Mapping[str, Any], instances: list[dict[str, Any]]) -> dict[str, Any]:
    """``group`` with only ``instances``, each judged by the blocks that decide
    its own version (``decisive_details``), for rules that run per scope."""
    wanted = {id(instance) for instance in instances}
    versions = []
    for affected in group.get("affected_versions") or []:
        components = []
        for component in affected.get("components") or []:
            if id(component) not in wanted:
                continue
            version = Version(_version_key(affected, component), affected.get("project_version") or affected.get("version"))
            text = _details(component)
            decided = decisive_details(text, version)
            if decided == text:
                components.append(component)
            else:
                components.append({**component, "analysis_details": decided, "analysisDetails": decided})
        if components:
            versions.append({**affected, "components": components})
    return {**group, "affected_versions": versions}


# Combined in this order (ADR 0010 section 5, kept by ADR 0033): a pending
# record is never ASSESSED, and is never Conflicting only because it differs
# from base.
def combine_lifecycles(lifecycles: list[str]) -> str:
    if "INCONSISTENT" in lifecycles:
        return "INCONSISTENT"
    if "INCOMPLETE" in lifecycles or (
        "OPEN" in lifecycles and any(value != "OPEN" for value in lifecycles)
    ):
        return "INCOMPLETE"
    if "NEEDS_APPROVAL" in lifecycles:
        return "NEEDS_APPROVAL"
    if all(value == "OPEN" for value in lifecycles):
        return "OPEN"
    if "ASSESSED_LEGACY" in lifecycles:
        return "ASSESSED_LEGACY"
    return "ASSESSED"
