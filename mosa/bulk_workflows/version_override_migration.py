"""Turn former version overrides into dedicated records (ADR 0033).

A version override marked a finding with ``[Version Override: <label>]`` and
``[Override Reason: <text>]`` ahead of its team blocks. This module is the
only reader of those tags. For every finding that carries them it lists, on
each current team block, the versions that shared the label, puts the reason
at the start of the block's text, and removes the tags.

Only findings that carry the tags change. A finding of an overridden version
without them stays as it is, so a gap or a disagreement the override rules
reported stays visible.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from ..assessment_scopes import duplicate_listing
from ..logic import _team_block_spans, calculate_aggregated_state
from .assessment_restore import selected_groups
from .base import BulkWorkflowContext, BulkWorkflowPlugin

_LABEL = re.compile(r"\[Version Override:\s*([A-Za-z0-9._+\- ]{1,40}?)\s*\]", re.IGNORECASE)
_REASON = re.compile(
    r"\[Override Reason:\s*((?:(?!---)[^\[\]\r\n]){1,200}?)\s*\]", re.IGNORECASE
)
# Words an override label could not be, so such a tag is only text.
_RESERVED = {"base", "ambiguous"}
_BLOCK_START = re.compile(r"---(?=\s*\[Team:)")
_IDENTITY = ("project_uuid", "component_uuid", "vulnerability_uuid")


def _details(instance: dict[str, Any]) -> str:
    return str(instance.get("analysis_details") or instance.get("analysisDetails") or "")


def _state(instance: dict[str, Any]) -> str:
    return str(instance.get("analysis_state") or instance.get("analysisState") or "NOT_SET")


def _head(details: str) -> str:
    match = _BLOCK_START.search(details)
    return details[: match.start()] if match else details


def _labels(details: str) -> dict[str, str]:
    """The override labels ahead of the blocks, casefolded to as written."""
    found: dict[str, str] = {}
    for match in _LABEL.finditer(_head(details)):
        label = " ".join(match.group(1).split())
        if label.casefold() not in _RESERVED:
            found.setdefault(label.casefold(), label)
    return found


def _with_record(details: str, versions: list[str], reason: str) -> str:
    """``details`` without the override tags, every current block without a
    version list naming ``versions`` and starting with ``reason``."""
    head = _head(details)
    rest = details[len(head):]
    head = _REASON.sub("", _LABEL.sub("", head)).strip()
    for start, end, _key, historical in reversed(_team_block_spans(rest)):
        block = rest[start:end]
        header_end = block.find("---", 3)
        if historical or header_end < 0:
            continue
        header, body = block[:header_end], block[header_end + 3 :]
        if "[Decides Versions:" in header:
            continue
        header = f"{header.rstrip()} [Decides Versions: {', '.join(versions)}] "
        if reason and not body.lstrip().startswith(reason):
            text = body.lstrip("\n")
            body = f"\n{reason}\n{text}" if text else f"\n{reason}"
        rest = f"{rest[:start]}{header}---{body}{rest[end:]}"
    return "\n\n".join(part for part in (head, rest.strip()) if part)


def _plan_group(group: dict[str, Any]) -> dict[str, Any] | None:
    findings: dict[str, list[dict[str, Any]]] = {}
    for affected in group.get("affected_versions") or []:
        for instance in affected.get("components") or []:
            if isinstance(instance, dict):
                key = str(instance.get("project_uuid") or affected.get("project_uuid") or "")
                findings.setdefault(key, []).append(instance)

    labels: dict[str, str] = {}
    versions_of: dict[str, list[str]] = {}
    reasons: dict[str, list[str]] = {}
    conflicting: list[str] = []
    for version, instances in sorted(findings.items()):
        found: dict[str, str] = {}
        for instance in instances:
            found.update(_labels(_details(instance)))
        if not found:
            continue
        if len(found) > 1 or not version:
            conflicting.append(version)
            continue
        ((key, label),) = found.items()
        labels.setdefault(key, label)
        versions_of.setdefault(key, []).append(version)
        for instance in instances:
            for match in _REASON.finditer(_head(_details(instance))):
                if match.group(1) not in reasons.setdefault(key, []):
                    reasons[key].append(match.group(1))

    changes = []
    sources = []
    for key, versions in versions_of.items():
        reason = "; ".join(sorted(reasons.get(key) or []))
        for version in versions:
            for instance in findings[version]:
                details = _details(instance)
                if not _labels(details):
                    continue
                migrated = _with_record(details, versions, reason)
                if duplicate_listing(migrated):
                    conflicting.append(version)
                    continue
                # A finding without a current block keeps the state it has.
                current = any(not h for _s, _e, _k, h in _team_block_spans(migrated))
                state = (
                    calculate_aggregated_state(migrated, version)
                    if current else _state(instance)
                )
                identity = {name: instance.get(name) for name in _IDENTITY}
                suppressed = bool(instance.get("is_suppressed"))
                sources.append(json.dumps([identity, details, _state(instance), suppressed]))
                changes.append((instance, {
                    **identity,
                    "state": state,
                    "details": migrated,
                    "suppressed": suppressed,
                    "justification": instance.get("justification"),
                }))
    if not changes and not conflicting:
        return None
    scopes = [
        f"{labels[key]} ({len(versions)} version{'' if len(versions) == 1 else 's'})"
        for key, versions in versions_of.items()
    ]
    return {
        "item": {
            "group_id": str(group.get("id") or ""),
            "title": group.get("title"),
            "severity": group.get("severity"),
            "scopes": scopes,
            "finding_count": len(changes),
            # Versions with two labels are left for a person.
            "conflicting_versions": len(set(conflicting)),
            "requires_review": True,
            "source_digest": hashlib.sha256(json.dumps(sorted(sources)).encode()).hexdigest(),
        },
        "changes": changes,
    }


def _preview(context: BulkWorkflowContext) -> dict[str, Any]:
    items = [plan["item"] for group in context.groups if (plan := _plan_group(group))]
    return {
        "items": items,
        "summary": {
            "groups": len(items),
            "findings": sum(item["finding_count"] for item in items),
        },
    }


def _payloads(context: BulkWorkflowContext, group_ids: list[str]):
    payloads = []
    skipped = {"missing_identity": 0}
    for group in selected_groups(context.groups, group_ids):
        for instance, payload in (_plan_group(group) or {}).get("changes", []):
            if all(payload[name] for name in _IDENTITY):
                payloads.append((instance, payload))
            else:
                skipped["missing_identity"] += 1
    return payloads, skipped


migrate_version_overrides_workflow = BulkWorkflowPlugin(
    id="migrate-version-overrides",
    label="Migrate version overrides",
    description=(
        "Turn former version overrides into dedicated assessments: each team block lists "
        "the versions and starts with the override reason."
    ),
    preview_builder=_preview,
    payload_builder=_payloads,
)
