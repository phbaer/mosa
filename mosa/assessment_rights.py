"""What a save may change of a finding's stored assessment, by role.

A client sends the whole assessment of a vulnerability, as fields or as text.
The client only offers what the user may change, but the server decides: these
rules compare the new text with the stored one of each finding.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .assessment_model import render_team_block, without_tags
from .logic import (
    RE_SCORE,
    RE_VECTOR,
    _attribution,
    _block_identity,
    _record_key,
    _same_assessment,
    _team_block_spans,
    active_assessment_block,
    parse_assessment_blocks,
    replace_assessment_block,
)


def is_reviewer(role: str | None) -> bool:
    return str(role or "").upper() == "REVIEWER"


def _current(details: str) -> dict[str, dict[str, Any]]:
    return {
        _block_identity(block["team"], block.get("decides_versions")): block
        for block in parse_assessment_blocks(details)[1]
        if not block.get("historical")
    }


def approved_global(details: str) -> bool:
    """Whether the stored text has a Global decision that a reviewer approved."""
    block = _current(details).get("general")
    return bool(
        block and block.get("reviewer") and (block.get("state") or "NOT_SET") != "NOT_SET"
    )


def _own_name(author: Any, user: str) -> bool:
    """The user, or an agent that states the user it works for ("ana (via bot)")."""
    name = str(author or "")
    return name == user or name.startswith(f"{user} (via ")


def with_true_attribution(
    details: str, base: str, stored: Iterable[str], user: str
) -> str:
    """``details`` in which every assessment names who made it.

    An assessment that differs from the finding's stored one was made by the
    user who saves it, whatever the client says. The same assessment of
    another finding in the save (``stored``) keeps its author: a save that
    makes findings agree copies it. A historical record that no finding has,
    neither as a record nor as the current assessment it was, is left out.
    """
    before = _current(base)
    known_blocks = [
        block for text in {base, *stored} for block in parse_assessment_blocks(text)[1]
    ]
    known = {_record_key(block) for block in known_blocks}

    spans = _team_block_spans(details)
    for start, end, _key, historical in reversed(spans):
        if not historical:
            continue
        block = parse_assessment_blocks(details[start:end])[1]
        if block and _record_key(block[0]) not in known:
            details = details[:start] + details[end:]

    for identity, block in _current(details).items():
        old = before.get(identity)
        if old is not None and _same_assessment(old, block):
            # The author and date of an unchanged assessment are the stored ones,
            # also when only its ticket or evidence changed.
            if _attribution(block) == _attribution(old) or _own_name(block.get("user"), user):
                continue
            changed = {**block, "user": old.get("user"), "timestamp": old.get("timestamp")}
        elif _own_name(block.get("user"), user) or any(
            _attribution(other) == _attribution(block) and _same_assessment(other, block)
            for other in known_blocks
        ):
            continue
        else:
            changed = {**block, "user": user}
        details = replace_assessment_block(
            details, block["team"], render_team_block(changed), coverage=block.get("decides_versions")
        )
    return details


def _shared_rescoring(details: str) -> str:
    spans = _team_block_spans(details)
    shared = details[: spans[0][0]] if spans else details
    return " ".join(
        match.group(0) for match in (RE_SCORE.search(shared), RE_VECTOR.search(shared)) if match
    )


def _with_shared_rescoring(details: str, tags: str) -> str:
    if _shared_rescoring(details) == tags:
        return details
    spans = _team_block_spans(details)
    end = spans[0][0] if spans else len(details)
    shared = without_tags(RE_VECTOR.pattern, RE_SCORE.sub("", details[:end])).strip()
    return "\n\n".join(part for part in (tags, shared, details[end:].strip()) if part)


def keep_reviewer_decisions(details: str, base: str, *, saved_team: str | None) -> str:
    """``details`` as someone who is not a reviewer may save it: the finding's
    rescoring stays as stored, and so does its Global assessment, unless the
    save is a Global one (which then waits for review)."""
    details = _with_shared_rescoring(details, _shared_rescoring(base))
    before = _current(base)
    general_saved = (saved_team or "General").strip().casefold() == "general"
    for identity, block in _current(details).items():
        old = before.get(identity)
        if identity == "general" and not general_saved and old is not None:
            stored = active_assessment_block(base, "General")
            if stored and stored.strip() != (active_assessment_block(details, "General") or "").strip():
                details = replace_assessment_block(details, block["team"], stored)
            continue
        rescoring = {name: old.get(name) if old else None for name in ("rescored", "vector")}
        if any(block.get(name) != value for name, value in rescoring.items()):
            details = replace_assessment_block(
                details, block["team"], render_team_block({**block, **rescoring}),
                coverage=block.get("decides_versions"),
            )
    return details
