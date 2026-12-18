"""Read-only approval provenance derived from immutable assessment revisions."""

from typing import Any

from .assessment_model import parse_assessment


def _fields(revision: dict[str, Any]) -> dict[str, Any]:
    return parse_assessment(
        revision['analysisState'], revision['analysisDetails'], revision['isSuppressed']
    )


def _teams(fields: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        team['team'].strip().casefold(): team
        for team in fields['teams'] if not team['historical']
    }


def _approval(team: dict[str, Any]) -> dict[str, Any]:
    return {
        'team': team['team'],
        'reviewer': team['reviewed_by'],
        'reviewed_at_ms': team['reviewed_at_ms'],
    }


def _reason(before: dict[str, Any], after: dict[str, Any] | None,
            revision: dict[str, Any], fields: dict[str, Any]) -> str:
    if revision["origin"] == "assessment-inventory-changed":
        return "Assessment changed: direct project inventory or dependency paths."
    if after is None:
        return ('Assessment cleared.' if revision['origin'] == 'assessment-deletion'
                else 'Team assessment removed or made historical.')
    if after['reviewed_by']:
        return 'Replaced by a new approval.'
    request = next((request for request in fields.get('changes_requested', [])
                    if request['team'].casefold() == before['team'].casefold()), None)
    if request:
        return f"Changes requested: {request['rationale']}"
    labels = {
        'state': 'decision', 'justification': 'justification', 'details': 'rationale',
        'rescored_score': 'CVSS score', 'rescored_vector': 'CVSS vector',
        'ssvc': 'SSVC', 'ssvc_details': 'SSVC rationale', 'copied_from': 'assessment source',
    }
    changed = [label for key, label in labels.items() if before.get(key) != after.get(key)]
    if changed:
        return f"Assessment changed: {', '.join(changed)}."
    return 'Approval removed; no reason recorded.'


def with_approval_history(revisions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Annotate newest-first revisions using their immediate predecessor.

    Callers load one extra predecessor before slicing the requested window.
    Attribution is never inferred from an assessor or revision author.
    """
    parsed = [_fields(revision) for revision in revisions]
    return _annotate(revisions, parsed)


def _same_approval(before: dict[str, Any] | None, after: dict[str, Any] | None) -> bool:
    return (before is not None and after is not None
            and before['reviewed_by'] == after['reviewed_by']
            and before['reviewed_at_ms'] == after['reviewed_at_ms'])


def _annotate(revisions: list[dict[str, Any]], parsed: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result = []
    previous = {}
    # Compare in chronological order, including the predecessor outside the window.
    for revision, fields in zip(reversed(revisions), reversed(parsed), strict=True):
        current = _teams(fields)
        approvals = []
        added = []
        withdrawn = []
        for key, team in current.items():
            if not team['reviewed_by']:
                continue
            approval = _approval(team)
            approvals.append(approval)
            if not _same_approval(previous.get(key), team):
                added.append(approval)
        for key, before in previous.items():
            if not before['reviewed_by']:
                continue
            after = current.get(key)
            if _same_approval(before, after):
                continue
            withdrawn.append({
                **_approval(before),
                'reason': _reason(before, after, revision, fields),
            })
        result.append({
            **revision,
            'approvals': approvals,
            'new_approvals': added,
            'withdrawn_approvals': withdrawn,
        })
        previous = current
    result.reverse()
    return result


def current_reopening(revisions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Reasons in the current pending cycle; initial submissions are excluded."""
    parsed = []
    for revision in revisions:
        parsed.append(_fields(revision))
        if not parsed[-1]['pending_review']:
            break
    if not parsed or not parsed[0]['pending_review']:
        return []
    annotated = _annotate(revisions[:len(parsed)], parsed)
    reasons = []
    for index, revision in enumerate(annotated):
        fields = parsed[index]
        if not fields['pending_review']:
            break
        for approval in revision['withdrawn_approvals']:
            if approval['reason'] == 'Replaced by a new approval.':
                continue
            code = next((code for prefix, code in {
                'Assessment changed:': 'assessment_changed', 'Assessment cleared.': 'assessment_cleared',
                'Team assessment removed': 'team_removed', 'Changes requested:': 'changes_requested',
            }.items() if approval['reason'].startswith(prefix)), 'unknown')
            reasons.append({**approval, 'reason_code': code, 'author': revision['author'], 'created_at': revision['created_at']})
        if index + 1 >= len(annotated):
            continue
        before = parsed[index + 1]
        if before['pending_review'] or not annotated[index + 1]['approvals'] or revision['withdrawn_approvals']:
            continue
        # A new submission can reopen the whole assessment while preserving
        # the approval of unchanged teams.
        changed = [label for key, label in {
            'free_text': 'shared rationale', 'rescored_score': 'CVSS score',
            'rescored_vector': 'CVSS vector', 'response': 'response',
            'suppressed': 'suppression',
        }.items() if fields.get(key) != before.get(key)]
        previous_teams = _teams(before)
        current_teams = _teams(fields)
        added_teams = [team['team'] for key, team in current_teams.items()
                       if key not in previous_teams and team['state'] != 'NOT_SET']
        if added_teams:
            changed.append('team assessment added')
        for key in sorted(previous_teams.keys() & current_teams.keys()):
            for field, label in {
                'assigned': 'assignment', 'ticket': 'ticket',
                'evidence_reviewed': 'evidence review', 'version_coverage': 'version coverage',
            }.items():
                if previous_teams[key].get(field) != current_teams[key].get(field) and label not in changed:
                    changed.append(label)
        reasons.append({
            'team': added_teams[0] if len(added_teams) == 1 else 'General', 'reviewer': None, 'reviewed_at_ms': None,
            'reason': (f"New team assessment: {', '.join(added_teams)}." if changed == ['team assessment added']
                       else f"Assessment changed: {', '.join(changed)}." if changed else 'Assessment resubmitted for review.'),
            'reason_code': 'assessment_changed' if changed else 'resubmitted',
            'author': revision['author'], 'created_at': revision['created_at'],
        })
    return reasons
