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
    result = []
    for index, (revision, fields) in enumerate(zip(revisions, parsed, strict=True)):
        current = _teams(fields)
        withdrawn = []
        if index + 1 < len(parsed):
            previous = _teams(parsed[index + 1])
            for key, before in previous.items():
                if not before['reviewed_by']:
                    continue
                after = current.get(key)
                if (after is not None and before['reviewed_by'] == after['reviewed_by']
                        and before['reviewed_at_ms'] == after['reviewed_at_ms']):
                    continue
                withdrawn.append({
                    **_approval(before),
                    'reason': _reason(before, after, revision, fields),
                })
        result.append({
            **revision,
            'approvals': [_approval(team) for team in current.values() if team['reviewed_by']],
            'withdrawn_approvals': withdrawn,
        })
    return result


def current_reopening(revisions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Reasons in the current pending cycle; initial submissions are excluded."""
    if not revisions or not _fields(revisions[0])['pending_review']:
        return []
    annotated = with_approval_history(revisions)
    reasons = []
    for index, revision in enumerate(annotated):
        fields = _fields(revision)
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
        before = _fields(annotated[index + 1])
        if before['pending_review'] or not annotated[index + 1]['approvals'] or revision['withdrawn_approvals']:
            continue
        # A new submission can reopen the whole assessment while preserving
        # the approval of unchanged teams.
        changed = [label for key, label in {
            'free_text': 'shared rationale', 'rescored_score': 'CVSS score',
            'rescored_vector': 'CVSS vector', 'response': 'response',
            'suppressed': 'suppression', 'version_override': 'version override',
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
