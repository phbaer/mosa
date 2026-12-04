import pytest

from mosa.assessment_history import with_approval_history
from mosa.assessment_outbox_services import AssessmentOutboxStore
from mosa.assessment_review import with_changes_requests


APPROVED = ('--- [Team: Core] [State: NOT_AFFECTED] [Assessed By: alice] '
            '[Reviewed By: rita] [Reviewed At: 1794900000000] ---\nNot reachable.')
DRAFT = APPROVED.replace(' [Reviewed By: rita] [Reviewed At: 1794900000000]', '')


def revision(text, **extra):
    return dict(analysisState='NOT_AFFECTED', analysisDetails=text,
                isSuppressed=False, origin='individual-assessment', author='alice', **extra)


@pytest.mark.parametrize(('text', 'origin', 'reason'), [
    (DRAFT.replace('Not reachable.', 'Now reachable.'), 'individual-assessment', 'Assessment changed: rationale.'),
    ('', 'assessment-deletion', 'Assessment cleared.'),
    (APPROVED.replace('---\n', '[Historical: yes] ---\n'), 'bulk-workflow', 'Team assessment removed or made historical.'),
    (DRAFT, 'import', 'Approval removed; no reason recorded.'),
    (APPROVED.replace('rita', 'sam'), 'assessment-approval', 'Replaced by a new approval.'),
])
def test_withdrawal_identifies_previous_reviewer_and_cause(text, origin, reason):
    after = revision(text)
    after['origin'] = origin
    result = with_approval_history([after, revision(APPROVED)])
    assert result[0]['withdrawn_approvals'] == [{
        'team': 'Core', 'reviewer': 'rita', 'reviewed_at_ms': 1794900000000, 'reason': reason,
    }]
    assert result[1]['approvals'][0]['reviewer'] == 'rita'


def test_kept_approval_is_not_withdrawn_and_assessor_is_not_an_approver():
    result = with_approval_history([revision(APPROVED), revision(APPROVED), revision(DRAFT)])
    assert all(not item['withdrawn_approvals'] for item in result)
    assert result[-1]['approvals'] == []


def test_records_request_rationale_when_review_is_removed():
    text = with_changes_requests(DRAFT, [{
        'team': 'Core', 'rationale': 'Check the entry point.', 'reviewer': 'sam',
        'requested_at_ms': 1794900000001,
    }])
    result = with_approval_history([revision(text), revision(APPROVED)])
    assert result[0]['withdrawn_approvals'][0]['reason'] == 'Changes requested: Check the entry point.'


def test_history_window_loads_predecessor_and_keeps_raw_history_unchanged(tmp_path):
    store = AssessmentOutboxStore(str(tmp_path / 'assessments.sqlite'))
    for text in [APPROVED, DRAFT]:
        store.enqueue_many([dict(project_uuid='p', component_uuid='c', vulnerability_uuid='v',
                                 state='NOT_AFFECTED', details=text, suppressed=False)], replace=True)
    raw = store.list_revisions(('p', 'c', 'v'), limit=1)
    enriched = store.list_revisions(('p', 'c', 'v'), limit=1, include_approvals=True)
    assert len(enriched) == 1
    assert enriched[0]['withdrawn_approvals'][0]['reviewer'] == 'rita'
    assert store.list_revisions(('p', 'c', 'v'), limit=1) == raw


def test_current_reopening_retains_cause_across_later_edits_and_stops_after_approval(tmp_path):
    store = AssessmentOutboxStore(str(tmp_path / 'reopened.sqlite'))
    key = ('p', 'c', 'v')

    def save(text):
        store.enqueue_many([dict(project_uuid='p', component_uuid='c', vulnerability_uuid='v',
                                 state='NOT_AFFECTED', details=text, suppressed=False)], replace=True, author='alice')

    pending = '\n\n[Status: Pending Review]'
    save(DRAFT + pending)
    assert store.list_current_reopenings(['p']) == {}  # First submission.
    save(APPROVED)
    save(DRAFT.replace('Not reachable.', 'New evidence.') + pending)
    # The first reason is older than the ordinary history window.
    for number in range(52):
        save(DRAFT.replace('Not reachable.', f'Later evidence {number}.') + pending)
    reasons = store.list_current_reopenings(['p'])[key]
    assert len(reasons) == 1
    assert reasons[0]['reason_code'] == 'assessment_changed'
    assert reasons[0]['reviewer'] == 'rita'
    assert reasons[0]['author'] == 'alice'
    assert store.list_current_reopenings(['another-project']) == {}
    save(APPROVED.replace('rita', 'sam'))
    assert store.list_current_reopenings(['p']) == {}
    save(DRAFT + pending)
    assert store.list_current_reopenings(['p'])[key][0]['reviewer'] == 'sam'


def test_reopening_with_kept_team_approval_reports_shared_changes():
    from mosa.assessment_history import current_reopening

    before = revision(APPROVED)
    before.update(author='rita', created_at='2026-11-17T10:00:00Z')
    after = {**before, 'analysisDetails': '[Response: UPDATE]\n\n' + APPROVED + '\n\n[Status: Pending Review]'}
    reasons = current_reopening([after, before])
    assert reasons[0]['reason'] == 'Assessment changed: response.'
    assert reasons[0]['reason_code'] == 'assessment_changed'
    assert reasons[0]['reviewer'] is None


@pytest.mark.parametrize(('text', 'origin', 'code'), [
    ('', 'assessment-deletion', 'assessment_cleared'),
    (APPROVED.replace('---\n', '[Historical: yes] ---\n'), 'bulk-workflow', 'team_removed'),
    (DRAFT, 'import', 'unknown'),
    (APPROVED, 'individual-assessment', 'resubmitted'),
])
def test_reopening_reason_categories(text, origin, code):
    from mosa.assessment_history import current_reopening

    before = {**revision(APPROVED), 'created_at': '2026-11-17T10:00:00Z'}
    after = {**revision(text + '\n\n[Status: Pending Review]'),
             'origin': origin, 'created_at': '2026-11-18T10:00:00Z'}
    assert current_reopening([after, before])[0]['reason_code'] == code


def test_reopening_names_the_team_that_added_an_assessment():
    from mosa.assessment_history import current_reopening

    before = {**revision(APPROVED), 'created_at': '2026-12-03T08:00:00Z'}
    after = {**revision(APPROVED + '\n\n--- [Team: InventoryTeam] [State: EXPLOITABLE] ---\nReachable.\n\n[Status: Pending Review]'),
             'created_at': '2026-12-03T09:00:00Z'}
    cause = current_reopening([after, before])[0]
    assert cause['reason'] == 'New team assessment: InventoryTeam.'
    assert cause['team'] == 'InventoryTeam'
    assert cause['reason_code'] == 'assessment_changed'
