import { effectScope, reactive } from 'vue'
import { afterEach, expect, it, vi } from 'vitest'
import type { Instance } from '../../types'
import { requestAssessmentChanges } from '../api'
import { useReviewRequests } from '../useReviewRequests'

vi.mock('../api', () => ({ requestAssessmentChanges: vi.fn() }))

function openDialog() {
    const context = reactive({
        taskId: 'task', groupId: 'group', reviewer: true, team: 'Core', busy: false,
        instances: [{
            finding_uuid: 'finding',
            analysis_details: '--- [Team: Core] [State: EXPLOITABLE] [Assessed By: analyst] ---\nDecision.\n[Status: Pending Review]',
        } as Instance],
        originals: { finding: { mosaRevision: 3 } },
    })
    const refresh = vi.fn(async () => {})
    const saved = vi.fn()
    const scope = effectScope()
    const dialog = scope.run(() => useReviewRequests(() => context, team => team, refresh, saved))!
    dialog.openReviewChangeAction('Core')
    return { context, dialog, refresh, saved, scope }
}

afterEach(() => vi.resetAllMocks())

it('shows the reason of the server when it refuses the request, also with 409, and does not call it a conflict', async () => {
    const { dialog, scope } = openDialog()
    const refusal = { response: { status: 409, data: { detail: 'The direct backend stores no assessments' } } }
    vi.mocked(requestAssessmentChanges).mockRejectedValueOnce(refusal)
    await dialog.submitRequestChanges('Explain')
    expect(dialog.requestChangesError.value).toBe('The direct backend stores no assessments')
    expect(dialog.requestChangesStale.value).toBe(false)
    scope.stop()
})

it('submits the revisions seen on opening and prevents retry after a conflict', async () => {
    const { context, dialog, scope } = openDialog()
    context.originals.finding.mosaRevision++
    vi.mocked(requestAssessmentChanges).mockRejectedValueOnce({ response: { status: 409 } })
    await dialog.submitRequestChanges('Explain')
    expect(dialog.requestChangesStale.value).toBe(true)
    await dialog.submitRequestChanges('Retry')
    expect(requestAssessmentChanges).toHaveBeenCalledExactlyOnceWith({
        task_id: 'task', group_id: 'group', team: 'Core', revisions: { finding: 3 }, rationale: 'Explain',
    })
    scope.stop()
})

it('ignores a late response without closing the next task’s dialog', async () => {
    const { context, dialog, refresh, saved, scope } = openDialog()
    vi.mocked(requestAssessmentChanges).mockResolvedValueOnce([])
    const pending = dialog.submitRequestChanges('Explain')
    context.taskId = 'next'
    expect(dialog.reviewRequest.value).toBeNull()
    dialog.openReviewChangeAction('Core')
    await pending
    expect(dialog.reviewRequest.value?.task_id).toBe('next')
    expect(refresh).not.toHaveBeenCalled()
    expect(saved).not.toHaveBeenCalled()
    context.groupId = 'other'
    expect(dialog.reviewRequest.value).toBeNull()
    scope.stop()
})
