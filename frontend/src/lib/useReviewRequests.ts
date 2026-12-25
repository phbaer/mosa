import { computed, onScopeDispose, ref, watch } from 'vue'
import type { Instance } from '../types'
import { requestAssessmentChanges, type AssessmentChangesTarget } from './api'
import { apiErrorDetail } from './apiError'
import { parseAssessmentBlocks } from './assessment-helpers'
import { teamChangesRequestsForFindings } from './assessmentChanges'
import { hasPendingReviewMarker } from './assessmentScopes'

interface ReviewContext {
    taskId: string | null
    groupId: string
    reviewer: boolean
    team: string
    busy: boolean
    instances: Instance[]
    originals: Record<string, { mosaRevision?: number, mosa_revision?: number }>
}

export function useReviewRequests(
    readContext: () => ReviewContext,
    canonicalReviewTeam: (team: string) => string,
    refreshDetails: () => Promise<unknown>,
    onSaved: (results: any) => void,
) {
    const context = computed(readContext)
    const reviewRequest = ref<(AssessmentChangesTarget & { withdraw: boolean }) | null>(null)
    const requestingChanges = ref(false)
    const requestChangesError = ref('')
    const requestChangesStale = ref(false)

    // Each dialog owns the revisions seen when it opened, even during a live update.
    function resetDialog() {
        reviewRequest.value = null
        requestingChanges.value = false
        requestChangesError.value = ''
        requestChangesStale.value = false
    }
    watch([() => context.value.taskId, () => context.value.groupId, () => context.value.reviewer],
        resetDialog, { flush: 'sync' })
    onScopeDispose(resetDialog)

    const changeRequests = computed(() => teamChangesRequestsForFindings(context.value.instances))
    const selectedTeamChangeRequests = computed(() => context.value.team
        ? changeRequests.value.filter(request => canonicalReviewTeam(request.team) === canonicalReviewTeam(context.value.team))
        : [])
    const visibleChangeRequests = computed(() => context.value.team
        ? selectedTeamChangeRequests.value
        : context.value.reviewer ? changeRequests.value : [])
    const withdrawableRequestTeams = computed(() => context.value.reviewer && context.value.taskId
        ? [...new Set(visibleChangeRequests.value.map(request => request.team))]
        : [])
    const canRequestChanges = computed(() => Boolean(
        context.value.reviewer && context.value.team && context.value.taskId
        && !selectedTeamChangeRequests.value.length && !context.value.busy
        && context.value.instances.some(instance => {
            const text = instance.analysis_details ?? instance.analysisDetails ?? ''
            if (!hasPendingReviewMarker(text)) return false
            const block = parseAssessmentBlocks(text).find(block =>
                !block.historical && block.state && block.state !== 'NOT_SET'
                && canonicalReviewTeam(block.team) === canonicalReviewTeam(context.value.team))
            return Boolean(block && !block.reviewer)
        }),
    ))
    const openReviewChangeAction = (team: string, withdraw = false) => {
        const taskId = context.value.taskId
        if (!taskId || context.value.busy || requestingChanges.value) return
        if (withdraw ? !withdrawableRequestTeams.value.includes(team) : !canRequestChanges.value) return
        const revisions: Record<string, number> = {}
        for (const instance of context.value.instances) {
            if (!instance.finding_uuid) continue
            const stored = context.value.originals[instance.finding_uuid]
            revisions[instance.finding_uuid] = stored?.mosaRevision ?? stored?.mosa_revision ?? instance.mosa_revision ?? 0
        }
        requestChangesError.value = ''
        requestChangesStale.value = false
        reviewRequest.value = { task_id: taskId, group_id: context.value.groupId, team, revisions, withdraw }
    }
    const submitRequestChanges = async (rationale: string) => {
        if (!reviewRequest.value || requestingChanges.value || requestChangesStale.value) return
        const request = reviewRequest.value
        const { withdraw, ...target } = request
        if (!withdraw && !rationale.trim()) return
        requestingChanges.value = true
        requestChangesError.value = ''
        try {
            const results = await requestAssessmentChanges(withdraw
                ? { ...target, action: 'withdraw' }
                : { ...target, rationale })
            if (reviewRequest.value !== request) return
            await refreshDetails()
            if (reviewRequest.value !== request) return
            reviewRequest.value = null
            onSaved(results)
        } catch (error: any) {
            if (reviewRequest.value !== request) return
            const reason = apiErrorDetail(error, '')
            // A 409 without a reason is a conflict: the assessment changed since the dialog
            // opened. With a reason the server refused the request, and the reason says why.
            requestChangesStale.value = error?.response?.status === 409 && !reason
            requestChangesError.value = requestChangesStale.value
                ? 'The assessment changed. Close this dialog, reload the details, and try again.'
                : reason || 'The change request could not be saved. Try again.'
        } finally {
            if (!reviewRequest.value || reviewRequest.value === request) requestingChanges.value = false
        }
    }

    return {
        reviewRequest, requestingChanges, requestChangesError, requestChangesStale,
        selectedTeamChangeRequests, visibleChangeRequests, withdrawableRequestTeams,
        canRequestChanges, openReviewChangeAction, submitRequestChanges,
    }
}
