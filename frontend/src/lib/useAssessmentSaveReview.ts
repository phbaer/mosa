import { onScopeDispose, ref, watch, type Ref } from 'vue'
import { parseAssessmentBlocks, sanitizeAssessmentDetails, type AssessmentBlock } from './assessment-helpers'

/** One preview and save at a time, owned by the task and vulnerability on screen. */
export function useAssessmentSaveReview(taskId: Ref<string | null>, groupId: () => string) {
    const approvalPrefilled = ref(false)
    const updating = ref(false)
    const showConflictModal = ref(false)
    const conflictData = ref<any[] | null>(null)
    const reviewModal = ref({
        show: false,
        blocks: [] as AssessmentBlock[],
        aggregatedState: 'NOT_SET',
        sanitizedText: '',
        duplicatesRemoved: 0,
    })
    let resolveReview: ((confirmed: boolean) => void) | undefined
    let generation = 0

    function finishReview(confirmed: boolean) {
        reviewModal.value.show = false
        resolveReview?.(confirmed)
        resolveReview = undefined
    }

    function reset() {
        generation++
        approvalPrefilled.value = false
        finishReview(false)
        updating.value = false
        showConflictModal.value = false
        conflictData.value = null
    }
    watch([taskId, groupId], reset, { flush: 'sync' })
    onScopeDispose(reset)

    function captureScope() {
        const captured = generation
        return () => generation === captured
    }

    function beginSave() {
        if (updating.value || resolveReview) return
        generation++
        updating.value = true
        return captureScope()
    }

    function promptReview(rawText: string) {
        const sanitized = sanitizeAssessmentDetails(rawText)
        updating.value = false
        reviewModal.value = {
            show: true,
            blocks: sanitized.blocks,
            aggregatedState: sanitized.aggregatedState,
            sanitizedText: sanitized.text,
            duplicatesRemoved: parseAssessmentBlocks(rawText).length - sanitized.blocks.length,
        }
        return new Promise<boolean>(resolve => {
            resolveReview = confirmed => {
                updating.value = confirmed
                resolve(confirmed)
            }
        })
    }

    return {
        updating, approvalPrefilled, showConflictModal, conflictData, reviewModal, captureScope, beginSave, promptReview,
        handleReviewConfirm: () => finishReview(true),
        handleReviewCancel: () => finishReview(false),
    }
}
