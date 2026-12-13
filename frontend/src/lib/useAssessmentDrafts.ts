import { reactive, ref, toRefs } from 'vue'
import type { AssessmentDraft } from './assessmentSubmission'

/** One active form and its unsaved team tabs, scoped to a single group. */
export function useAssessmentDrafts() {
    const form = reactive<AssessmentDraft>({
        state: 'NOT_SET',
        details: '',
        justification: 'NOT_SET',
        assigned: [],
        evidenceReviewed: false,
        versionCoverageChecked: false,
        ticket: '',
    })
    const formTouched = ref(false)
    const teamDrafts = ref(new Map<string, AssessmentDraft>())

    function rememberDraft(team: string) {
        if (!formTouched.value) return
        teamDrafts.value.set(team || 'General', { ...form, assigned: [...form.assigned] })
    }

    function loadDraft(team: string, saved: AssessmentDraft) {
        const draft = teamDrafts.value.get(team || 'General')
        const source = draft ?? saved
        Object.assign(form, source, { assigned: [...source.assigned] })
        formTouched.value = Boolean(draft)
    }

    function clearDrafts() {
        teamDrafts.value.clear()
        formTouched.value = false
    }

    return { ...toRefs(form), formTouched, teamDrafts, rememberDraft, loadDraft, clearDrafts }
}
