import { expect, it } from 'vitest'
import { useAssessmentDrafts } from '../useAssessmentDrafts'

const saved = {
    state: 'NOT_SET', details: 'saved', justification: 'NOT_SET', assigned: ['Ann'],
    evidenceReviewed: false, versionCoverageChecked: false, ticket: '',
}

it('keeps global edits separate from saved team data and drops them on group reset', () => {
    const form = useAssessmentDrafts()
    form.loadDraft('', saved)
    form.details.value = 'global'
    form.assigned.value.push('Lee')
    form.formTouched.value = true
    form.rememberDraft('')
    form.loadDraft('QA', saved)
    expect(form.formTouched.value).toBe(false)
    expect(form.assigned.value).toEqual(['Ann'])
    form.rememberDraft('QA')
    expect(form.teamDrafts.value.has('QA')).toBe(false)

    form.loadDraft('', saved)
    expect(form.details.value).toBe('global')
    expect(form.formTouched.value).toBe(true)
    form.assigned.value.pop()
    expect(form.teamDrafts.value.get('General')?.assigned).toEqual(['Ann', 'Lee'])

    form.clearDrafts()
    form.loadDraft('', saved)
    expect(form.details.value).toBe('saved')
    expect(form.formTouched.value).toBe(false)
})
