import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import VulnGroupAssessmentDetails from '../VulnGroupAssessmentDetails.vue'

const details = '--- [Team: A] [State: EXPLOITABLE] [Decides Versions: p2] ---\nFlag on.'
    + '\n\n--- [Team: A] [State: NOT_AFFECTED] ---\nNot shipped.'

const labels = (project: string) => mount(VulnGroupAssessmentDetails, {
    props: { assessment: {
        state: 'EXPLOITABLE', details, comments: [],
        instances: [{ project_uuid: project, project_version: '1', component_name: 'lib', component_version: '1' }],
    } },
}).findAll('[data-testid="assessment-block-scope"]').map(label => label.text())

describe('stored assessments with a dedicated record', () => {
    it('says which block counts for the version', () => {
        expect(labels('p2')).toEqual(['Dedicated', 'Not used for this version'])
        expect(labels('p1')).toEqual(['Dedicated to another version'])
    })
})
