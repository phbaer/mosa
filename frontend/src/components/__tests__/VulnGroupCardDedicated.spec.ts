import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { ref } from 'vue'
import VulnGroupCard from '../VulnGroupCard.vue'
import { deleteAssessment, getAssessmentDetails, updateAssessment } from '../../lib/api'

vi.mock('../../lib/api', () => ({
    getSsvcModels: vi.fn(() => Promise.resolve([])),
    getSsvcExploitation: vi.fn(() => Promise.resolve({ enabled: false, sources: [], suggestion: null, auto_fill: false, retry_after: 0 })),
    updateAssessment: vi.fn(() => Promise.resolve([])),
    getDependencyChains: vi.fn(() => Promise.resolve({ paths: [], total: 0, limit: 10, offset: 0 })),
    getAssessmentDetails: vi.fn(() => Promise.resolve([])),
    getKnownUsers: vi.fn(() => Promise.resolve([])),
    deleteAssessment: vi.fn(() => Promise.resolve([])),
    getBulkWorkflowSummary: vi.fn(() => Promise.resolve({ workflows: [] })),
}))

const DEFAULT = '--- [Team: Security] [State: NOT_AFFECTED] [Assessed By: a] ---\nFor every version.'
const RECORD = '--- [Team: Security] [State: EXPLOITABLE] [Assessed By: a] [Decides Versions: p2] ---\nFlag is on here.'

const component = (project: string, details: string) => ({
    project_name: 'App', project_uuid: project, project_version: project === 'p1' ? '1.0' : '2.0',
    component_name: 'lib', component_version: '1', component_uuid: `c-${project}`,
    vulnerability_uuid: 'v', finding_uuid: `f-${project}`, tags: ['Security'],
    analysis_state: 'NOT_SET', analysis_details: details, is_suppressed: false,
})

async function open(details: string) {
    const group: any = {
        id: 'CVE-1', title: 'T', tags: ['Security'],
        affected_versions: ['p1', 'p2'].map(project => ({
            project_uuid: project, project_version: project === 'p1' ? '1.0' : '2.0',
            components: [component(project, details)],
        })),
    }
    // Loading the details returns the findings as the server stores them.
    vi.mocked(getAssessmentDetails).mockImplementation(async (instances: any) => instances.map((item: any) => ({
        finding_uuid: item.finding_uuid,
        analysis: { analysisState: 'NOT_SET', analysisDetails: details, isSuppressed: false },
    })))
    const wrapper = mount(VulnGroupCard, {
        props: { group },
        global: {
            provide: { user: ref({ role: 'REVIEWER', username: 'rev' }), teamMapping: ref({}) },
            stubs: { teleport: true },
        },
    })
    await wrapper.findAll('[role="tab"]').find(tab => tab.text().includes('Assessment'))!.trigger('click')
    await wrapper.findAll('[data-testid="review-team-tab"]').find(tab => tab.text().startsWith('Security'))!.trigger('click')
    await flushPromises()
    return wrapper
}

const rationale = (wrapper: any) => wrapper.get('#analysis-details-textarea').element.value

describe('VulnGroupCard dedicated assessments', () => {
    beforeEach(() => vi.clearAllMocks())

    it('switches the team form between all versions and a dedicated assessment', async () => {
        const wrapper = await open(`${DEFAULT}\n\n${RECORD}`)
        expect(rationale(wrapper)).toBe('For every version.')

        const chip = wrapper.get('[data-testid="record-dedicated"]')
        expect(chip.text()).toBe('2.0')
        await chip.trigger('click')
        await flushPromises()
        expect(rationale(wrapper)).toBe('Flag is on here.')

        await wrapper.get('[data-testid="record-default"]').trigger('click')
        await flushPromises()
        expect(rationale(wrapper)).toBe('For every version.')
        wrapper.unmount()
    })

    it('saves a new dedicated assessment for the chosen versions with the same form', async () => {
        const wrapper = await open(DEFAULT)
        await wrapper.get('[data-testid="record-add"]').trigger('click')
        await flushPromises()
        expect(rationale(wrapper)).toBe('')

        await wrapper.get('#analysis-details-textarea').setValue('Flag is on here.')
        const button = wrapper.get('[data-testid="assessment-submit-button"]')
        expect(button.attributes('title')).toBe('Still needed: a version, analysis state.')
        await wrapper.get('[data-testid="record-version"][value="p2"]').setValue(true)
        ;(wrapper.vm as any).state = 'EXPLOITABLE'
        await wrapper.vm.$nextTick()
        await wrapper.get('[data-testid="assessment-submit-button"]').trigger('click')
        await flushPromises()
        ;(wrapper.vm as any).handleReviewConfirm()
        await flushPromises()

        const sent = vi.mocked(updateAssessment).mock.calls.at(-1)![0]
        expect(sent.decides_versions).toBe('p2')
        expect(sent.instances.map(instance => instance.project_uuid)).toEqual(['p2'])
        expect(sent.fields!.teams.map(team => [team.decides_versions, team.state, team.details])).toEqual([
            [null, 'NOT_AFFECTED', 'For every version.'],
            ['p2', 'EXPLOITABLE', 'Flag is on here.'],
        ])
        wrapper.unmount()
    })

    it('keeps an unsaved dedicated assessment out of the save for all versions', async () => {
        const wrapper = await open(DEFAULT)
        await wrapper.get('[data-testid="record-add"]').trigger('click')
        await flushPromises()
        await wrapper.get('#analysis-details-textarea').setValue('Not saved yet.')
        await wrapper.get('[data-testid="record-default"]').trigger('click')
        await flushPromises()

        await wrapper.get('#analysis-details-textarea').setValue('Changed for every version.')
        await wrapper.get('[data-testid="assessment-submit-button"]').trigger('click')
        await flushPromises()
        ;(wrapper.vm as any).handleReviewConfirm()
        await flushPromises()

        const sent = vi.mocked(updateAssessment).mock.calls.at(-1)![0]
        expect(sent.decides_versions).toBeUndefined()
        expect(sent.fields!.teams.map(team => team.details)).toEqual(['Changed for every version.'])
        await wrapper.get('[data-testid="record-add"]').trigger('click')
        await flushPromises()
        expect(rationale(wrapper)).toBe('Not saved yet.')
        wrapper.unmount()
    })

    it('opens an analyst on a team, who has no Global form', async () => {
        const group: any = {
            id: 'CVE-2', title: 'T', tags: ['Security', 'Runtime'],
            affected_versions: [{ project_uuid: 'p1', project_version: '1.0', components: [component('p1', '')] }],
        }
        const wrapper = mount(VulnGroupCard, {
            props: { group },
            global: { provide: { user: ref({ role: 'ANALYST', username: 'ana' }), teamMapping: ref({}) }, stubs: { teleport: true } },
        })
        await flushPromises()
        expect((wrapper.vm as any).selectedTeam).toBe('Security')
        wrapper.unmount()
    })

    it('removes the selected dedicated assessment after a confirmation', async () => {
        const wrapper = await open(`${DEFAULT}\n\n${RECORD}`)
        await wrapper.get('[data-testid="record-dedicated"]').trigger('click')
        await flushPromises()

        const button = wrapper.get('[data-testid="clear-selected-assessment"]')
        expect(button.text()).toBe('Remove dedicated assessment')
        await button.trigger('click')
        await flushPromises()
        expect(deleteAssessment).not.toHaveBeenCalled()
        await wrapper.findAll('button').find(item => item.text() === 'Remove')!.trigger('click')
        await flushPromises()

        const [instances, team, versions] = vi.mocked(deleteAssessment).mock.calls[0]!
        expect([instances.map(instance => instance.project_uuid), team, versions]).toEqual([['p2'], 'Security', 'p2'])
        wrapper.unmount()
    })
})
