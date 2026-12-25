import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import VulnGroupCard from '../VulnGroupCard.vue'
import ssvcModel from '../../../../mosa/resources/ssvc/deployer-1.0.0.json'

vi.mock('../../lib/api', () => ({
    getSsvcModels: vi.fn(() => Promise.resolve([ssvcModel])),
    getSsvcExploitation: vi.fn(() => Promise.resolve({ enabled: true, sources: [], suggestion: null, auto_fill: false, retry_after: 0 })),
    updateAssessment: vi.fn(),
    getDependencyChains: vi.fn().mockResolvedValue({ paths: [], total: 0, limit: 10, offset: 0 }),
    getAssessmentDetails: vi.fn(),
    getKnownUsers: vi.fn(() => Promise.resolve([])),
}))

vi.mock('../DependencyChainViewer.vue', () => ({
    default: { template: '<div />', props: ['projectUuid', 'componentUuid', 'projectName'] },
}))

import { getAssessmentDetails, updateAssessment } from '../../lib/api'

const component = {
    project_name: 'App1',
    project_version: '1.0',
    project_uuid: 'p1',
    component_name: 'lib',
    component_version: '1.0',
    component_uuid: 'c1',
    vulnerability_uuid: 'v1',
    finding_uuid: 'f1',
    analysis_state: 'NOT_AFFECTED',
    analysis_details: 'Mine',
    is_suppressed: false,
    analysis_comments: [],
    tags: ['Security'],
    is_direct_dependency: false,
}

const group = () => ({
    id: 'CVE-2023-1234',
    title: 'Test Vulnerability',
    description: 'A bad vulnerability',
    severity: 'HIGH',
    cvss: 9.8,
    cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    tags: ['Security'],
    aliases: [],
    affected_versions: [{
        project_name: 'App1',
        project_version: '1.0',
        project_uuid: 'p1',
        components: [{ ...component }],
    }],
})

const detail = (analysis: Record<string, unknown>) => [{
    finding_uuid: 'f1',
    project_uuid: 'p1',
    component_uuid: 'c1',
    vulnerability_uuid: 'v1',
    analysis,
    error: null,
}]

const theirs = { analysisState: 'EXPLOITABLE', analysisDetails: 'Theirs', isSuppressed: false }
const analysis = (overrides: Record<string, unknown>) => ({
    analysisState: 'NOT_AFFECTED',
    analysisDetails: 'Mine',
    isSuppressed: false,
    mosaRevision: 1,
    ...overrides,
})

const mountCard = () => mount(VulnGroupCard, {
    props: { group: group() as any },
    global: {
        provide: { user: { value: { username: 'tester', role: 'REVIEWER' } } },
        stubs: { teleport: true },
    },
})
type Card = ReturnType<typeof mountCard>
const button = (wrapper: Card, label: string) => wrapper.findAll('button').find(entry => entry.text() === label)!
const textarea = (wrapper: Card) => wrapper.get<HTMLTextAreaElement>('#analysis-details-textarea')
const reload = async (wrapper: Card) => {
    await wrapper.get('[data-testid="reload-vulnerability-details"]').trigger('click')
    await flushPromises()
}
const submit = async (wrapper: Card) => {
    await wrapper.get('[data-testid="assessment-submit-button"]').trigger('click')
    await flushPromises()
    await button(wrapper, 'Submit').trigger('click')
    await flushPromises()
}
const sentBaseline = () => vi.mocked(updateAssessment).mock.calls.at(-1)![0].original_analysis!['f1']
const conflict = {
    response: { status: 409, data: { conflicts: [{ finding_uuid: 'f1', current: theirs, your_change: theirs }] } },
}

describe('an unsaved draft in the vulnerability card', () => {
    let wrapper: Card
    beforeEach(async () => {
        vi.resetAllMocks()
        vi.mocked(getAssessmentDetails).mockResolvedValue(detail(analysis({})))
        wrapper = mountCard()
        await reload(wrapper)
        await textarea(wrapper).setValue('My draft')
    })
    afterEach(() => wrapper.unmount())

    it('is compared with what the server had when it was started, also after a reload', async () => {
        vi.mocked(getAssessmentDetails).mockResolvedValue(detail({ ...theirs, mosaRevision: 2 }))
        await reload(wrapper)
        expect(wrapper.text()).toContain('The saved assessment changed after you started this draft')
        await button(wrapper, 'Decide later').trigger('click')
        await flushPromises()
        expect(textarea(wrapper).element.value).toBe('My draft')

        vi.mocked(updateAssessment).mockRejectedValue(conflict)
        await submit(wrapper)
        expect(sentBaseline()).toMatchObject({ analysisDetails: 'Mine', mosaRevision: 1 })
        expect(wrapper.find('[data-testid="conflict-use-server"]').exists()).toBe(true)
    })

    it('continues from the new version once its author chose so', async () => {
        vi.mocked(getAssessmentDetails).mockResolvedValue(detail({ ...theirs, mosaRevision: 2 }))
        await reload(wrapper)
        await button(wrapper, 'Keep my draft').trigger('click')
        await flushPromises()
        vi.mocked(updateAssessment).mockRejectedValue(conflict)
        await submit(wrapper)
        expect(sentBaseline()).toMatchObject({ analysisDetails: 'Theirs', mosaRevision: 2 })
        expect(textarea(wrapper).element.value).toBe('My draft')
    })

    it('stays without a question when a reload finds nothing new', async () => {
        await reload(wrapper)
        expect(textarea(wrapper).element.value).toBe('My draft')
        expect(button(wrapper, 'Keep my draft')).toBeUndefined()
    })

    it('is discarded in the conflict dialog only when the server state could be read', async () => {
        vi.mocked(updateAssessment).mockRejectedValue(conflict)
        await submit(wrapper)
        const log = vi.spyOn(console, 'error').mockImplementation(() => {})
        vi.mocked(getAssessmentDetails).mockRejectedValueOnce(new Error('offline'))
        await wrapper.get('[data-testid="conflict-use-server"]').trigger('click')
        await flushPromises()
        log.mockRestore()
        expect(wrapper.text()).toContain('Your changes are kept')
        expect(textarea(wrapper).element.value).toBe('My draft')
        expect(wrapper.find('[data-testid="conflict-use-server"]').exists()).toBe(true)

        vi.mocked(getAssessmentDetails).mockResolvedValue(detail({ ...theirs, mosaRevision: 2 }))
        await wrapper.get('[data-testid="conflict-use-server"]').trigger('click')
        await flushPromises()
        expect(textarea(wrapper).element.value).toBe('Theirs')
        expect(wrapper.find('[data-testid="conflict-use-server"]').exists()).toBe(false)
    })

    it('makes the browser ask before the page is closed', async () => {
        const leaving = new Event('beforeunload', { cancelable: true })
        window.dispatchEvent(leaving)
        expect(leaving.defaultPrevented).toBe(true)

        wrapper.unmount()
        wrapper = mountCard()
        const untouched = new Event('beforeunload', { cancelable: true })
        window.dispatchEvent(untouched)
        expect(untouched.defaultPrevented).toBe(false)
    })
})
