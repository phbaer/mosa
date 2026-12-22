import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import FindingMatrix from '../FindingMatrix.vue'
import * as api from '../../lib/api'

vi.mock('../../lib/api', () => ({ getSbomHierarchy: vi.fn() }))
vi.mock('../DependencyChainViewer.vue', () => ({
    default: {
        template: '<div data-testid="dep-chain-viewer" :data-truncated="String(Boolean(truncated))" />',
        props: ['projectUuid', 'componentUuid', 'projectName', 'paths', 'truncated', 'bare'],
    },
}))
vi.mock('../SbomHierarchyTree.vue', () => ({
    default: { template: '<div data-testid="sbom-tree" />', props: ['tree', 'initialQuery', 'bare'] },
}))

const block = (state: string, text: string) => `--- [Team: General] [State: ${state}] [Assessed By: bob] ---\n${text}`
const finding = (version: string, details: string, state: string) => ({
    project_uuid: `p-${version}`,
    project_version: version,
    component_uuid: 'lib',
    component_name: 'lib',
    vulnerability_uuid: 'v1',
    finding_uuid: `p-${version}:lib:v1`,
    analysis_state: state,
    analysis_details: details,
})
// Two versions with different assessments, so the differences dropdown is offered.
const INSTANCES = [
    finding('1.0', block('NOT_AFFECTED', 'Not shipped.'), 'NOT_AFFECTED'),
    finding('2.0', block('EXPLOITABLE', 'Reachable.'), 'EXPLOITABLE'),
]
const HIERARCHY = { root: null, nodes: [], findings_available: false }

const inBody = (testId: string) => document.querySelector<HTMLElement>(`[data-testid="${testId}"]`)
const openDropdowns = () => [...document.querySelectorAll<HTMLElement>('[data-bubble-root]')].map(element => element.dataset.testid)

describe('FindingMatrix dropdowns', () => {
    let wrapper: VueWrapper

    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(api.getSbomHierarchy).mockResolvedValue(HIERARCHY as any)
        wrapper = mount(FindingMatrix, { props: { instances: INSTANCES }, attachTo: document.body })
    })
    afterEach(() => wrapper.unmount())

    const click = async (testId: string, index = 0) => {
        await wrapper.findAll(`[data-testid="${testId}"]`)[index]!.trigger('click')
        await flushPromises()
    }

    it('offers the differences once, from the summary line', () => {
        expect(wrapper.findAll('[data-testid="finding-differences-toggle"]')).toHaveLength(1)
    })

    it('stays open while its own content scrolls and closes when the page scrolls', async () => {
        await click('finding-matrix-chain-toggle')
        const dropdown = inBody('finding-matrix-chains')!

        // A scroll event does not bubble; the component listens in the capture phase.
        dropdown.dispatchEvent(new Event('scroll'))
        dropdown.querySelector('[data-testid="dep-chain-viewer"]')!.dispatchEvent(new Event('scroll'))
        await flushPromises()
        expect(openDropdowns()).toEqual(['finding-matrix-chains'])

        wrapper.element.dispatchEvent(new Event('scroll'))
        await flushPromises()
        expect(openDropdowns()).toEqual([])
    })

    it('keeps the differences open while the table in it scrolls', async () => {
        await click('finding-differences-toggle')
        inBody('finding-differences')!.querySelector('table')!.parentElement!.dispatchEvent(new Event('scroll'))
        await flushPromises()
        expect(openDropdowns()).toEqual(['finding-differences'])
    })

    it('shows one dropdown at a time', async () => {
        await click('finding-differences-toggle')
        expect(openDropdowns()).toEqual(['finding-differences'])

        await click('finding-matrix-chain-toggle')
        expect(openDropdowns()).toEqual(['finding-matrix-chains'])
        expect(wrapper.get('[data-testid="finding-differences-toggle"]').attributes('aria-expanded')).toBe('false')

        await click('finding-matrix-hierarchy-toggle', 1)
        expect(openDropdowns()).toEqual(['finding-matrix-hierarchy'])

        await click('finding-differences-toggle')
        expect(openDropdowns()).toEqual(['finding-differences'])
    })

    it('opens the differences for the card, without a trigger of its own', async () => {
        ;(wrapper.vm as unknown as { openDifferences: () => void }).openDifferences()
        await flushPromises()
        expect(openDropdowns()).toEqual(['finding-differences'])
    })

    it('closes on Escape and marks the key as handled', async () => {
        await click('finding-matrix-chain-toggle')
        const event = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true })
        document.body.dispatchEvent(event)
        await flushPromises()
        expect(openDropdowns()).toEqual([])
        expect(event.defaultPrevented).toBe(true)
    })

    it('closes on a click outside, not on a click inside', async () => {
        await click('finding-matrix-chain-toggle')
        inBody('finding-matrix-chains')!.dispatchEvent(new Event('pointerdown', { bubbles: true }))
        await flushPromises()
        expect(openDropdowns()).toEqual(['finding-matrix-chains'])

        document.body.dispatchEvent(new Event('pointerdown', { bubbles: true }))
        await flushPromises()
        expect(openDropdowns()).toEqual([])
    })
})

describe('FindingMatrix hierarchy dropdown', () => {
    let wrapper: VueWrapper

    beforeEach(() => {
        vi.clearAllMocks()
        wrapper = mount(FindingMatrix, { props: { instances: INSTANCES }, attachTo: document.body })
    })
    afterEach(() => wrapper.unmount())

    const toggleHierarchy = async () => {
        await wrapper.get('[data-testid="finding-matrix-hierarchy-toggle"]').trigger('click')
        await flushPromises()
    }

    it('loads the hierarchy of a version once and keeps it', async () => {
        vi.mocked(api.getSbomHierarchy).mockResolvedValue(HIERARCHY as any)
        await toggleHierarchy()
        expect(inBody('finding-matrix-hierarchy')!.querySelector('[data-testid="sbom-tree"]')).not.toBeNull()

        await toggleHierarchy()
        await toggleHierarchy()
        expect(api.getSbomHierarchy).toHaveBeenCalledTimes(1)
        expect(api.getSbomHierarchy).toHaveBeenCalledWith('p-1.0')
    })

    it('offers to try again after a failed load', async () => {
        vi.mocked(api.getSbomHierarchy).mockRejectedValueOnce(new Error('timeout'))
        await toggleHierarchy()
        const dropdown = inBody('finding-matrix-hierarchy')!
        expect(dropdown.textContent).toContain('Could not load the SBOM hierarchy.')

        vi.mocked(api.getSbomHierarchy).mockResolvedValue(HIERARCHY as any)
        dropdown.querySelector<HTMLElement>('[data-testid="finding-matrix-hierarchy-retry"]')!.click()
        await flushPromises()
        expect(dropdown.querySelector('[data-testid="sbom-tree"]')).not.toBeNull()
        expect(dropdown.textContent).not.toContain('Could not load')
    })

    it('tries again when the dropdown is opened again after a failed load', async () => {
        vi.mocked(api.getSbomHierarchy).mockRejectedValueOnce(new Error('timeout'))
        await toggleHierarchy()
        await toggleHierarchy()

        vi.mocked(api.getSbomHierarchy).mockResolvedValue(HIERARCHY as any)
        await toggleHierarchy()
        expect(api.getSbomHierarchy).toHaveBeenCalledTimes(2)
        expect(inBody('finding-matrix-hierarchy')!.querySelector('[data-testid="sbom-tree"]')).not.toBeNull()
    })
})

describe('FindingMatrix dependency chains', () => {
    it('tells the chain viewer when the paths of a finding are incomplete', async () => {
        const complete = finding('1.0', '', 'NOT_SET')
        const cut = { ...finding('2.0', '', 'NOT_SET'), dependency_chains: ['app -> lib'], dependency_chains_truncated: true }
        const wrapper = mount(FindingMatrix, { props: { instances: [complete, cut] }, attachTo: document.body })
        const toggles = wrapper.findAll('[data-testid="finding-matrix-chain-toggle"]')

        await toggles[0]!.trigger('click')
        expect(inBody('dep-chain-viewer')!.dataset.truncated).toBe('false')
        await toggles[1]!.trigger('click')
        expect(inBody('dep-chain-viewer')!.dataset.truncated).toBe('true')
        wrapper.unmount()
    })
})

describe('FindingMatrix versions', () => {
    const versionLine = (matched_version?: string) => {
        const instance = { ...finding('1.0', '', 'NOT_SET'), component_version: 'v2.3 (build 7)', matched_version }
        const wrapper = mount(FindingMatrix, { props: { instances: [instance] } })
        return wrapper.get('[data-testid="finding-matrix-versions"] li')
    }

    it('shows the version the matcher compared next to a different version text of the SBOM', () => {
        const line = versionLine('2.3')
        expect(line.get('[data-testid="matrix-compared-version"]').text()).toBe('compared as 2.3')
    })

    it('shows one version when both are the same or the finding names none', () => {
        expect(versionLine('v2.3 (build 7)').find('[data-testid="matrix-compared-version"]').exists()).toBe(false)
        expect(versionLine().find('[data-testid="matrix-compared-version"]').exists()).toBe(false)
    })
})
