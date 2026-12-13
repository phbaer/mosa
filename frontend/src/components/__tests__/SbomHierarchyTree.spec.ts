import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import SbomHierarchyTree from '../SbomHierarchyTree.vue'
import { buildSbomTree, type SbomHierarchy, type SbomHierarchyNode } from '../../lib/sbom-hierarchy'

function node(ref: string, overrides: Partial<SbomHierarchyNode> = {}): SbomHierarchyNode {
    return {
        ref,
        name: ref,
        version: '1.0',
        purl: '',
        depth: null,
        tree_parent: null,
        parents: [],
        children: [],
        findings: null,
        ...overrides,
    }
}

// app -> lib -> util -> deep, so three levels below the root.
const hierarchy: SbomHierarchy = {
    root: 'app',
    findings_available: true,
    nodes: [
        node('app', { depth: 0, children: ['lib'] }),
        node('lib', { depth: 1, tree_parent: 'app', parents: ['app'], children: ['util'] }),
        node('util', { depth: 2, tree_parent: 'lib', parents: ['lib'], children: ['deep'] }),
        node('deep', { depth: 3, tree_parent: 'util', parents: ['util'] }),
        node('unrelated', { depth: 1, tree_parent: 'app', parents: ['app'] }),
    ],
}

function rendered(wrapper: ReturnType<typeof mount>) {
    return wrapper.findAll('[role="treeitem"]').map(item => item.attributes('data-testid'))
}

// Longer than the component's search delay, so a pending filter has applied.
const SETTLED_MS = 300

describe('SbomHierarchyTree', () => {
    afterEach(() => {
        vi.useRealTimers()
    })

    it('shows two levels by default and folds the rest', () => {
        const wrapper = mount(SbomHierarchyTree, { props: { tree: buildSbomTree(hierarchy) } })

        expect(rendered(wrapper)).toEqual(['sbom-row-app', 'sbom-row-lib', 'sbom-row-unrelated'])
    })

    it('shows all levels on request', async () => {
        const wrapper = mount(SbomHierarchyTree, { props: { tree: buildSbomTree(hierarchy) } })

        await wrapper.findAll('button').find(button => button.text() === 'all levels')!.trigger('click')

        expect(rendered(wrapper)).toHaveLength(5)
    })

    it('shows a busy indicator while the filter waits for a pause in typing', async () => {
        vi.useFakeTimers()
        const wrapper = mount(SbomHierarchyTree, { props: { tree: buildSbomTree(hierarchy) } })

        await wrapper.get('[data-testid="sbom-search"]').setValue('deep')

        expect(wrapper.find('[data-testid="sbom-search-busy"]').exists()).toBe(true)
        expect(rendered(wrapper)).toEqual(['sbom-row-app', 'sbom-row-lib', 'sbom-row-unrelated'])

        await vi.advanceTimersByTimeAsync(SETTLED_MS)

        expect(wrapper.find('[data-testid="sbom-search-busy"]').exists()).toBe(false)
        expect(rendered(wrapper)).toEqual(['sbom-row-app', 'sbom-row-lib', 'sbom-row-util', 'sbom-row-deep'])
    })

    it('filters only once typing pauses', async () => {
        vi.useFakeTimers()
        const wrapper = mount(SbomHierarchyTree, { props: { tree: buildSbomTree(hierarchy) } })

        await wrapper.get('[data-testid="sbom-search"]').setValue('d')
        await vi.advanceTimersByTimeAsync(SETTLED_MS / 2)
        await wrapper.get('[data-testid="sbom-search"]').setValue('dee')
        await vi.advanceTimersByTimeAsync(SETTLED_MS / 2)

        expect(rendered(wrapper)).toEqual(['sbom-row-app', 'sbom-row-lib', 'sbom-row-unrelated'])

        await vi.advanceTimersByTimeAsync(SETTLED_MS)

        expect(rendered(wrapper)).toEqual(['sbom-row-app', 'sbom-row-lib', 'sbom-row-util', 'sbom-row-deep'])
    })

    it('shows only the matches and the path to each one while searching', async () => {
        vi.useFakeTimers()
        const wrapper = mount(SbomHierarchyTree, { props: { tree: buildSbomTree(hierarchy) } })

        await wrapper.get('[data-testid="sbom-search"]').setValue('deep')
        await vi.advanceTimersByTimeAsync(SETTLED_MS)

        expect(rendered(wrapper)).toEqual(['sbom-row-app', 'sbom-row-lib', 'sbom-row-util', 'sbom-row-deep'])
        expect(wrapper.text()).toContain('1 match')
    })

    it('says so when nothing matches', async () => {
        vi.useFakeTimers()
        const wrapper = mount(SbomHierarchyTree, { props: { tree: buildSbomTree(hierarchy) } })

        await wrapper.get('[data-testid="sbom-search"]').setValue('missing')
        await vi.advanceTimersByTimeAsync(SETTLED_MS)

        expect(rendered(wrapper)).toEqual([])
        expect(wrapper.text()).toContain('No components match')
    })
})

describe('SbomHierarchyTree finding markers', () => {
    it('marks components with unassessed findings and those that are fully assessed', () => {
        const tree = buildSbomTree({
            root: 'app',
            findings_available: true,
            nodes: [
                node('app', { depth: 0, children: ['open', 'done'], findings: { total: 0, unassessed: 0 } }),
                node('open', { depth: 1, tree_parent: 'app', parents: ['app'], findings: { total: 2, unassessed: 1 } }),
                node('done', { depth: 1, tree_parent: 'app', parents: ['app'], findings: { total: 1, unassessed: 0 } }),
            ],
        })
        const wrapper = mount(SbomHierarchyTree, { props: { tree } })

        expect(wrapper.get('[data-testid="sbom-findings-open"]').text()).toBe('2 findings · 1 unassessed')
        expect(wrapper.get('[data-testid="sbom-findings-done"]').text()).toBe('1 finding · assessed')
        expect(wrapper.find('[data-testid="sbom-findings-app"]').exists()).toBe(false)
    })

    it('shows no marker when the counts are unknown', () => {
        const tree = buildSbomTree({
            root: 'app',
            findings_available: false,
            nodes: [node('app', { depth: 0, findings: null })],
        })
        const wrapper = mount(SbomHierarchyTree, { props: { tree } })

        expect(wrapper.find('[data-testid="sbom-findings-app"]').exists()).toBe(false)
    })
})

describe('SbomHierarchyTree opened from a link', () => {
    it('applies the component name from the link at once', () => {
        const wrapper = mount(SbomHierarchyTree, {
            props: { tree: buildSbomTree(hierarchy), initialQuery: 'deep' },
        })

        expect((wrapper.get('[data-testid="sbom-search"]').element as HTMLInputElement).value).toBe('deep')
        expect(rendered(wrapper)).toEqual(['sbom-row-app', 'sbom-row-lib', 'sbom-row-util', 'sbom-row-deep'])
    })
})
