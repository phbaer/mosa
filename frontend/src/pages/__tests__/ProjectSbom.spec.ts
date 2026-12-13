import { flushPromises, mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'
import ProjectSbom from '../ProjectSbom.vue'

const routeState = vi.hoisted(() => ({
    query: {} as Record<string, unknown>,
    push: vi.fn(),
}))

vi.mock('vue-router', () => ({
    useRoute: () => ({ params: { name: 'Shop' }, query: routeState.query }),
    useRouter: () => ({ push: routeState.push, back: vi.fn() }),
    RouterLink: { props: ['to'], template: '<a><slot /></a>' },
}))

vi.mock('../../lib/api', () => ({
    getProjects: vi.fn(async () => [
        { name: 'Shop', version: '1.0', uuid: 'v1' },
        { name: 'Shop', version: '2.0', uuid: 'v2' },
    ]),
    getSbomHierarchy: vi.fn(async () => ({
        root: 'app',
        findings_available: true,
        nodes: [
            { ref: 'app', name: 'shop', version: '2.0', purl: '', depth: 0, tree_parent: null, parents: [], children: ['lodash'], findings: null },
            { ref: 'lodash', name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21', depth: 1, tree_parent: 'app', parents: ['app'], children: [], findings: null },
            { ref: 'other', name: 'other', version: '1', purl: '', depth: 1, tree_parent: 'app', parents: ['app'], children: [], findings: null },
        ],
    })),
}))

describe('ProjectSbom opened from a finding link', () => {
    it('searches for the component named in the link', async () => {
        routeState.query = { version: 'v2', q: 'lodash' }
        const wrapper = mount(ProjectSbom)
        await flushPromises()

        const input = wrapper.find('[data-testid="sbom-search"]').element as HTMLInputElement | undefined
        expect(input?.value).toBe('lodash')
        expect(wrapper.find('[data-testid="sbom-row-lodash"]').exists()).toBe(true)
        expect(wrapper.find('[data-testid="sbom-row-other"]').exists()).toBe(false)
    })
})

describe('ProjectSbom back link', () => {
    it('returns to the page it was opened from, with its open finding', async () => {
        routeState.push.mockClear()
        routeState.query = { version: 'v2', q: 'lodash', from: '/project/Shop?vuln=CVE-2024-1&status=open' }
        const wrapper = mount(ProjectSbom)
        await flushPromises()

        const back = wrapper.get('a[href="/project/Shop?vuln=CVE-2024-1&status=open"]')
        expect(back.text()).toBe('← Back to the finding')
        await back.trigger('click')

        expect(routeState.push).toHaveBeenCalledWith('/project/Shop?vuln=CVE-2024-1&status=open')
    })

    it('falls back to the project when the origin is another project', async () => {
        routeState.query = { version: 'v2', from: '/project/Other?vuln=CVE-9' }
        const wrapper = mount(ProjectSbom)
        await flushPromises()

        expect(wrapper.get('a').attributes('href')).toBe('/project/Shop')
        expect(wrapper.get('a').text()).toBe('← Back to Shop')
    })
})
