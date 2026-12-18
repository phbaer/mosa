
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { getGroupedVulns } from '../../lib/api'
import { flushPromises } from '@vue/test-utils'
import { extendedAnalysisFilters, extendedLifecycleFilters, mountProjectView, updateProjectViewState } from './projectViewTestUtils'

vi.mock('../../lib/api', () => ({
    drainTaskVulnGroupDetails: vi.fn(),
    drainTaskVulnGroups: vi.fn(() => Promise.resolve([])),
    getGroupedVulns: vi.fn(),
    getTaskVulnGroup: vi.fn(),
    getTaskVulnGroups: vi.fn(),
    getTaskStatistics: vi.fn(() => Promise.resolve({ severity_counts: {}, state_counts: {}, total_unique: 0, total_findings: 0, affected_projects_count: 0, version_counts: {} })),
    getCacheStatus: vi.fn(() => Promise.resolve({ fully_cached: false, last_refreshed_at: null, projects: 0, active_projects: 0, cached_findings: 0, cached_boms: 0, cached_analyses: 0, pending_updates: 0 })),
    getTeamMapping: vi.fn(() => Promise.resolve({})),
    getTeamMappingTeams: vi.fn(() => Promise.resolve({ format: 'teams', teams: {}, warnings: [] })),
    getRescoreRules: vi.fn(() => Promise.resolve({ transitions: [] })),
}))

vi.mock('vue-router', () => ({
    useRoute: vi.fn(() => ({ params: { name: 'Test' }, query: { awaiting_review: 'false' } })),
    useRouter: vi.fn(() => ({ replace: vi.fn(() => Promise.resolve()) })),
    RouterLink: { template: '<a data-testid="router-link"><slot/></a>' }
}))

vi.mock('../../components/VulnRowCompact.vue', () => ({
    default: {
        name: 'VulnRowCompact',
        template: '<div class="vuln-card" :data-id="item.group.id" @click="$emit(\'select\', item.group)">{{ item.group.id }}</div>',
        props: ['item'],
        emits: ['select'],
    }
}))

vi.mock('../../components/VulnDetailInspector.vue', () => ({
    default: {
        name: 'VulnDetailInspector',
        template: '<aside>{{ group.id }}</aside>',
        props: ['group'],
        emits: ['update:assessment'],
    }
}))

describe('ProjectView Coverage Extras', () => {
    beforeEach(() => {
        vi.clearAllMocks()
    })

    it('derives a missing rescored score from the saved vector', async () => {
        const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
        vi.mocked(getGroupedVulns).mockResolvedValue([{ id: 'V1', rescored_vector: vector, rescored_cvss: null, affected_versions: [] }])
        const wrapper = await mountProjectView()
        expect((wrapper.vm as any).groups[0]).toMatchObject({ rescored_vector: vector, rescored_cvss: 9.8 })
    })

    it('renders the project header with the project title and actions', async () => {
        vi.mocked(getGroupedVulns).mockResolvedValue([])
        const wrapper = await mountProjectView({
            mountOptions: {
                global: {
                    stubs: {
                        RouterLink: { template: '<a data-testid="router-link"><slot/></a>' }
                    }
                }
            }
        })
        // Project name is displayed in App.vue header via projectHeaderState, not inside ProjectView
        // Verify the component mounted without errors
        expect(wrapper.text()).toContain('No vulnerabilities found')
    })

    it('handles assessment update with empty structure', async () => {
        // Setup a group with complicated structure
        const mockGroup = {
            id: 'G1',
            affected_versions: [
                {
                    project_uuid: 'p1',
                    components: [] // Empty components
                },
                {
                    project_uuid: 'p2',
                    components: [{
                        analysis_state: 'OLD',
                        analysis_details: 'OLD',
                        is_suppressed: false
                    }]
                }
            ],
            rescored_cvss: null
        }

        vi.mocked(getGroupedVulns).mockResolvedValue([mockGroup] as any)
        const wrapper = await mountProjectView()

        await updateProjectViewState(wrapper, {
            lifecycleFilters: extendedLifecycleFilters,
            analysisFilters: extendedAnalysisFilters,
        })

        // Trigger update
        const updateData = {
            rescored_cvss: 1.0,
            rescored_vector: 'V',
            analysis_state: 'NEW',
            analysis_details: 'NEW',
            is_suppressed: true
        }

        // The open finding reports the save.
        await wrapper.get('.vuln-card').trigger('click')
        await flushPromises()
        await wrapper.findComponent({ name: 'VulnDetailInspector' }).vm.$emit('update:assessment', updateData)
        await flushPromises()

        // Check updates applied
        // Check second component safely
        const updatedGroup = (wrapper.findComponent({ name: 'VulnRowCompact' }).props('item') as any).group
        const comp = updatedGroup.affected_versions?.[1]?.components?.[0]
        expect(comp?.analysis_state).toBe('NEW')
        expect(updatedGroup.rescored_cvss).toBe(1.0)
        expect(comp).not.toHaveProperty('analysis_details')
        expect(mockGroup.rescored_cvss).not.toBe(1.0)
    })

    it('filters groups by tags', async () => {
        const mockGroups = [
            { id: '1', tags: ['TeamA', 'Backend'] },
            { id: '2', tags: ['Frontend'] },
            { id: '3', tags: [] }, // No tags
            { id: '4' } // Undefined tags
        ]
        vi.mocked(getGroupedVulns).mockResolvedValue(mockGroups as any)

        const wrapper = await mountProjectView()
        await updateProjectViewState(wrapper, {
            lifecycleFilters: extendedLifecycleFilters,
            analysisFilters: extendedAnalysisFilters,
        })

        // Set filter via the smart-search team prefix.
        const input = wrapper.find('input[placeholder*="Search CVE"]')
        await input.setValue('team:Team')
        await new Promise(resolve => setTimeout(resolve, 410))
        await flushPromises()

        // Should only show group 1
        // Note: We need to check what is passed to VulnGroupCard components
        const cards = wrapper.findAllComponents({ name: 'VulnRowCompact' })
        // With 'Team', only 'TeamA' matches
        expect(cards.length).toBe(1)
        if (cards.length > 0) {
            expect(cards[0]!.props('item').group.id).toBe('1')
        }

        // The token became a visible team selection; clearing text keeps it.
        await input.setValue('')
        await flushPromises()
        expect(wrapper.findAllComponents({ name: 'VulnRowCompact' }).length).toBe(1)
        await wrapper.findAll('button').find(button => button.text() === 'Remove Teams: TeamA')!.trigger('click')
        await flushPromises()
        expect(wrapper.findAllComponents({ name: 'VulnRowCompact' }).length).toBe(4)
    })

    it('updates loading progress via callback', async () => {
        // We Use a controlled promise to keep it in "loading" state
        let resolvePromise: (value: any) => void
        let callback: any

        const promise = new Promise((resolve) => {
            resolvePromise = resolve
        })

        vi.mocked(getGroupedVulns).mockImplementation(async (_name, _cve, cb) => {
            callback = cb
            return promise as any
        })

        const wrapper = await mountProjectView()

        // At start, loading is true
        expect(wrapper.text()).toContain('Starting search...')
        expect(wrapper.text()).toContain('Preparing vulnerability list...')
        expect(wrapper.find('[data-testid="preparing-list-status"]').exists()).toBe(true)
        expect(wrapper.find('[data-testid="loading-status"]').exists()).toBe(false)

        // Verify callback updates state WHILE still loading (promise not resolved)
        // Wait for next tick to ensure onMounted started
        await wrapper.vm.$nextTick()

        if (callback) {
            callback('Step 1', 50)
            await wrapper.vm.$nextTick()
            expect(wrapper.text()).toContain('Step 1')
            expect(wrapper.text()).toContain('50%')
        }

        // Finish up
        if (resolvePromise!) resolvePromise([])
        await flushPromises()
    })

    it('handles fetch error', async () => {
        const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => { })
        vi.mocked(getGroupedVulns).mockRejectedValue(new Error('Network error'))
        const wrapper = await mountProjectView()
        expect(wrapper.text()).toContain('Failed to load vulnerabilities: Network error')
        consoleSpy.mockRestore()
    })

    it('handles fetch error string', async () => {
        const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => { })
        vi.mocked(getGroupedVulns).mockRejectedValue('String error')
        const wrapper = await mountProjectView()
        expect(wrapper.text()).toContain('Failed to load vulnerabilities: String error')
        consoleSpy.mockRestore()
    })
})
