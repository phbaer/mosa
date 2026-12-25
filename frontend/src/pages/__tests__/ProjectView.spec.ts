import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { flushPromises } from '@vue/test-utils'
import { getAssessmentDetails, getGroupedVulns, getProjects, getStatistics, getTaskStatistics, getTaskVulnGroup, getTaskVulnGroups, getVulnerabilityCheckReport } from '../../lib/api'
import { projectHeaderState } from '../../lib/projectHeaderStore'
import SourceSyncMenu from '../../components/SourceSyncMenu.vue'
import { reactive } from 'vue'
import { useRoute } from 'vue-router'
import { defaultAnalysisFilters, defaultLifecycleFilters, defaultStatusFilters, mountProjectView, setProjectViewViewport, updateProjectViewState } from './projectViewTestUtils'

vi.mock('../../lib/api', () => ({
    drainTaskVulnGroupDetails: vi.fn(),
    drainTaskVulnGroups: vi.fn(() => Promise.resolve([])),
    getGroupedVulns: vi.fn(),
    getProjects: vi.fn(() => Promise.resolve([])),
    getVulnerabilityCheckReport: vi.fn(() => Promise.resolve(null)),
    getAssessmentDetails: vi.fn(),
    getTaskVulnGroup: vi.fn(),
    getTaskVulnGroups: vi.fn(() => Promise.resolve({
        items: [],
        total: 0,
        filtered: 0,
        offset: 0,
        limit: 250,
        sort: 'exploitation',
        order: 'desc',
    })),
    getStatistics: vi.fn(() => Promise.resolve({
        severity_counts: {},
        state_counts: {},
        total_unique: 0,
        total_findings: 0,
        affected_projects_count: 0,
        version_counts: {},
        version_severity_counts: {},
        major_version_severity_counts: {},
        major_version_counts: {},
        major_version_details: {},
    })),
    getTaskStatistics: vi.fn(() => Promise.resolve({
        severity_counts: {},
        state_counts: {},
        total_unique: 0,
        total_findings: 0,
        affected_projects_count: 0,
        version_counts: {},
        version_severity_counts: {},
        major_version_severity_counts: {},
        major_version_counts: {},
        major_version_details: {},
    })),
    getCacheStatus: vi.fn(() => Promise.resolve({ fully_cached: false, last_refreshed_at: null, projects: 0, active_projects: 0, cached_findings: 0, cached_boms: 0, cached_analyses: 0, pending_updates: 0 })),
    getTeamMappingTeams: vi.fn(() => Promise.resolve({ format: 'teams', teams: {}, warnings: [] })),
    listSavedViews: vi.fn(() => Promise.resolve({ personal: [], shared: [] })),
    getTeamMapping: vi.fn(() => Promise.resolve({})),
    getRescoreRules: vi.fn(() => Promise.resolve({ transitions: [] })),
}))

const replaceSpy = vi.fn(() => Promise.resolve())
vi.mock('vue-router', () => ({
    useRoute: vi.fn(() => ({ params: {}, query: {} })),
    useRouter: vi.fn(() => ({ replace: replaceSpy })),
    RouterLink: { template: '<a><slot /></a>' }
}))

// Mock child component
vi.mock('../../components/VulnRowCompact.vue', () => ({
    default: {
        name: 'VulnRowCompact',
        template: `
            <div class="vuln-group-card vuln-card" data-testid="group-card" @click="$emit('select', item.group)">
                <button data-testid="open-finding">Open {{ item.group.id }}</button>
                <button data-testid="emit-reload" @click.stop="$emit('reload', item.group)">reload</button>
            </div>
        `,
        props: ['item', 'reloading', 'reloadError'],
        emits: ['select', 'reload']
    }
}))

vi.mock('../../components/VulnDetailInspector.vue', () => ({
    default: {
        name: 'VulnDetailInspector',
        template: `
            <aside data-testid="detail-inspector">
                <span>{{ group.id }}</span>
                <button data-testid="close-inspector" @click="$emit('close')">close</button>
                <button data-testid="next-inspector" @click="$emit('request-next')">next</button>
            </aside>
        `,
        props: ['group', 'hasNextVulnerability', 'listVisible'],
        emits: ['close', 'update:assessment', 'request-next']
    }
}))

vi.mock('../../components/BulkWorkflowModal.vue', () => ({
    default: {
        name: 'BulkWorkflowModal',
        template: '<div v-if="show" data-testid="bulk-workflow-modal">{{ taskId }}|{{ query.q }}|{{ query.component }}</div>',
        props: ['show', 'taskId', 'query'],
        emits: ['close', 'applied']
    }
}))

describe('ProjectView.vue', () => {
    const writeTextSpy = vi.fn(() => Promise.resolve())

    beforeEach(() => {
        vi.clearAllMocks()
        projectHeaderState.viewMode.value = 'analysis'
        projectHeaderState.lastProjectName.value = null
        projectHeaderState.lastProjectPath.value = null
        projectHeaderState.bulkWorkflowHandler.value = null
        Object.defineProperty(navigator, 'clipboard', {
            value: { writeText: writeTextSpy },
            writable: true,
            configurable: true
        })
        vi.mocked(useRoute).mockReturnValue({
            params: { name: 'TestProject' },
            // These list/sort tests explicitly include every lifecycle category.
            query: { lifecycle: ['OPEN', 'INCOMPLETE', 'INCONSISTENT', 'READY_FOR_APPROVAL', 'ASSESSED'] }
        } as any)
    })

    it('fetches vulnerabilities on mount', async () => {
        const mockGroups = [{ id: '1', title: 'Vuln 1' }]
        vi.mocked(getGroupedVulns).mockResolvedValue(mockGroups as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject' })

        await updateProjectViewState(wrapper, { statusFilters: defaultStatusFilters })

        expect(getGroupedVulns).toHaveBeenCalledWith('TestProject', undefined, expect.any(Function), {
            responseMode: 'summary',
            deferResult: true,
            skipResultDownload: true,
            useEventStream: true,
            taskWindowLimit: 250,
            onTaskId: expect.any(Function),
            onPartialResultAvailable: expect.any(Function),
            onTaskCompleted: expect.any(Function),
        })
        // Child component should be rendered
        expect(wrapper.findAll('.vuln-group-card')).toHaveLength(1)
    })

    it('handles error state', async () => {
        const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => { })
        vi.mocked(getGroupedVulns).mockRejectedValue(new Error('Failed'))

        const wrapper = await mountProjectView({ routeName: 'TestProject' })

        expect(wrapper.text()).toContain('Failed to load vulnerabilities')
        consoleSpy.mockRestore()
    })

    it('handles empty state', async () => {
        vi.mocked(getGroupedVulns).mockResolvedValue([])

        const wrapper = await mountProjectView({ routeName: 'TestProject' })

        expect(wrapper.text()).toContain('No vulnerabilities found')
    })

    it('keeps the list empty while the vulnerability search completes', async () => {
        let resolveSearch: ((groups: any[]) => void) | undefined
        vi.mocked(getGroupedVulns).mockImplementation(() => new Promise((resolve) => {
            resolveSearch = resolve
        }))

        const wrapper = await mountProjectView({ routeName: 'TestProject' })

        resolveSearch?.([])
        await flushPromises()
        expect(wrapper.findAll('.vuln-group-card')).toHaveLength(0)
    })

    it('filters by direct dependency and versions', async () => {
        const mockGroups = [
            {
                id: '1',
                title: 'Direct vuln',
                affected_versions: [
                    { project_version: '1.0', components: [{ is_direct_dependency: true }] }
                ]
            },
            {
                id: '2',
                title: 'Transitive vuln',
                affected_versions: [
                    { project_version: '2.0', components: [{ is_direct_dependency: false }] }
                ]
            }
        ]
        vi.mocked(getGroupedVulns).mockResolvedValue(mockGroups as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject' })

        expect(wrapper.findAll('.vuln-group-card').length).toBe(2)

        ;(wrapper.vm as any).dependencyFilter = ['DIRECT']
        await flushPromises()
        expect(wrapper.findAll('.vuln-group-card').length).toBe(1)

        ;(wrapper.vm as any).dependencyFilter = ['DIRECT', 'TRANSITIVE', 'UNKNOWN']
        ;(wrapper.vm as any).versionFilterInput = '1.0'
        await flushPromises()
        expect(wrapper.findAll('.vuln-group-card').length).toBe(1)

        ;(wrapper.vm as any).versionFilterInput = '2.0'
        await flushPromises()
        expect(wrapper.findAll('.vuln-group-card').length).toBe(1)

        ;(wrapper.vm as any).versionFilterInput = '1.0,2.0'
        await flushPromises()
        expect(wrapper.findAll('.vuln-group-card').length).toBe(2)

        // Verify dependency relationship badge counts
        expect(wrapper.text()).toContain('Direct')
        expect(wrapper.text()).toContain('Transitive')

        // Query update should occur for state-driven filters
        await new Promise(resolve => setTimeout(resolve, 250))
        await flushPromises()
        expect(replaceSpy).toHaveBeenCalled()
        const lastCall = replaceSpy.mock.calls[replaceSpy.mock.calls.length - 1] as any[] | undefined
        const latestQuery = lastCall?.[0]?.query
        expect(latestQuery).toMatchObject({ versions: '1.0,2.0' })
    })

    it('copies the current filter URL to clipboard', async () => {
        vi.mocked(getGroupedVulns).mockResolvedValue([{ id: '1', affected_versions: [] } as any])

        const wrapper = await mountProjectView({ routeName: 'TestProject' })

        await wrapper.get('[data-testid="saved-views-trigger"]').trigger('click')
        await flushPromises()
        const menu = document.querySelector('[data-testid="saved-views-menu"]')!
        try {
            const copyButton = menu.querySelector<HTMLButtonElement>('[data-testid="copy-link"]')!
            copyButton.click()
            expect(writeTextSpy).toHaveBeenCalled()
        } finally {
            wrapper.unmount()
        }
    })

    it('updates local state on assessment update', async () => {
        const mockGroup = {
            id: '1',
            title: 'Vuln 1',
            rescored_cvss: null,
            affected_versions: [
                {
                    components: [
                        { analysis_state: 'NOT_SET' }
                    ]
                }
            ]
        }
        vi.mocked(getGroupedVulns).mockResolvedValue([mockGroup] as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject' })

        // Ensure visible
        await updateProjectViewState(wrapper, {
            lifecycleFilters: [...defaultLifecycleFilters, 'ASSESSED_LEGACY', 'NEEDS_APPROVAL'],
            analysisFilters: defaultAnalysisFilters,
        })

        const updateData = {
            rescored_cvss: 5.0,
            rescored_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            analysis_state: 'EXPLOITABLE',
            analysis_details: 'Details',
            is_suppressed: false
        }

        // The open finding reports the save; the list row follows.
        await wrapper.get('[data-testid="group-card"]').trigger('click')
        await flushPromises()
        await wrapper.findComponent({ name: 'VulnDetailInspector' }).vm.$emit('update:assessment', updateData)
        await flushPromises()

        const updatedGroup = (wrapper.findComponent({ name: 'VulnRowCompact' }).props('item') as any).group
        expect(updatedGroup.rescored_cvss).toBe(5.0)
        expect(updatedGroup.affected_versions?.[0]?.components?.[0]?.analysis_state).toBe('EXPLOITABLE')
        expect(updatedGroup.affected_versions?.[0]?.components?.[0]).not.toHaveProperty('analysis_details')
        expect(mockGroup.rescored_cvss).toBeNull()
    })

    it('keeps the same inspector when a filter hides the selected row', async () => {
        const mockGroups = [
            { id: 'CVE-1', title: 'First', affected_versions: [] },
            { id: 'CVE-2', title: 'Second', affected_versions: [] },
        ]
        vi.mocked(getGroupedVulns).mockResolvedValue(mockGroups as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject' })

        const rows = wrapper.findAllComponents({ name: 'VulnRowCompact' })
        await rows[1].vm.$emit('select', mockGroups[1])

        expect(wrapper.findAllComponents({ name: 'VulnDetailInspector' })).toHaveLength(1)
        expect(wrapper.get('[data-testid="detail-inspector"]').text()).toContain('CVE-2')
        expect(replaceSpy).toHaveBeenCalledWith(expect.objectContaining({
            query: expect.objectContaining({ vuln: 'CVE-2' }),
        }))
        const editor = wrapper.getComponent({ name: 'VulnDetailInspector' }).vm
        await updateProjectViewState(wrapper, { versionFilterInput: '4.0' })
        expect(wrapper.findAllComponents({ name: 'VulnRowCompact' })).toHaveLength(0)
        expect(wrapper.getComponent({ name: 'VulnDetailInspector' }).vm).toBe(editor)
        expect(wrapper.get('nav[aria-label="Finding navigation"]').text()).toContain('Outside current results')
        await updateProjectViewState(wrapper, { versionFilterInput: '' })
        expect(wrapper.findAllComponents({ name: 'VulnRowCompact' })).toHaveLength(2)
        expect(wrapper.getComponent({ name: 'VulnDetailInspector' }).vm).toBe(editor)
    })

    it('preserves the inspector instance when resizing the review workspace', async () => {
        const mockGroups = [{ id: 'CVE-1', title: 'First', affected_versions: [] }]
        vi.mocked(getGroupedVulns).mockResolvedValue(mockGroups as any)
        const wrapper = await mountProjectView({ routeName: 'TestProject', viewportWidth: 1280 })
        await wrapper.findComponent({ name: 'VulnRowCompact' }).vm.$emit('select', mockGroups[0])
        await flushPromises()
        const original = wrapper.findComponent({ name: 'VulnDetailInspector' }).vm
        for (const width of [1600, 430, 1600]) {
            setProjectViewViewport(width)
            await flushPromises()
            const inspectors = wrapper.findAllComponents({ name: 'VulnDetailInspector' })
            expect(inspectors).toHaveLength(1)
            expect(inspectors[0]!.vm).toBe(original)
        }
        wrapper.unmount()
    })

    it('keeps every summary in order when the desktop inspector opens without reloading the list', async () => {
        const mockGroups = [
            { id: 'CVE-1', title: 'First', affected_versions: [] },
            { id: 'CVE-2', title: 'Second', affected_versions: [] },
        ]
        vi.mocked(getGroupedVulns).mockResolvedValue(mockGroups as any)
        const wrapper = await mountProjectView({ routeName: 'TestProject', viewportWidth: 1600 })
        await wrapper.findAllComponents({ name: 'VulnRowCompact' })[1]!.vm.$emit('select', mockGroups[1])
        await flushPromises()
        const rows = wrapper.get('[data-testid="vuln-list-scroll"]').findAllComponents({ name: 'VulnRowCompact' })
        expect(rows).toHaveLength(2)
        expect(rows[0]!.props('item').id).toBe('CVE-1')
        expect(rows[1]!.props('item').id).toBe('CVE-2')
        expect(wrapper.find('[data-testid="pinned-vulnerability"]').exists()).toBe(false)
        expect(getGroupedVulns).toHaveBeenCalledTimes(1)
    })

    it('returns keyboard focus before the virtual list finishes measuring cards', async () => {
        const group = { id: 'CVE-1', title: 'First', affected_versions: [] }
        vi.mocked(getGroupedVulns).mockResolvedValue([group] as any)
        const wrapper = await mountProjectView({ viewportWidth: 1600, mountOptions: { attachTo: document.body } })
        vi.useFakeTimers({ toFake: ['requestAnimationFrame', 'cancelAnimationFrame'] })
        try {
            const opener = wrapper.get('[data-testid="open-finding"]')
            await opener.trigger('click')
            await flushPromises()
            await wrapper.get('[data-testid="close-inspector"]').trigger('click')
            await flushPromises()
            expect(document.activeElement === opener.element).toBe(true)
        } finally {
            await vi.runAllTimersAsync()
            vi.useRealTimers()
            wrapper.unmount()
        }
    })

    it.each([1600, 1300, 390])('opens the same review workspace at %ipx', async width => {
        const mockGroups = [{ id: 'CVE-1', title: 'First', affected_versions: [] }]
        vi.mocked(getGroupedVulns).mockResolvedValue(mockGroups as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject', viewportWidth: width })
        await wrapper.findComponent({ name: 'VulnRowCompact' }).vm.$emit('select', mockGroups[0])
        await flushPromises()

        const inspectors = wrapper.findAllComponents({ name: 'VulnDetailInspector' })
        expect(inspectors).toHaveLength(1)
        expect(wrapper.get('[data-testid="finding-review-workspace"]').text()).toContain('Back to findings')
        expect(wrapper.find('[data-testid="review-backlog-heading"]').exists()).toBe(width >= 1200)
        expect(Boolean(wrapper.get('[data-testid="vuln-list-scroll"]').element.closest('[inert]'))).toBe(width < 1200)
    })

    it('reloads a vulnerability card assessment without selecting the card', async () => {
        const mockGroup = {
            id: 'CVE-RELOAD',
            title: 'Reload me',
            affected_versions: [
                {
                    project_name: 'Project',
                    project_version: '1.0.0',
                    project_uuid: 'project-uuid',
                    components: [
                        {
                            project_uuid: 'project-uuid',
                            component_uuid: 'component-uuid',
                            vulnerability_uuid: 'vulnerability-uuid',
                            finding_uuid: 'finding-uuid',
                            component_name: 'library-a',
                            analysis_state: 'NOT_SET',
                            is_suppressed: false,
                        },
                    ],
                },
            ],
        }
        vi.mocked(getGroupedVulns).mockResolvedValue([mockGroup] as any)
        vi.mocked(getAssessmentDetails).mockResolvedValue([
            {
                project_uuid: 'project-uuid',
                component_uuid: 'component-uuid',
                vulnerability_uuid: 'vulnerability-uuid',
                finding_uuid: 'finding-uuid',
                analysis: {
                    analysisState: 'EXPLOITABLE',
                    analysisDetails: 'Reloaded details',
                    isSuppressed: false,
                },
                error: null,
            },
        ])

        const wrapper = await mountProjectView({ routeName: 'TestProject' })
        await wrapper.get('[data-testid="emit-reload"]').trigger('click')
        await flushPromises()

        expect(getAssessmentDetails).toHaveBeenCalledWith([
            expect.objectContaining({ finding_uuid: 'finding-uuid' }),
        ])
        expect(wrapper.findAllComponents({ name: 'VulnDetailInspector' })).toHaveLength(0)
        const updatedGroup = (wrapper.findComponent({ name: 'VulnRowCompact' }).props('item') as any).group
        expect(updatedGroup.affected_versions[0].components[0].analysis_state).toBe('EXPLOITABLE')
    })

    it('closes the selected inspector and removes the vulnerability query param', async () => {
        const mockGroup = { id: 'CVE-1', title: 'First', affected_versions: [] }
        vi.mocked(getGroupedVulns).mockResolvedValue([mockGroup] as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject' })

        await wrapper.findComponent({ name: 'VulnRowCompact' }).vm.$emit('select', mockGroup)
        await wrapper.get('[data-testid="close-inspector"]').trigger('click')

        expect(wrapper.findAllComponents({ name: 'VulnDetailInspector' })).toHaveLength(0)
        const lastCall = replaceSpy.mock.calls[replaceSpy.mock.calls.length - 1] as any[] | undefined
        expect(lastCall?.[0]?.query?.vuln).toBeUndefined()
    })

    it('refreshes statistics when assessment update occurs in statistics mode', async () => {
        const mockGroup = {
            id: '1',
            title: 'Vuln 1',
            rescored_cvss: null,
            affected_versions: [{ components: [{ analysis_state: 'NOT_SET' }] }]
        }
        vi.mocked(getGroupedVulns).mockResolvedValue([mockGroup] as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject' })

        ;(wrapper.vm as any).viewMode = 'analysis'
        ;(wrapper.vm as any).stats = { total_unique: 0 } // mark stats loaded

        const updateData = {
            rescored_cvss: 5.0,
            rescored_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            analysis_state: 'EXPLOITABLE',
            analysis_details: 'Details',
            is_suppressed: false
        }

        await wrapper.get('[data-testid="group-card"]').trigger('click')
        await flushPromises()
        await wrapper.findComponent({ name: 'VulnDetailInspector' }).vm.$emit('update:assessment', updateData)

        // Not in statistics mode yet, so update should only mark dirty, not fetch.
        expect(getStatistics).not.toHaveBeenCalled()

        ;(wrapper.vm as any).viewMode = 'statistics'
        await flushPromises()

        expect(getStatistics).toHaveBeenCalled()
    })

    it('loads statistics from the active vulnerability task when available', async () => {
        vi.mocked(getGroupedVulns).mockImplementation(async (_name, _cve, _progress, options: any) => {
            options?.onTaskId?.('task-statistics')
            return [] as any
        })
        vi.mocked(getTaskStatistics).mockResolvedValue({
            severity_counts: { HIGH: 1 },
            state_counts: { NOT_SET: 1 },
            total_unique: 1,
            total_findings: 1,
            affected_projects_count: 1,
            version_counts: { '1.0.0': 1 },
        } as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject' })

        ;(wrapper.vm as any).viewMode = 'statistics'
        await flushPromises()

        expect(getTaskStatistics).toHaveBeenCalledWith('task-statistics')
        expect(getStatistics).not.toHaveBeenCalled()
    })

    it('leaves another project alone while its page is kept in the background', async () => {
        const route = reactive({ path: '/project/TestProject', params: { name: 'TestProject' }, query: {} })
        vi.mocked(useRoute).mockReturnValue(route as any)
        vi.mocked(getGroupedVulns).mockResolvedValue([])
        const wrapper = await mountProjectView({ routeName: 'TestProject' })
        await flushPromises()
        const loads = vi.mocked(getGroupedVulns).mock.calls.length

        Object.assign(route, { path: '/project/Other', params: { name: 'Other' } })
        await flushPromises()
        expect(getGroupedVulns).toHaveBeenCalledTimes(loads)
        expect((wrapper.vm as any).loadedProjectName).toBe('TestProject')

        Object.assign(route, { path: '/project/TestProject', params: { name: 'TestProject' } })
        await flushPromises()
        expect(getGroupedVulns).toHaveBeenCalledTimes(loads)
        wrapper.unmount()
    })

    it('shows the latest statistics, and asks again after a failure', async () => {
        const log = vi.spyOn(console, 'error').mockImplementation(() => {})
        const statistics = (total: number) => ({
            severity_counts: {}, state_counts: {}, total_unique: total, total_findings: total,
            affected_projects_count: 1, version_counts: {},
        }) as any
        vi.mocked(getGroupedVulns).mockResolvedValue([])
        const wrapper = await mountProjectView({ routeName: 'TestProject' })
        const vm = wrapper.vm as any
        let answerFirst!: (value: any) => void
        vi.mocked(getStatistics)
            .mockReturnValueOnce(new Promise(resolve => { answerFirst = resolve }))
            .mockResolvedValueOnce(statistics(2))
            .mockRejectedValueOnce(new Error('offline'))
        const first = vm.fetchStats()
        await vm.fetchStats()
        answerFirst(statistics(1))
        await first
        expect(vm.stats.total_unique).toBe(2)
        expect(vm.statsDirty).toBe(false)
        await vm.fetchStats()
        expect(vm.statsDirty).toBe(true)
        log.mockRestore()
        wrapper.unmount()
    })

    it('loads the first backend task window instead of draining all groups', async () => {
        vi.mocked(getGroupedVulns).mockImplementation(async (_name, _cve, _progress, options: any) => {
            options?.onTaskId?.('task-windowed-list')
            return [] as any
        })
        vi.mocked(getTaskVulnGroups).mockResolvedValue({
            items: [
                {
                    id: 'CVE-WINDOW-1',
                    title: 'Windowed',
                    list_metadata: {
                        lifecycle: 'OPEN',
                        is_open: true,
                        is_pending: false,
                        technical_state: 'NOT_SET',
                    },
                    affected_versions: [],
                },
            ],
            total: 300,
            filtered: 300,
            counts: {
                all: {
                    total: 300,
                    lifecycle: { OPEN: 300 },
                    analysis: { NOT_SET: 300 },
                    dependency_relationship: { direct: 0, transitive: 0, unknown: 300 },
                    cvss_version_mismatch: 0,
                    versions: {},
                    tags: {},
                    assignees: {},
                    components: {},
                },
                filtered: {
                    total: 300,
                    lifecycle: { OPEN: 300 },
                    analysis: { NOT_SET: 300 },
                    dependency_relationship: { direct: 0, transitive: 0, unknown: 300 },
                    cvss_version_mismatch: 0,
                    versions: {},
                    tags: {},
                    assignees: {},
                    components: {},
                },
            },
            offset: 0,
            limit: 250,
            sort: 'exploitation',
            order: 'desc',
        } as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject' })
        await flushPromises()
        await wrapper.vm.$nextTick()

        expect(getGroupedVulns).toHaveBeenCalledWith('TestProject', undefined, expect.any(Function), {
            responseMode: 'summary',
            deferResult: true,
            skipResultDownload: true,
            useEventStream: true,
            taskWindowLimit: 250,
            onTaskId: expect.any(Function),
            onPartialResultAvailable: expect.any(Function),
            onTaskCompleted: expect.any(Function),
        })
        expect(getTaskVulnGroups).toHaveBeenCalledWith('task-windowed-list', expect.objectContaining({
            offset: 0,
            limit: 250,
            sort: 'exploitation',
            order: 'desc',
        }), {
            signal: expect.any(AbortSignal),
        })
        expect(wrapper.findAll('.vuln-group-card')).toHaveLength(1)
        expect(wrapper.text()).toContain('300')
    })

    it('uses final filtered counts for the top result and every filter chip', async () => {
        vi.mocked(getGroupedVulns).mockImplementation(async (_name, _cve, _progress, options: any) => {
            options?.onTaskId?.('task-filtered-counts')
            return [] as any
        })
        const countSet = (total: number, open: number, assessed: number, mismatch: number) => ({
            total,
            lifecycle: {
                OPEN: open,
                ASSESSED: assessed,
                ASSESSED_LEGACY: 0,
                INCOMPLETE: 0,
                INCONSISTENT: 0,
                NEEDS_APPROVAL: 0,
            },
            inconsistency_reason: {
                MISSING_RESCORING_VECTOR: 0,
                ANALYSIS_STATE_MISMATCH: 0,
                TEAM_ASSESSMENT_MISMATCH: 0,
                ASSESSMENT_DETAILS_MISMATCH: 0,
            },
            analysis: {
                NOT_SET: open,
                EXPLOITABLE: 0,
                IN_TRIAGE: 0,
                RESOLVED: 0,
                FALSE_POSITIVE: assessed,
                NOT_AFFECTED: 0,
            },
            dependency_relationship: { direct: open, transitive: assessed, unknown: 0 },
            cvss_version_mismatch: mismatch,
            versions: {},
            tags: { Platform: total },
            assignees: {},
            components: {},
            team_tags: { Platform: { open, assessed } },
            canonical_team_tags: { Platform: { open, assessed } },
            team_groups: { Engineering: { open, assessed } },
            team_group_structure: {
                Engineering: {
                    teams: ['Platform'],
                    groups: [],
                },
            },
            cutoff: total,
        })
        vi.mocked(getTaskVulnGroups).mockResolvedValue({
            items: [{
                id: 'CVE-FILTERED',
                tags: ['Platform'],
                list_metadata: {
                    lifecycle: 'OPEN',
                    is_open: true,
                    is_pending: false,
                    technical_state: 'NOT_SET',
                    dependency_relationship: 'DIRECT',
                },
                affected_versions: [],
            }],
            total: 6,
            filtered: 1,
            counts: {
                all: countSet(6, 4, 2, 3),
                filtered: countSet(1, 1, 0, 0),
            },
            offset: 0,
            limit: 250,
            sort: 'exploitation',
            order: 'desc',
        } as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject' })
        await flushPromises()
        await wrapper.vm.$nextTick()

        expect(wrapper.text()).toContain('1 of 6 findings')
        const buttonText = (label: string) => wrapper.findAll('button')
            .find(button => button.text().trim().startsWith(label))?.text() || ''
        expect(wrapper.get('[data-testid="filter-open"] .tabular-nums').text()).toBe('1')
        expect(wrapper.get('[data-testid="filter-assessed"] .tabular-nums').text()).toBe('0')
        expect(buttonText('CVSS version mismatch')).toMatch(/CVSS version mismatch\s+0/)
        expect(buttonText('Direct')).toMatch(/Direct\s+1/)
        expect(buttonText('Transitive')).toMatch(/Transitive\s+0/)

        const resultsTab = wrapper.findAll('button')
            .find(button => button.text().trim() === 'Results')
        await resultsTab?.trigger('click')
        await wrapper.vm.$nextTick()

        const statuses = wrapper.get('[data-testid="status-statistics"]')
        expect(statuses.findAll('dt').map(label => label.text())).toEqual(['Open', 'Incomplete', 'Ready for approval', 'Assessed'])
        expect(statuses.findAll('dd').map(count => count.text())).toEqual(['1', '0', '0', '0'])

        const hierarchy = wrapper.get('[data-testid="per-group-statistics"]')
        expect(hierarchy.get('[data-entry-kind="group"][data-entry-name="Engineering"]')
            .findAll('td').map(cell => cell.text())).toEqual([
            'Engineeringgroup',
            '1',
            '0',
        ])
        expect(hierarchy.get('[data-entry-kind="team"][data-entry-name="Platform"]')
            .attributes('data-entry-depth')).toBe('1')
    })

    it('refreshes backend task windows as partial grouping progress advances', async () => {
        const taskWindow = (id: string, total: number, partial: boolean, completed?: number) => {
            const counts = {
                total,
                lifecycle: { OPEN: total },
                analysis: { NOT_SET: total },
                dependency_relationship: { direct: 0, transitive: 0, unknown: total },
                cvss_version_mismatch: 0,
                versions: {},
                tags: {},
                assignees: {},
                components: {},
            }
            return {
                items: [
                    {
                        id,
                        title: id,
                        list_metadata: {
                            lifecycle: 'OPEN',
                            is_open: true,
                            is_pending: false,
                            technical_state: 'NOT_SET',
                        },
                        affected_versions: [],
                    },
                ],
                total,
                filtered: total,
                counts: { all: counts, filtered: counts },
                offset: 0,
                limit: 250,
                sort: 'exploitation',
                order: 'desc',
                partial,
                partial_versions_completed: completed,
                partial_total_versions: partial ? 29 : null,
            }
        }

        vi.mocked(getGroupedVulns).mockImplementation(async (_name, _cve, _progress, options: any) => {
            options?.onTaskId?.('task-progress')
            await options?.onPartialResultAvailable?.('task-progress', {
                status: 'running',
                message: 'Processed version 12',
                progress: 37,
                partial_result_available: true,
                partial_versions_completed: 12,
                partial_total_versions: 29,
            })
            await options?.onPartialResultAvailable?.('task-progress', {
                status: 'running',
                message: 'Processed version 13',
                progress: 40,
                partial_result_available: true,
                partial_versions_completed: 13,
                partial_total_versions: 29,
            })
            await options?.onTaskCompleted?.('task-progress', {
                status: 'completed',
                message: 'Done',
                progress: 100,
                partial_result_available: false,
            })
            return [] as any
        })
        vi.mocked(getTaskVulnGroups)
            .mockResolvedValueOnce(taskWindow('CVE-PARTIAL-12', 12, true, 12) as any)
            .mockResolvedValueOnce(taskWindow('CVE-COMPLETE', 29, false) as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject' })
        await flushPromises()
        await wrapper.vm.$nextTick()

        expect(getTaskVulnGroups).toHaveBeenCalledTimes(2)
        expect(wrapper.text()).not.toContain('Results and counts will keep updating')
        expect(wrapper.text()).toContain('29')
    })

    it('does not describe a 29 of 29 partial window as still loading snapshots', async () => {
        const counts = {
            total: 29,
            lifecycle: { OPEN: 29 },
            analysis: { NOT_SET: 29 },
            dependency_relationship: { direct: 0, transitive: 0, unknown: 29 },
            cvss_version_mismatch: 0,
            versions: {},
            tags: {},
            assignees: {},
            components: {},
        }

        vi.mocked(getGroupedVulns).mockImplementation((_name, _cve, _progress, options: any) => {
            options?.onTaskId?.('task-full-partial')
            options?.onPartialResultAvailable?.('task-full-partial', {
                status: 'running',
                message: 'Published partial vulnerability window for 29/29 project versions.',
                progress: 90,
                partial_result_available: true,
                partial_versions_completed: 29,
                partial_total_versions: 29,
                versions_completed: 29,
                versions_total: 29,
            })
            return new Promise(() => {}) as any
        })
        vi.mocked(getTaskVulnGroups).mockResolvedValue({
            items: [],
            total: 29,
            filtered: 29,
            counts: { all: counts, filtered: counts },
            offset: 0,
            limit: 250,
            sort: 'exploitation',
            order: 'desc',
            partial: true,
            partial_versions_completed: 29,
            partial_total_versions: 29,
            versions_completed: 29,
            versions_total: 29,
        } as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject', flush: false })
        await flushPromises()
        await wrapper.vm.$nextTick()

        expect(wrapper.text()).toContain('All project-version snapshots are loaded')
        expect(wrapper.text()).not.toContain('0 still')
        expect(wrapper.text()).not.toContain('0 project-version snapshots are still loading')
    })

    it('displays backend-filtered task windows without a second local filter pass', async () => {
        vi.mocked(useRoute).mockReturnValue({
            params: { name: 'TestProject' },
            query: { q: 'backend-only' },
        } as any)
        vi.mocked(getGroupedVulns).mockImplementation(async (_name, _cve, _progress, options: any) => {
            options?.onTaskId?.('task-backend-owned-filter')
            return [] as any
        })
        vi.mocked(getTaskVulnGroups).mockResolvedValue({
            items: [
                {
                    id: 'CVE-WINDOW-NONLOCAL',
                    title: 'Plain window row',
                    list_metadata: {
                        lifecycle: 'OPEN',
                        is_open: true,
                        is_pending: false,
                        technical_state: 'NOT_SET',
                    },
                    affected_versions: [],
                },
            ],
            total: 1,
            filtered: 1,
            counts: {
                all: {
                    total: 1,
                    lifecycle: { OPEN: 1 },
                    analysis: { NOT_SET: 1 },
                    dependency_relationship: { direct: 0, transitive: 0, unknown: 1 },
                    cvss_version_mismatch: 0,
                    versions: {},
                    tags: {},
                    assignees: {},
                    components: {},
                },
                filtered: {
                    total: 1,
                    lifecycle: { OPEN: 1 },
                    analysis: { NOT_SET: 1 },
                    dependency_relationship: { direct: 0, transitive: 0, unknown: 1 },
                    cvss_version_mismatch: 0,
                    versions: {},
                    tags: {},
                    assignees: {},
                    components: {},
                },
            },
            offset: 0,
            limit: 250,
            sort: 'exploitation',
            order: 'desc',
        } as any)

        const wrapper = await mountProjectView({ routeName: 'TestProject' })
        await flushPromises()
        await wrapper.vm.$nextTick()

        expect(getTaskVulnGroups).toHaveBeenCalledWith('task-backend-owned-filter', expect.objectContaining({
            q: 'backend-only',
            offset: 0,
            limit: 250,
        }), {
            signal: expect.any(AbortSignal),
        })
        expect((wrapper.vm as any).filteredGroups.map((group: any) => group.id)).toEqual(['CVE-WINDOW-NONLOCAL'])
        expect(wrapper.findAll('.vuln-group-card')).toHaveLength(1)
    })



    it('opens the bulk workflow selector with the active task filters', async () => {
        const taskCounts = (total: number, incomplete: number, needsApproval: number) => ({
            total,
            lifecycle: {
                OPEN: 0,
                ASSESSED: 0,
                ASSESSED_LEGACY: 0,
                INCOMPLETE: incomplete,
                INCONSISTENT: 0,
                NEEDS_APPROVAL: needsApproval,
            },
            analysis: { NOT_SET: total },
            dependency_relationship: { direct: 0, transitive: 0, unknown: total },
            cvss_version_mismatch: 0,
            versions: {},
            tags: {},
            assignees: {},
            components: {},
        })
        vi.mocked(getGroupedVulns).mockImplementation(async (_name, _cve, _progress, options: any) => {
            options?.onTaskId?.('task-1')
            return [
                {
                    id: 'CVE-VISIBLE',
                    list_metadata: { lifecycle: 'OPEN' },
                    affected_versions: [],
                },
            ] as any
        })
        vi.mocked(getTaskVulnGroups).mockResolvedValue({
            items: [
                {
                    id: 'CVE-VISIBLE',
                    list_metadata: { lifecycle: 'OPEN' },
                    affected_versions: [],
                },
            ],
            total: 6,
            filtered: 1,
            counts: {
                all: taskCounts(6, 4, 3),
                filtered: taskCounts(1, 1, 0),
            },
            offset: 0,
            limit: 250,
            sort: 'exploitation',
            order: 'desc',
        } as any)
        const wrapper = await mountProjectView({ routeName: 'TestProject' })
        ;(wrapper.vm as any).componentFilter = 'library-a'
        await flushPromises()

        ;(wrapper.vm as any).smartSearchInput = 'only-this-vulnerability'
        projectHeaderState.bulkWorkflowHandler.value?.()
        await flushPromises()
        await wrapper.vm.$nextTick()

        expect(wrapper.get('[data-testid="bulk-workflow-modal"]').text()).toContain('task-1')
        expect(wrapper.get('[data-testid="bulk-workflow-modal"]').text()).toContain('only-this-vulnerability')
        expect(wrapper.get('[data-testid="bulk-workflow-modal"]').text()).toContain('library-a')
    })

    it('does not fetch if route param name is undefined', async () => {
        vi.mocked(useRoute).mockReturnValue({
            params: {}, query: {}
        } as any)

        await mountProjectView({ routeName: undefined })
        expect(getGroupedVulns).not.toHaveBeenCalled()
    })

    it('handles _all_ project name context', async () => {
        vi.mocked(useRoute).mockReturnValue({
            params: { name: '_all_' }, query: {}
        } as any)

        const wrapper = await mountProjectView({ routeName: '_all_', flush: false })

        expect(wrapper.text()).toContain('Starting global search')
        // "All Projects" text is rendered in App.vue header, not inside ProjectView

        await flushPromises()

        expect(getGroupedVulns).toHaveBeenCalledWith('', undefined, expect.any(Function), {
            responseMode: 'summary',
            deferResult: true,
            skipResultDownload: true,
            useEventStream: true,
            taskWindowLimit: 250,
            onTaskId: expect.any(Function),
            onPartialResultAvailable: expect.any(Function),
            onTaskCompleted: expect.any(Function),
        })
    })

    describe('a direct project', () => {
        // As the project list states it: full name, namespace, local name and flags.
        const DIRECT_SHOP = {
            uuid: 'd1', name: 'direct:Shop API', version: '1.0', classifier: 'APPLICATION', active: true,
            mosaNamespace: 'direct', mosaLocalName: 'Shop API',
            mosaCapabilities: { sync: true, assessments: true, sbomUpload: true, archive: false },
        }
        const mountDirect = async (project: object) => {
            vi.mocked(useRoute).mockReturnValue({ params: { name: 'direct:Shop API' }, query: {} } as any)
            vi.mocked(getProjects).mockResolvedValue([project] as any)
            return mountProjectView({ routeName: 'direct:Shop API' })
        }

        it('has the sync menu, and its SBOM management under its local name', async () => {
            const wrapper = await mountDirect(DIRECT_SHOP)

            expect(getProjects).toHaveBeenCalledWith('direct:Shop API')
            expect(wrapper.findComponent(SourceSyncMenu).props('projectName')).toBe('direct:Shop API')
            expect(wrapper.get('[data-testid="manage-sboms"]').attributes('to')).toBe('/direct-projects/Shop%20API')
        })

        it('offers the archive export when its flag says so', async () => {
            const withoutArchive = await mountDirect(DIRECT_SHOP)
            expect(withoutArchive.find('[title="Export project archive"]').exists()).toBe(false)

            const withArchive = await mountDirect({ ...DIRECT_SHOP, mosaCapabilities: { ...DIRECT_SHOP.mosaCapabilities, archive: true } })
            expect(withArchive.find('[title="Export project archive"]').exists()).toBe(true)
        })

        it('has no sync menu when its flag says it is not synced', async () => {
            const wrapper = await mountDirect({ ...DIRECT_SHOP, mosaCapabilities: { ...DIRECT_SHOP.mosaCapabilities, sync: false } })
            expect(wrapper.findComponent(SourceSyncMenu).exists()).toBe(false)
        })
    })

    it('keeps the archive and sync controls for a Dependency-Track project', async () => {
        vi.mocked(useRoute).mockReturnValue({ params: { name: 'legacy' }, query: {} } as any)
        vi.mocked(getProjects).mockResolvedValue([
            { uuid: 'r1', name: 'legacy', version: '1.0', classifier: 'APPLICATION', active: true },
        ] as any)

        const wrapper = await mountProjectView({ routeName: 'legacy' })

        expect(wrapper.find('[title="Export project archive"]').exists()).toBe(true)
        expect(wrapper.findComponent(SourceSyncMenu).exists()).toBe(true)
        expect(wrapper.find('[data-testid="manage-sboms"]').exists()).toBe(false)
    })

    describe('the external system the texts below the page name', () => {
        // Stands in for a component below the page and shows what the page provides.
        const probe = {
            GoneFindingsPanel: { inject: ['externalSystem'], template: '<i data-testid="system-probe">{{ JSON.stringify(externalSystem) }}</i>' },
        }
        const providedFor = async (routeName: string, projects: object[]) => {
            vi.mocked(useRoute).mockReturnValue({ params: { name: routeName }, query: {} } as any)
            vi.mocked(getProjects).mockResolvedValue(projects as any)
            vi.mocked(getGroupedVulns).mockResolvedValue([] as any)
            const wrapper = await mountProjectView({ routeName, mountOptions: { global: { stubs: probe } } })
            return JSON.parse(wrapper.get('[data-testid="system-probe"]').text())
        }
        const project = (extra: object) => ({ uuid: 'p1', name: 'shop', version: '1.0', classifier: 'APPLICATION', active: true, ...extra })

        it('is the one the project list names for the project', async () => {
            expect(await providedFor('shop', [project({ mosaExternalSystem: 'Another tracker' })])).toBe('Another tracker')
        })

        it('is none for a project mosa holds itself', async () => {
            expect(await providedFor('shop', [project({ mosaExternalSystem: null })])).toBeNull()
        })

        it('falls back to Dependency-Track for a project that is not known or does not say', async () => {
            expect(await providedFor('shop', [project({})])).toBe('Dependency-Track')
            expect(await providedFor('shop', [])).toBe('Dependency-Track')
        })

        it('is, in the list of all projects, the system they share or a neutral name', async () => {
            const tracked = project({ mosaExternalSystem: 'Dependency-Track' })
            const direct = project({ uuid: 'p2', name: 'direct:shop', mosaExternalSystem: null })
            expect(await providedFor('_all_', [tracked])).toBe('Dependency-Track')
            expect(await providedFor('_all_', [tracked, direct])).toBe('the source')
        })
    })

    describe('what the vulnerability check left open', () => {
        const version = (uuid: string, name: string, checkReport: boolean) => ({
            uuid, name: 'shop', version: name, classifier: 'APPLICATION', active: true,
            mosaCapabilities: { sync: true, assessments: true, archive: true, sbomUpload: false, checkReport },
        })
        const GO_UNCHECKED = {
            coverage: { checked: ['npm'], unchecked: ['Go'] },
            uncomparable: { no_purl: 0, unsupported_ecosystem: 0, no_version: 0 },
            unknown: [],
        }
        const openProject = async (versions: unknown[]) => {
            const route = reactive({ params: { name: 'shop' }, query: {} as Record<string, unknown>, path: '/project/shop' })
            vi.mocked(useRoute).mockReturnValue(route as any)
            vi.mocked(getProjects).mockResolvedValue(versions as any)
            vi.mocked(getVulnerabilityCheckReport).mockClear()
            return mountProjectView({ routeName: 'shop' })
        }
        afterEach(() => vi.mocked(getVulnerabilityCheckReport).mockResolvedValue(null))

        it('says above the findings which versions were not checked completely', async () => {
            vi.mocked(getVulnerabilityCheckReport).mockResolvedValue(GO_UNCHECKED)
            // A project of another name in the answer is not a version of this one.
            const wrapper = await openProject([version('a', '1.0', true), version('b', '2.0', false), { ...version('c', '3.0', true), name: 'Shop' }])
            await flushPromises()

            // The flag of each version decides; the page does not ask which backend holds the project.
            expect(vi.mocked(getVulnerabilityCheckReport).mock.calls.map((call) => call[0])).toEqual(['a'])
            const notice = wrapper.get('[data-testid="project-toolbar"] [data-testid="vulnerability-check-notice"]')
            expect(notice.get('summary').text()).toContain('Not everything was checked in these versions: 1.0.')
            expect(notice.get('[data-testid="coverage-unchecked"]').text()).toContain('Not checked: Go.')
        })

        it('shows nothing and asks for nothing when no version has a report on its check', async () => {
            const wrapper = await openProject([version('a', '1.0', false), { ...version('b', '2.0', false), mosaCapabilities: undefined }])
            await flushPromises()

            expect(getVulnerabilityCheckReport).not.toHaveBeenCalled()
            expect(wrapper.find('[data-testid="vulnerability-check-notice"]').exists()).toBe(false)
        })

        it('keeps recheck available to a reviewer when the last check was complete', async () => {
            vi.mocked(getVulnerabilityCheckReport).mockResolvedValue({ ...GO_UNCHECKED, coverage: { checked: ['npm'], unchecked: [] } })
            const wrapper = await openProject([version('a', '1.0', true)])
            await flushPromises()

            expect(getVulnerabilityCheckReport).toHaveBeenCalledTimes(1)
            expect(wrapper.find('[data-testid="vulnerability-check-again"]').exists()).toBe(true)
            expect(wrapper.find('[data-testid="vulnerability-check-gaps"]').exists()).toBe(false)
        })
    })

    describe('capabilities while vulnerabilities are selected', () => {
        const DIRECT = {
            uuid: 'd1', name: 'shop', version: '1.0', classifier: 'APPLICATION', active: true,
            mosaCapabilities: { sync: true, assessments: true, archive: false, sbomUpload: true },
        }
        // A selection also asks for the selected group; that request is not the subject here.
        beforeEach(() => vi.mocked(getTaskVulnGroup).mockReturnValue(new Promise(() => {})))
        afterEach(() => vi.mocked(getTaskVulnGroup).mockReset())

        const selectVulnerability = async (route: { query: Record<string, unknown> }, vuln: string) => {
            route.query = { vuln }
            await flushPromises()
        }

        it('asks for the capabilities of a project once, not on every selection', async () => {
            const route = reactive({ params: { name: 'shop' }, query: {} as Record<string, unknown>, path: '/project/shop' })
            vi.mocked(useRoute).mockReturnValue(route as any)
            vi.mocked(getProjects).mockResolvedValue([DIRECT] as any)
            const wrapper = await mountProjectView({ routeName: 'shop' })
            expect(getProjects).toHaveBeenCalledTimes(1)

            // A selection must not blank the flags: the controls would flash while the request runs.
            vi.mocked(getProjects).mockReturnValue(new Promise(() => {}))
            await selectVulnerability(route, 'CVE-2026-0001')
            await selectVulnerability(route, 'CVE-2026-0002')

            expect(getProjects).toHaveBeenCalledTimes(1)
            expect(wrapper.find('[data-testid="manage-sboms"]').exists()).toBe(true)
            expect(wrapper.find('[title="Export project archive"]').exists()).toBe(false)
        })

        it('warns in the toolbar when two projects have this ID', async () => {
            const route = reactive({ params: { name: 'shop' }, query: {} as Record<string, unknown>, path: '/project/shop' })
            vi.mocked(useRoute).mockReturnValue(route as any)
            vi.mocked(getProjects).mockResolvedValue([{ ...DIRECT, mosaNameConflict: true }] as any)
            const conflicting = await mountProjectView({ routeName: 'shop' })
            expect(conflicting.get('[data-testid="project-toolbar"] [data-testid="project-name-conflict"]').text())
                .toContain('Links cannot tell the two apart.')

            vi.mocked(getProjects).mockResolvedValue([DIRECT] as any)
            const unique = await mountProjectView({ routeName: 'shop' })
            expect(unique.find('[data-testid="project-name-conflict"]').exists()).toBe(false)
        })

        it('asks again on the next selection after the request failed', async () => {
            const route = reactive({ params: { name: 'shop' }, query: {} as Record<string, unknown>, path: '/project/shop' })
            vi.mocked(useRoute).mockReturnValue(route as any)
            vi.mocked(getProjects).mockRejectedValueOnce(new Error('down'))
            const wrapper = await mountProjectView({ routeName: 'shop' })
            expect(wrapper.find('[data-testid="manage-sboms"]').exists()).toBe(false)

            vi.mocked(getProjects).mockResolvedValue([DIRECT] as any)
            await selectVulnerability(route, 'CVE-2026-0001')

            expect(getProjects).toHaveBeenCalledTimes(2)
            expect(wrapper.find('[data-testid="manage-sboms"]').exists()).toBe(true)
        })
    })
})
