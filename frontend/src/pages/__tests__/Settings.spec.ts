import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import Settings from '../Settings.vue'
import MembershipPicker from '../../components/MembershipPicker.vue'
import * as api from '../../lib/api'
import { sourceWritesDisabled } from '../../lib/sourceWritePolicy'
import { ref, computed } from 'vue'

vi.mock('../../lib/api', () => ({
    applyProjectArchiveImport: vi.fn(),
    getProjectArchiveSnapshotDownloadUrl: vi.fn(),
    getProjectArchiveTaskDownloadUrl: vi.fn(),
    getRoles: vi.fn(),
    getAccessOverview: vi.fn().mockResolvedValue({ mode: 'assigned', pending: [], blocked: {}, bootstrap_sysadmin: null, groups: { claim: null, grants: [], seen: [], by_user: {} } }),
    getSignInDirectory: vi.fn().mockResolvedValue({ users: [], bootstrap_sysadmin: null }),
    getAutoAnalysisGuidance: vi.fn(),
    getTeamGroups: vi.fn(),
    listProjectArchiveSnapshots: vi.fn(),
    startProjectArchiveExport: vi.fn(),
    updateAutoAnalysisGuidance: vi.fn(),
    updateTeamGroups: vi.fn(),
    uploadProjectArchiveImport: vi.fn(),
    uploadAutoAnalysisGuidance: vi.fn(),
    uploadRoles: vi.fn(),
    getTeamMapping: vi.fn(),
    uploadTeamMapping: vi.fn(),
    updateTeamMapping: vi.fn(),
    getTeamMappingTeams: vi.fn(() => Promise.resolve({ format: 'teams', teams: {}, warnings: [] })),
    getTeamMappingReport: vi.fn(() => Promise.resolve({ status: 'ready', stale: false, built_at: null, error: null, report: null })),
    getTeamMappingTree: vi.fn(),
    previewTeamMapping: vi.fn(),
    getRescoreCatalog: vi.fn().mockResolvedValue({}),
    getRescoreRules: vi.fn(),
    getPerformanceStatus: vi.fn(),
    uploadRescoreRules: vi.fn(),
    updateRescoreRules: vi.fn(),
    waitForProjectArchiveTask: vi.fn(),
}))

describe('Settings.vue', () => {
    const mockUser = ref({ role: 'REVIEWER', sysadmin: true })

    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(api.getTeamMapping).mockResolvedValue({ 'comp': 'team' })
        vi.mocked(api.getTeamGroups).mockResolvedValue({})
        vi.mocked(api.getRoles).mockResolvedValue({ 'user': 'REVIEWER' })
        vi.mocked(api.getRescoreRules).mockResolvedValue({ transitions: [] })
        vi.mocked(api.listProjectArchiveSnapshots).mockResolvedValue([])
        vi.mocked(api.getPerformanceStatus).mockResolvedValue({
            python: {
                implementation: 'CPython',
                version: '3.14.4',
                free_threaded_build: true,
                gil_enabled: false,
                free_threading_active: true,
                free_threading_required: true,
            },
            group_queries: {
                workers: 4, max_pending: 8, capacity: 12,
                outstanding: 2, active: 1, queued: 1,
                accepted_total: 20, completed_total: 18, rejected_total: 1,
                superseded_total: 0, failed_total: 0, max_outstanding: 4,
                queue_time_ms_total: 12, execution_time_ms_total: 120,
            },
            group_builds: {
                workers: 2, max_pending: 4, capacity: 6,
                outstanding: 0, active: 0, queued: 0, waiting: 0,
                accepted_total: 4, completed_total: 4, failed_total: 0,
                max_outstanding: 1, queue_time_ms_total: 0,
                execution_time_ms_total: 80,
            },
            group_details: {
                workers: 2, max_pending: 8, capacity: 10,
                outstanding: 0, active: 0, queued: 0, waiting: 0,
                accepted_total: 8, completed_total: 8, failed_total: 0,
                max_outstanding: 2, queue_time_ms_total: 0,
                execution_time_ms_total: 40,
            },
            grouped_tasks: { total: 3, by_status: { completed: 2, running: 1 } },
            cache: {
                memory_entries: 32, memory_entry_limit: 256,
                dirty_entries: 0, write_pending: false, write_errors: 0,
                named_project_queries: 2, named_project_query_limit: 128,
                active_projects: 3,
            },
        })
    })

    it('gives analysts their access tokens and nothing else', async () => {
        const analyst = ref({ role: 'ANALYST' })
        const wrapper = mount(Settings, {
            global: {
                provide: { user: analyst, realRole: computed(() => analyst.value.role) },
                stubs: { 'router-link': true, AccessTokensPanel: { template: '<div data-testid="tokens-stub" />' } },
            },
        })
        await flushPromises()

        const tabs = wrapper.findAll('.border-b-2').map((tab) => tab.text())
        expect(tabs).toEqual(['Access Tokens'])
        expect(wrapper.find('[data-testid="tokens-stub"]').exists()).toBe(true)
        expect(wrapper.text()).not.toContain('Team Mapping Configuration')
        expect(api.getTeamMapping).not.toHaveBeenCalled()
        expect(api.getRoles).not.toHaveBeenCalled()
    })

    it('keeps Team Mapping as the reviewer default and offers the tokens tab', async () => {
        const wrapper = mount(Settings, {
            global: {
                provide: { user: mockUser, realRole: computed(() => mockUser.value.role) },
                stubs: { 'router-link': true, AccessTokensPanel: { template: '<div data-testid="tokens-stub" />' } },
            },
        })
        await flushPromises()

        expect(wrapper.find('[data-testid="tokens-stub"]').exists()).toBe(false)
        const tokensTab = wrapper.findAll('button').find((button) => button.text() === 'Access Tokens')!
        await tokensTab.trigger('click')
        expect(wrapper.find('[data-testid="tokens-stub"]').exists()).toBe(true)
    })

    it('shows Rescore Rules tab for reviewers', async () => {
        const wrapper = mount(Settings, {
            global: {
                provide: {
                    user: mockUser,
                    realRole: computed(() => mockUser.value.role)
                },
                stubs: ['router-link']
            }
        })

        await wrapper.vm.$nextTick()

        const tabs = wrapper.findAll('button')
        const rescoreTab = tabs.find(t => t.text().includes('Rescore Rules'))
        expect(rescoreTab?.exists()).toBe(true)
    })

    it('shows live backend runtime and capacity information to reviewers', async () => {
        const wrapper = mount(Settings, {
            global: {
                provide: {
                    user: mockUser,
                    realRole: computed(() => mockUser.value.role)
                },
                stubs: ['router-link']
            }
        })

        await flushPromises()
        const runtimeTab = wrapper.findAll('button')
            .find(button => button.text().includes('Runtime'))
        await runtimeTab?.trigger('click')
        await flushPromises()

        expect(api.getPerformanceStatus).toHaveBeenCalledOnce()
        expect(wrapper.get('[data-testid="backend-python-version"]').text()).toContain('CPython 3.14.4')
        expect(wrapper.get('[data-testid="backend-gil-state"]').text()).toContain('GIL disabled')
        expect(wrapper.get('[data-testid="backend-executor-queries"]').text()).toContain('Capacity')
        expect(wrapper.get('[data-testid="backend-runtime-panel"]').text()).toContain('Named queries')
    })

    it('shows the team mapping editor on the Team Mapping tab', async () => {
        const wrapper = mount(Settings, {
            global: {
                provide: {
                    user: mockUser,
                    realRole: computed(() => mockUser.value.role)
                },
                stubs: { 'router-link': true, TeamMappingEditor: { template: '<div data-testid="team-mapping-editor-stub" />' } },
            }
        })

        await flushPromises()

        expect(wrapper.find('[data-testid="team-mapping-editor-stub"]').exists()).toBe(true)
        // The team document feeds the team groups editor.
        expect(api.getTeamMappingTeams).toHaveBeenCalled()
    })

    it('shows a signed-in account without an email by its immutable subject', async () => {
        vi.mocked(api.getSignInDirectory).mockResolvedValueOnce({ bootstrap_sysadmin: null, users: [
            { username: 'no-mail', email: null, first_login_at: '2026-01-01', last_login_at: '2026-01-02' },
        ] })
        const wrapper = mount(Settings, { global: {
            provide: { user: mockUser, realRole: computed(() => mockUser.value.role) },
            stubs: { 'router-link': true, TeamMappingEditor: true },
        } })
        try {
            await wrapper.findAll('[role="tab"]').find(tab => tab.text() === 'User Roles')!.trigger('click')
            await flushPromises()
            const card = wrapper.findAll('.user-card').find(row => row.text().includes('no-mail'))!
            expect(card.get('.user-card-identity').text()).toContain('no-mail')
            expect(card.get('[title="SSO manages the user ID and email."]').text()).toContain('SSO')
            const pending = wrapper.findAll('.user-card').find(row => row.find('.user-subject-display').exists())!
            expect(pending.find('[title="SSO manages the user ID and email."]').exists()).toBe(false)
            expect(card.find('[title="Email"]').exists()).toBe(false)
            expect(card.get('time').attributes('datetime')).toBe('2026-01-02')
        } finally { wrapper.unmount() }
    })

    it('merges new SSO sign-ins without resetting filters or unsaved grants', async () => {
        vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
        const wrapper = mount(Settings, { global: {
            provide: { user: mockUser, realRole: computed(() => mockUser.value.role) },
            stubs: { 'router-link': true, TeamMappingEditor: true },
        } })
        try {
            const tab = (name: string) => wrapper.findAll('[role="tab"]').find(el => el.text() === name)!
            await tab('User Roles').trigger('click')
            await flushPromises()
            await wrapper.get('section[aria-label="Preconfigured users"] button[aria-label="System administrator"]').trigger('click')
            const search = wrapper.get('input[type="search"]')
            await search.setValue('example.org')
            const identity = { username: 'new-user', email: 'new@example.org', first_login_at: '2026-01-01', last_login_at: '2026-01-02' }
            vi.mocked(api.getSignInDirectory).mockResolvedValueOnce({ users: [identity], bootstrap_sysadmin: null })
            await vi.advanceTimersByTimeAsync(15_000)
            await flushPromises()
            expect(wrapper.text()).toContain(identity.email)
            expect((search.element as HTMLInputElement).value).toBe('example.org')
            await search.setValue('')
            expect(wrapper.findAll('.user-card')).toHaveLength(2)
            expect(wrapper.get('section[aria-label="Preconfigured users"] button[aria-label="System administrator"]').attributes('aria-pressed')).toBe('true')
            expect(api.getRoles).toHaveBeenCalledTimes(1)
            await tab('Team Groups').trigger('click')
            const requests = vi.mocked(api.getSignInDirectory).mock.calls.length
            await vi.advanceTimersByTimeAsync(30_000)
            expect(api.getSignInDirectory).toHaveBeenCalledTimes(requests)
        } finally {
            wrapper.unmount()
            vi.useRealTimers()
        }
    })

    it('asks before leaving Team Mapping with unsaved changes', async () => {
        const DirtyEditor = {
            emits: ['dirty-change'],
            mounted(this: any) { this.$emit('dirty-change', true) },
            template: '<div data-testid="team-mapping-editor-stub" />',
        }
        const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true)
        const wrapper = mount(Settings, {
            global: {
                provide: { user: mockUser, realRole: computed(() => mockUser.value.role) },
                stubs: { 'router-link': true, TeamMappingEditor: DirtyEditor },
            }
        })
        await flushPromises()
        const rolesTab = () => wrapper.findAll('button').find(button => button.text() === 'User Roles')!

        await rolesTab().trigger('click')
        await flushPromises()
        expect(confirm).toHaveBeenCalledTimes(1)
        expect(wrapper.find('[data-testid="team-mapping-editor-stub"]').exists()).toBe(true)

        await rolesTab().trigger('click')
        await flushPromises()
        expect(confirm).toHaveBeenCalledTimes(2)
        expect(wrapper.find('[data-testid="team-mapping-editor-stub"]').exists()).toBe(false)
        expect(wrapper.text()).toContain('User Roles Configuration')
        confirm.mockRestore()
    })

    it('offers every team of the team document, also teams without component entries', async () => {
        vi.mocked(api.getTeamMappingTeams).mockResolvedValue({
            format: 'teams',
            teams: {
                Core: { aliases: ['DE-Core'], components: ['core'] },
                Events: { projects: ['eventserver'] },
                Newcomers: {},
                Unknown: { components: ['*'] },
            },
            warnings: [],
        })
        const wrapper = mount(Settings, {
            global: {
                provide: { user: mockUser, realRole: computed(() => mockUser.value.role) },
                stubs: { 'router-link': true, TeamMappingEditor: true },
            },
        })
        await flushPromises()
        const teamGroupsTab = wrapper.findAll('button').find(button => button.text().includes('Team Groups'))
        await teamGroupsTab?.trigger('click')
        await wrapper.get('[data-testid="team-groups-json"]').setValue(JSON.stringify({ All: { teams: [], groups: [] } }))
        await flushPromises()

        const options = wrapper.findComponent(MembershipPicker).props('options')
        expect(options).toEqual(['Core', 'Events', 'Newcomers', 'Unknown'])
        expect(options).not.toContain('DE-Core')
    })

    it('configures nested groups from canonical mapped teams', async () => {
        vi.mocked(api.getTeamMappingTeams).mockResolvedValue({
            format: 'selectors',
            teams: {
                'Core-MUC': { aliases: ['Core Legacy'], components: ['core'] },
                '3rd Party': { components: ['vendor'] },
                Runtime: { components: ['runtime'] },
            },
            warnings: [],
        })
        vi.mocked(api.getTeamGroups).mockResolvedValue({
            'Core-MUC': {
                teams: ['Core-MUC', '3rd Party'],
                groups: [],
            },
            Engineering: {
                teams: ['Runtime'],
                groups: ['Core-MUC'],
            },
        })

        const wrapper = mount(Settings, {
            global: {
                provide: {
                    user: mockUser,
                    realRole: computed(() => mockUser.value.role)
                },
                stubs: ['router-link']
            }
        })

        await flushPromises()
        const teamGroupsTab = wrapper.findAll('button')
            .find(button => button.text().includes('Team Groups'))
        await teamGroupsTab?.trigger('click')
        await flushPromises()

        expect(wrapper.get('[data-testid="team-group-editor"]').text()).toContain('Core-MUC')
        const directTeamOptions = wrapper.findAllComponents(MembershipPicker)
            .filter(picker => picker.props('label') === 'Direct teams').flatMap(picker => picker.props('options'))
        expect(directTeamOptions).toContain('Core-MUC')
        expect(directTeamOptions).toContain('3rd Party')
        expect(directTeamOptions).not.toContain('Core Legacy')
        expect((wrapper.get('[data-testid="team-groups-json"]').element as HTMLTextAreaElement).value)
            .toContain('"groups": [')
    })

    it('saves explicit team and nested-group membership', async () => {
        vi.mocked(api.updateTeamGroups).mockResolvedValue({
            status: 'success',
            message: 'Saved',
        })
        const wrapper = mount(Settings, {
            global: {
                provide: {
                    user: mockUser,
                    realRole: computed(() => mockUser.value.role)
                },
                stubs: ['router-link']
            }
        })

        await flushPromises()
        const teamGroupsTab = wrapper.findAll('button')
            .find(button => button.text().includes('Team Groups'))
        await teamGroupsTab?.trigger('click')
        await flushPromises()

        const config = {
            'Core-MUC': {
                teams: ['Core-MUC', '3rd Party'],
                groups: [],
            },
            Engineering: {
                teams: [],
                groups: ['Core-MUC'],
            },
        }
        await wrapper.get('[data-testid="team-groups-json"]')
            .setValue(JSON.stringify(config))
        await wrapper.get('[data-testid="save-team-groups"]').trigger('click')
        await flushPromises()

        expect(vi.mocked(api.updateTeamGroups).mock.calls[0]![0]).toEqual(config)
    })

    it('loads and displays rescore rules in the editor', async () => {
        const mockRules = {
            transitions: [
                {
                    trigger: { state: 'NOT_AFFECTED' },
                    actions: { '3.1': { 'MC': 'N' } }
                }
            ]
        }
        vi.mocked(api.getRescoreRules).mockResolvedValue(mockRules)

        const wrapper = mount(Settings, {
            global: {
                provide: {
                    user: mockUser,
                    realRole: computed(() => mockUser.value.role)
                },
                stubs: ['router-link']
            }
        })

        await wrapper.vm.$nextTick()

        // Switch to rescore tab
        const buttons = wrapper.findAll('button')
        const rescoreTab = buttons.find(b => b.text().includes('Rescore Rules'))
        expect(rescoreTab).toBeDefined()
        await rescoreTab!.trigger('click')
        await wrapper.vm.$nextTick()
        await wrapper.vm.$nextTick() // Second tick for v-if

        const textarea = wrapper.find('textarea')
        expect(textarea.exists()).toBe(true)
        expect(textarea.element.value).toContain('NOT_AFFECTED')
        expect(textarea.element.value).toContain('MC')
    })

    it('saves rescore rules when Save Changes button is clicked', async () => {
        vi.mocked(api.updateRescoreRules).mockResolvedValue({ status: 'success', message: 'Saved' })

        const wrapper = mount(Settings, {
            global: {
                provide: {
                    user: mockUser,
                    realRole: computed(() => mockUser.value.role)
                },
                stubs: ['router-link']
            }
        })

        await wrapper.vm.$nextTick()

        // Switch to rescore tab
        const tabs = wrapper.findAll('button')
        const rescoreTab = tabs.find(t => t.text().includes('Rescore Rules'))
        await rescoreTab?.trigger('click')
        await wrapper.vm.$nextTick()

        const saveButton = wrapper.find('button.bg-green-600')
        await saveButton.trigger('click')

        expect(api.updateRescoreRules).toHaveBeenCalled()
    })

    describe('applying a project archive while writes to the source are disabled', () => {
        // A previewed archive on the Archives tab; `preview` is what the server said of it.
        const previewed = async (preview: Record<string, unknown>) => {
            vi.mocked(api.uploadProjectArchiveImport).mockResolvedValue({ task_id: 'task' })
            vi.mocked(api.waitForProjectArchiveTask).mockResolvedValue({
                id: 'task', kind: 'import_preview', status: 'completed', message: 'Ready', progress: 100,
                result: { project_name: 'direct:shop', versions: [], warnings: [], ...preview },
            } as any)
            const wrapper = mount(Settings, {
                global: {
                    provide: { user: mockUser, realRole: computed(() => mockUser.value.role) },
                    stubs: ['router-link'],
                },
            })
            await flushPromises()
            await wrapper.findAll('button').find(button => button.text() === 'Archives')!.trigger('click')
            await flushPromises()
            Object.defineProperty(wrapper.get('input[type="file"]').element, 'files', {
                value: [new File(['zip'], 'archive.zip')],
            })
            await wrapper.findAll('button').find(button => button.text() === 'Upload Preview')!.trigger('click')
            await flushPromises()
            return ['Create Missing', 'Update Existing'].map(
                label => wrapper.findAll('button').find(button => button.text() === label)!,
            )
        }

        beforeEach(() => { sourceWritesDisabled.value = true })
        afterEach(() => { sourceWritesDisabled.value = false })

        it('applies the archive of a direct project, which is written inside mosa', async () => {
            const [createMissing, updateExisting] = await previewed({ writes_to_source: false })

            expect(createMissing.attributes('disabled')).toBeUndefined()
            expect(updateExisting.attributes('disabled')).toBeUndefined()
            await createMissing.trigger('click')
            expect(api.applyProjectArchiveImport).toHaveBeenCalledWith('task', 'create_missing')
        })

        it('blocks an archive that writes to Dependency-Track, and one whose preview does not say', async () => {
            for (const preview of [{ writes_to_source: true }, {}]) {
                const buttons = await previewed(preview)
                for (const button of buttons) {
                    expect(button.attributes('disabled')).toBeDefined()
                    await button.trigger('click')
                }
            }
            expect(api.applyProjectArchiveImport).not.toHaveBeenCalled()
        })
    })

})
