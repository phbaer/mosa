import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { computed, ref } from 'vue'
import Settings from '../Settings.vue'
import * as api from '../../lib/api'

vi.mock('../../lib/api', () => ({
    getRoles: vi.fn(),
    getAccessOverview: vi.fn().mockResolvedValue({ mode: 'assigned', pending: [], blocked: {}, bootstrap_sysadmin: null, groups: { claim: null, grants: [], seen: [], by_user: {} } }),
    getSignInDirectory: vi.fn(),
    updateRoles: vi.fn(),
    uploadRoles: vi.fn(),
    getTeamGroups: vi.fn(),
    updateTeamGroups: vi.fn(),
    getTeamMappingTeams: vi.fn(() => Promise.resolve({ format: 'teams', teams: { Security: {} }, warnings: [] })),
    getRescoreCatalog: vi.fn().mockResolvedValue({}),
    getRescoreRules: vi.fn(),
    updateRescoreRules: vi.fn(),
    uploadRescoreRules: vi.fn(),
    getPerformanceStatus: vi.fn(),
    listProjectArchiveSnapshots: vi.fn(),
    applyProjectArchiveImport: vi.fn(),
    getProjectArchiveSnapshotDownloadUrl: vi.fn(),
    getProjectArchiveTaskDownloadUrl: vi.fn(),
    startProjectArchiveExport: vi.fn(),
    uploadProjectArchiveImport: vi.fn(),
    waitForProjectArchiveTask: vi.fn(),
}))

const PERSON = { role: 'ANALYST', sysadmin: false, teams: [] }
const AUTOMATION_USER = { ...PERSON, automation: true }

const TokensPanelStub = {
    template: '<button data-testid="tokens-panel-stub" @click="$emit(\'open-user-roles\')">tokens</button>',
    emits: ['open-user-roles'],
}

const mountUserRoles = async (signedIn: Record<string, unknown> = { username: 'admin', role: 'REVIEWER', sysadmin: true }) => {
    const user = ref(signedIn)
    const wrapper = mount(Settings, {
        global: {
            provide: { user, realRole: computed(() => user.value.role) },
            stubs: {
                'router-link': true, TeamMappingEditor: true, AssessmentEmailSettingsPanel: true, ManagedFeedFindingsSettingsPanel: true,
                AutomationTokensPanel: TokensPanelStub,
            },
        },
    })
    await tab(wrapper, 'User Roles').trigger('click')
    await flushPromises()
    return wrapper
}

const tab = (wrapper: VueWrapper, name: string) => wrapper.findAll('[role="tab"]').find(el => el.text() === name)!
const card = (wrapper: VueWrapper, username: string) =>
    wrapper.findAll('.user-card').find(row => row.text().includes(username))!
const roleButton = (wrapper: VueWrapper, username: string, label: string) =>
    card(wrapper, username).get(`button[aria-label="${label}"]`)
const save = async (wrapper: VueWrapper) => {
    await wrapper.get('form').trigger('submit')
    await flushPromises()
    return vi.mocked(api.updateRoles).mock.calls.at(-1)![0]
}

describe('automation users in User Roles', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(api.getSignInDirectory).mockResolvedValue({ users: [], bootstrap_sysadmin: null })
        vi.mocked(api.updateRoles).mockResolvedValue({ status: 'success', message: 'Saved' })
    })

    it('keeps the automation flag of a user when the directory is saved', async () => {
        vi.mocked(api.getRoles).mockResolvedValue({ 'ci-shop': { automation: true }, rita: 'REVIEWER' })
        const wrapper = await mountUserRoles()

        expect(await save(wrapper)).toEqual({
            'ci-shop': AUTOMATION_USER,
            rita: { role: 'REVIEWER', sysadmin: false, teams: [] },
        })
        wrapper.unmount()
    })

    it('shows an automation user as none of the roles, without teams, and says what it is', async () => {
        vi.mocked(api.getRoles).mockResolvedValue({ 'ci-shop': { automation: true } })
        const wrapper = await mountUserRoles()

        expect(wrapper.get('[data-testid="automation-user-help"]').text()).toContain('cannot sign in')
        expect(roleButton(wrapper, 'ci-shop', 'Automation user').attributes('aria-pressed')).toBe('true')
        for (const label of ['Analyst', 'Reviewer', 'System administrator']) {
            const button = roleButton(wrapper, 'ci-shop', label)
            expect(button.attributes('aria-pressed')).toBe('false')
            expect(button.attributes('disabled')).toBeDefined()
        }
        expect(card(wrapper, 'ci-shop').get('[data-testid="automation-user-note"]').text())
            .toContain('Cannot sign in. Holds SBOM upload tokens.')
        expect(card(wrapper, 'ci-shop').findComponent({ name: 'MembershipPicker' }).exists()).toBe(false)
        wrapper.unmount()
    })

    it('clears reviewer, sysadmin and teams when a user is switched to an automation user', async () => {
        vi.mocked(api.getRoles).mockResolvedValue({ pipeline: { role: 'REVIEWER', sysadmin: true, teams: ['Security'] } })
        const wrapper = await mountUserRoles()

        await roleButton(wrapper, 'pipeline', 'Automation user').trigger('click')

        expect(roleButton(wrapper, 'pipeline', 'Reviewer').attributes('aria-pressed')).toBe('false')
        expect(roleButton(wrapper, 'pipeline', 'System administrator').attributes('aria-pressed')).toBe('false')
        expect(await save(wrapper)).toEqual({ pipeline: AUTOMATION_USER })
        wrapper.unmount()
    })

    it('makes an automation user a person again, as an analyst without teams', async () => {
        vi.mocked(api.getRoles).mockResolvedValue({ 'ci-shop': { automation: true } })
        const wrapper = await mountUserRoles()

        await roleButton(wrapper, 'ci-shop', 'Automation user').trigger('click')

        expect(roleButton(wrapper, 'ci-shop', 'Reviewer').attributes('disabled')).toBeUndefined()
        expect(card(wrapper, 'ci-shop').find('[data-testid="automation-user-note"]').exists()).toBe(false)
        expect(await save(wrapper)).toEqual({ 'ci-shop': PERSON })
        wrapper.unmount()
    })

    it('does not offer the switch for the bootstrap sysadmin or for the signed-in user', async () => {
        vi.mocked(api.getSignInDirectory).mockResolvedValue({ users: [], bootstrap_sysadmin: 'root' })
        vi.mocked(api.getRoles).mockResolvedValue({ root: PERSON, admin: { ...PERSON, sysadmin: true }, rita: PERSON })
        const wrapper = await mountUserRoles()

        const bootstrap = roleButton(wrapper, 'root', 'Automation user')
        expect(bootstrap.attributes('disabled')).toBeDefined()
        expect(bootstrap.attributes('title')).toBe('The system administrator set by the operator cannot be an automation user.')
        const self = roleButton(wrapper, 'admin', 'Automation user')
        expect(self.attributes('disabled')).toBeDefined()
        expect(self.attributes('title')).toBe('You cannot turn your own account into an automation user.')
        expect(roleButton(wrapper, 'rita', 'Automation user').attributes('disabled')).toBeUndefined()
        wrapper.unmount()
    })

    it('lets a mark on the bootstrap sysadmin, as an uploaded file can carry it, be taken off', async () => {
        vi.mocked(api.getSignInDirectory).mockResolvedValue({ users: [], bootstrap_sysadmin: 'root' })
        vi.mocked(api.getRoles).mockResolvedValue({ root: { automation: true } })
        const wrapper = await mountUserRoles()

        await roleButton(wrapper, 'root', 'Automation user').trigger('click')

        expect(roleButton(wrapper, 'root', 'Automation user').attributes('disabled')).toBeDefined()
        expect(await save(wrapper)).toEqual({ root: PERSON })
        wrapper.unmount()
    })

    it('adds a new automation user by name', async () => {
        vi.mocked(api.getRoles).mockResolvedValue({ rita: PERSON })
        const wrapper = await mountUserRoles()

        await wrapper.findAll('button').find(button => button.text() === 'Add user')!.trigger('click')
        const added = wrapper.findAll('.user-card').find(row => row.find('input.user-subject-input').exists())!
        await added.get('input.user-subject-input').setValue('ci-shop')
        await added.get('button[aria-label="Automation user"]').trigger('click')

        expect(await save(wrapper)).toEqual({ rita: PERSON, 'ci-shop': AUTOMATION_USER })
        wrapper.unmount()
    })

    it('saves a signed-in identity that was marked as an automation user', async () => {
        vi.mocked(api.getSignInDirectory).mockResolvedValue({ bootstrap_sysadmin: null, users: [
            { username: 'build-bot', email: null, first_login_at: '2026-01-01', last_login_at: '2026-01-02' },
            { username: 'visitor', email: null, first_login_at: '2026-01-01', last_login_at: '2026-01-02' },
        ] })
        vi.mocked(api.getRoles).mockResolvedValue({})
        const wrapper = await mountUserRoles()

        await roleButton(wrapper, 'build-bot', 'Automation user').trigger('click')

        // The other identity has no entry of its own and gets none.
        expect(await save(wrapper)).toEqual({ 'build-bot': AUTOMATION_USER })
        wrapper.unmount()
    })

    it('filters the directory by automation users, and leaves them out of the analysts', async () => {
        vi.mocked(api.getRoles).mockResolvedValue({ 'ci-shop': { automation: true }, rita: PERSON })
        const wrapper = await mountUserRoles()
        const usernames = () => wrapper.findAll('.user-card').map(row => row.get('.user-subject-display').text())
        const roleFilter = wrapper.get('select[aria-label="All roles"]')

        await roleFilter.setValue('automation')
        expect(usernames()).toEqual(['ci-shop'])
        await roleFilter.setValue('ANALYST')
        expect(usernames()).toEqual(['rita'])
        wrapper.unmount()
    })

    it('shows the upload tokens on the access tokens tab for a sysadmin and leads from there to User Roles', async () => {
        vi.mocked(api.getRoles).mockResolvedValue({})
        const user = ref({ username: 'admin', role: 'REVIEWER', sysadmin: true })
        const wrapper = mount(Settings, {
            global: {
                provide: { user, realRole: computed(() => user.value.role) },
                stubs: {
                    'router-link': true, TeamMappingEditor: true, AssessmentEmailSettingsPanel: true, ManagedFeedFindingsSettingsPanel: true,
                    AccessTokensPanel: { template: '<div data-testid="own-tokens-stub" />' },
                    AutomationTokensPanel: TokensPanelStub,
                },
            },
        })
        await flushPromises()

        // One tab for every token; there is no tab of its own for upload tokens.
        expect(tab(wrapper, 'Upload tokens')).toBeUndefined()
        expect(wrapper.find('[data-testid="tokens-panel-stub"]').exists()).toBe(false)
        await tab(wrapper, 'Access Tokens').trigger('click')
        expect(wrapper.find('[data-testid="own-tokens-stub"]').exists()).toBe(true)

        await wrapper.get('[data-testid="tokens-panel-stub"]').trigger('click')
        expect(tab(wrapper, 'User Roles').attributes('aria-selected')).toBe('true')
        wrapper.unmount()
    })

    it('shows only their own access tokens to a user who is not a sysadmin', async () => {
        const user = ref({ username: 'rita', role: 'REVIEWER', sysadmin: false })
        const wrapper = mount(Settings, {
            global: {
                provide: { user, realRole: computed(() => user.value.role) },
                stubs: {
                    'router-link': true,
                    AccessTokensPanel: { template: '<div data-testid="own-tokens-stub" />' },
                    AutomationTokensPanel: TokensPanelStub,
                },
            },
        })
        await flushPromises()
        await tab(wrapper, 'Access Tokens').trigger('click')

        expect(wrapper.find('[data-testid="own-tokens-stub"]').exists()).toBe(true)
        expect(wrapper.find('[data-testid="tokens-panel-stub"]').exists()).toBe(false)
        wrapper.unmount()
    })
})

describe('behaviour settings tab', () => {
    it('hosts the assessment email and managed feed settings, not User Roles or the feeds tab', async () => {
        const wrapper = await mountUserRoles()
        expect(wrapper.find('assessment-email-settings-panel-stub').exists()).toBe(false)
        expect(wrapper.find('managed-feed-findings-settings-panel-stub').exists()).toBe(false)

        await tab(wrapper, 'Behaviour').trigger('click')
        await flushPromises()
        expect(tab(wrapper, 'Behaviour').attributes('aria-selected')).toBe('true')
        expect(wrapper.get('[data-testid="behaviour-settings"]').find('assessment-email-settings-panel-stub').exists()).toBe(true)
        expect(wrapper.get('[data-testid="behaviour-settings"]').find('managed-feed-findings-settings-panel-stub').exists()).toBe(true)

        await tab(wrapper, 'Vulnerability feeds').trigger('click')
        await flushPromises()
        expect(wrapper.find('[data-testid="behaviour-settings"]').exists()).toBe(false)
    })
})

describe('settings tab order', () => {
    it('groups the sysadmin tabs as people and teams (4), assessment (3), behaviour and system (6)', async () => {
        const wrapper = await mountUserRoles()
        const groups: number[] = [0]
        for (const child of wrapper.get('[role="tablist"]').element.children) {
            if (child.getAttribute('data-testid') === 'settings-tab-group') groups.push(0)
            else if (child.getAttribute('role') === 'tab') groups[groups.length - 1]++
        }
        expect(groups).toEqual([4, 3, 6])
    })
})
