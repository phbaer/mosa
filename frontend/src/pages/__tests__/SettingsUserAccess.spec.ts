import { describe, it, expect, vi, beforeEach } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { computed, ref } from 'vue'
import Settings from '../Settings.vue'
import * as api from '../../lib/api'

// Access to mosa for assigned users only (ADR 0042) in the User Roles tab.
vi.mock('../../lib/api', () => ({
    getRoles: vi.fn(),
    getSignInDirectory: vi.fn(),
    getAccessOverview: vi.fn(),
    getAccessAudit: vi.fn(),
    grantAccess: vi.fn(),
    dismissPendingUser: vi.fn(),
    blockUser: vi.fn(),
    unblockUser: vi.fn(),
    grantGroupAccess: vi.fn(),
    removeGroupAccess: vi.fn(),
    updateRoles: vi.fn(),
    uploadRoles: vi.fn(),
    getTeamGroups: vi.fn(),
    updateTeamGroups: vi.fn(),
    getTeamMappingTeams: vi.fn(() => Promise.resolve({ format: 'teams', teams: {}, warnings: [] })),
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

const identity = (username: string) => ({
    username, email: `${username}@example.test`,
    first_login_at: '2026-12-20T10:00:00+00:00', last_login_at: '2026-12-22T10:00:00+00:00',
})
const overview = (extra: Partial<api.AccessOverview> = {}): api.AccessOverview => ({
    mode: 'assigned', pending: [], blocked: {}, bootstrap_sysadmin: 'root',
    groups: { claim: null, grants: [], seen: [], by_user: {} }, ...extra,
})

const mountUserRoles = async () => {
    const user = ref({ username: 'admin', role: 'REVIEWER', sysadmin: true })
    const wrapper = mount(Settings, {
        global: {
            provide: { user, realRole: computed(() => user.value.role) },
            stubs: { 'router-link': true, TeamMappingEditor: true, AssessmentEmailSettingsPanel: true, ManagedFeedFindingsSettingsPanel: true, AutomationTokensPanel: true },
        },
    })
    await wrapper.findAll('[role="tab"]').find(el => el.text() === 'User Roles')!.trigger('click')
    await flushPromises()
    return wrapper
}
const card = (wrapper: VueWrapper, username: string) =>
    wrapper.findAll('.user-card').find(row => row.text().includes(username))!
const button = (scope: VueWrapper | ReturnType<VueWrapper['get']>, text: string) =>
    scope.findAll('button').find(el => el.text() === text)!
const save = async (wrapper: VueWrapper) => {
    await wrapper.get('form').trigger('submit')
    await flushPromises()
    return vi.mocked(api.updateRoles).mock.calls.at(-1)![0]
}

describe('access in User Roles', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(api.getRoles).mockResolvedValue({ admin: { sysadmin: true }, ann: 'ANALYST' })
        vi.mocked(api.getSignInDirectory).mockResolvedValue({
            users: ['admin', 'ann', 'newcomer'].map(identity), bootstrap_sysadmin: 'root',
        })
        vi.mocked(api.getAccessOverview).mockResolvedValue(overview({ pending: [identity('newcomer')] }))
        vi.mocked(api.updateRoles).mockResolvedValue({ status: 'success', message: 'Saved' })
    })

    it('lists the users waiting for access and grants one a role', async () => {
        const wrapper = await mountUserRoles()
        const waiting = wrapper.get('[data-testid="access-pending-users"]')
        expect(waiting.text()).toContain('newcomer')
        expect(waiting.text()).toContain('newcomer@example.test')

        vi.mocked(api.grantAccess).mockResolvedValue(overview())
        await button(waiting, 'Grant reviewer').trigger('click')
        await flushPromises()
        expect(api.grantAccess).toHaveBeenCalledWith('newcomer', 'REVIEWER')
        // The directory changed on the server, so the form is read again.
        expect(api.getRoles).toHaveBeenCalledTimes(2)
    })

    it('keeps unsaved edits of other users when access is granted', async () => {
        const directory = { admin: { sysadmin: true }, ann: 'ANALYST' as const }
        const serve = (assignments: any, revision: string) => vi.mocked(api.getRoles).mockImplementation(async onRevision => {
            onRevision?.(revision)
            return assignments
        })
        vi.mocked(api.grantAccess).mockResolvedValue(overview())
        for (const [granted, revision] of [
            [{ ...directory, newcomer: 'REVIEWER' }, 'r2'],
            // Somebody else changed Ann: saving must still be refused.
            [{ ...directory, ann: 'REVIEWER', newcomer: 'REVIEWER' }, 'r1'],
        ] as const) {
            serve(directory, 'r1')
            const wrapper = await mountUserRoles()
            await button(card(wrapper, 'ann'), 'Remove access').trigger('click')
            serve(granted, 'r2')
            await button(wrapper.get('[data-testid="access-pending-users"]'), 'Grant reviewer').trigger('click')
            await flushPromises()
            const saved = await save(wrapper)
            expect(saved).toHaveProperty('newcomer.role', 'REVIEWER')
            expect(saved).not.toHaveProperty('ann')
            expect(vi.mocked(api.updateRoles).mock.calls.at(-1)![1]).toBe(revision)
            wrapper.unmount()
        }
    })

    it('dismisses a waiting user', async () => {
        const wrapper = await mountUserRoles()
        vi.mocked(api.dismissPendingUser).mockResolvedValue(overview())
        await button(wrapper.get('[data-testid="access-pending-users"]'), 'Dismiss').trigger('click')
        await flushPromises()
        expect(api.dismissPendingUser).toHaveBeenCalledWith('newcomer')
        expect(wrapper.find('[data-testid="access-pending-users"]').exists()).toBe(false)
    })

    it('shows who has access and saves a grant or a removal with the directory', async () => {
        const wrapper = await mountUserRoles()
        expect(card(wrapper, 'ann').get('[data-testid="user-access"]').text()).toContain('Has access')
        expect(card(wrapper, 'newcomer').get('[data-testid="user-access"]').text()).toContain('No access')

        await button(card(wrapper, 'newcomer'), 'Grant access').trigger('click')
        await button(card(wrapper, 'ann'), 'Remove access').trigger('click')
        const saved = await save(wrapper)
        expect(saved).toHaveProperty('newcomer')
        expect(saved).not.toHaveProperty('ann')
    })

    it('does not let a sysadmin remove or block their own access', async () => {
        const wrapper = await mountUserRoles()
        const own = card(wrapper, 'admin')
        expect(button(own, 'Remove access').attributes('disabled')).toBeDefined()
        expect(button(own, 'Block').attributes('disabled')).toBeDefined()
    })

    it('blocks a user with a reason and unblocks them', async () => {
        const wrapper = await mountUserRoles()
        await button(card(wrapper, 'ann'), 'Block').trigger('click')
        await button(card(wrapper, 'ann'), 'Block user').trigger('click')
        expect(wrapper.get('[data-testid="access-error"]').text()).toBe('Enter a reason for the block.')
        expect(api.blockUser).not.toHaveBeenCalled()

        vi.mocked(api.blockUser).mockResolvedValue(overview({
            blocked: { ann: { blocked_by: 'admin', blocked_at: '2026-12-22T11:00:00+00:00', reason: 'Left the team' } },
        }))
        await card(wrapper, 'ann').get('input[maxlength="500"]').setValue('Left the team')
        await button(card(wrapper, 'ann'), 'Block user').trigger('click')
        await flushPromises()
        expect(api.blockUser).toHaveBeenCalledWith('ann', 'Left the team')
        const access = card(wrapper, 'ann').get('[data-testid="user-access"]')
        expect(access.text()).toContain('Blocked')
        expect(access.get('.access-badge').attributes('title')).toContain('Left the team')

        vi.mocked(api.unblockUser).mockResolvedValue(overview())
        await button(card(wrapper, 'ann'), 'Unblock').trigger('click')
        await flushPromises()
        expect(api.unblockUser).toHaveBeenCalledWith('ann')
        expect(card(wrapper, 'ann').get('[data-testid="user-access"]').text()).toContain('Has access')
    })

    it('warns when everyone the identity provider admits has access', async () => {
        vi.mocked(api.getAccessOverview).mockResolvedValue(overview({ mode: 'open' }))
        const wrapper = await mountUserRoles()
        expect(wrapper.get('[data-testid="access-open-mode"]').text()).toContain('MOSA_ACCESS_MODE is open')
        expect(card(wrapper, 'newcomer').get('[data-testid="user-access"]').text()).toContain('Has access')
    })

    it('reads the access record when it is opened', async () => {
        vi.mocked(api.getAccessAudit).mockResolvedValue([
            { id: 2, occurred_at: '2026-12-22T11:00:00+00:00', actor: 'admin', action: 'blocked', subject: 'ann', detail: { reason: 'Left the team' } },
            { id: 1, occurred_at: '2026-12-22T09:00:00+00:00', actor: 'environment', action: 'upgrade_grant', subject: '', detail: { granted: ['ann'] } },
        ])
        const wrapper = await mountUserRoles()
        const record = wrapper.get('[data-testid="access-record"]')
        ;(record.element as HTMLDetailsElement).open = true
        await record.trigger('toggle')
        await flushPromises()
        const parts = record.findAll('li').map(item => item.findAll('span').map(part => part.text()))
        expect(parts).toEqual([
            ['admin', 'blocked', 'ann', '· Left the team'],
            ['environment', 'granted existing users at the upgrade', '· 1'],
        ])
    })

    describe('groups from the identity provider', () => {
        const groups = (extra: Partial<api.AccessGroups> = {}): api.AccessGroups => ({
            claim: 'groups', grants: [], seen: [], by_user: {}, ...extra,
        })
        const staff: api.GroupGrant = {
            group: 'staff', role: 'ANALYST', granted_by: 'admin', granted_at: '2026-12-23T09:00:00+00:00', members: ['newcomer'],
        }

        it('says that groups grant nothing until the claim is configured', async () => {
            const wrapper = await mountUserRoles()
            expect(wrapper.get('[data-testid="access-groups-off"]').text()).toContain('MOSA_OIDC_GROUPS_CLAIM')
        })

        it('shows the groups of waiting users and grants a seen group a role', async () => {
            vi.mocked(api.getAccessOverview).mockResolvedValue(overview({
                pending: [{ ...identity('newcomer'), groups: ['staff', 'ops'] }],
                groups: groups({ seen: [{ group: 'ops', members: 1 }, { group: 'staff', members: 1 }] }),
            }))
            const wrapper = await mountUserRoles()
            expect(wrapper.get('[data-testid="access-pending-groups"]').text()).toBe('Groups: staff, ops')
            const section = wrapper.get('[data-testid="access-groups"]')
            expect(section.text()).toContain('mosa reads the groups claim at each sign-in')
            expect(section.findAll('datalist option').map(option => option.attributes('value'))).toEqual(['ops', 'staff'])

            vi.mocked(api.grantGroupAccess).mockResolvedValue(overview({
                groups: groups({ grants: [staff], by_user: { newcomer: { role: 'ANALYST', groups: ['staff'] } } }),
            }))
            await section.get('[data-testid="access-group-name"]').setValue(' staff ')
            await section.get('select').setValue('REVIEWER')
            await button(section, 'Grant group').trigger('click')
            await flushPromises()
            expect(api.grantGroupAccess).toHaveBeenCalledWith('staff', 'REVIEWER')
            expect(wrapper.find('[data-testid="access-pending-users"]').exists()).toBe(false)
            expect(card(wrapper, 'newcomer').get('[data-testid="user-access"]').text()).toContain('Access through staff as Analyst')
            expect(wrapper.get('[data-testid="access-group"]').text()).toContain('1 signed-in user')
        })

        it('changes a group role and removes a group after confirming', async () => {
            vi.mocked(api.getAccessOverview).mockResolvedValue(overview({ groups: groups({ grants: [staff] }) }))
            const wrapper = await mountUserRoles()
            const row = wrapper.get('[data-testid="access-group"]')
            vi.mocked(api.grantGroupAccess).mockResolvedValue(overview({ groups: groups({ grants: [{ ...staff, role: 'REVIEWER' }] }) }))
            await row.get('select').setValue('REVIEWER')
            await flushPromises()
            expect(api.grantGroupAccess).toHaveBeenCalledWith('staff', 'REVIEWER')

            await button(wrapper.get('[data-testid="access-group"]'), 'Remove').trigger('click')
            expect(api.removeGroupAccess).not.toHaveBeenCalled()
            vi.mocked(api.removeGroupAccess).mockResolvedValue(overview({ groups: groups() }))
            await button(wrapper.get('[data-testid="access-group"]'), 'Remove access').trigger('click')
            await flushPromises()
            expect(api.removeGroupAccess).toHaveBeenCalledWith('staff')
            expect(wrapper.find('[data-testid="access-group"]').exists()).toBe(false)
            expect(wrapper.get('[data-testid="access-groups"]').text()).toContain('No group has access yet.')
        })

        it('names a group change in the access record', async () => {
            vi.mocked(api.getAccessAudit).mockResolvedValue([
                { id: 3, occurred_at: '2026-12-23T09:00:00+00:00', actor: 'admin', action: 'group_removed', subject: 'group:staff', detail: { group: 'staff', before: 'ANALYST' } },
            ])
            const wrapper = await mountUserRoles()
            const record = wrapper.get('[data-testid="access-record"]')
            ;(record.element as HTMLDetailsElement).open = true
            await record.trigger('toggle')
            await flushPromises()
            expect(record.get('li').findAll('span').map(part => part.text())).toEqual(['admin', 'removed group', 'group:staff', '· ANALYST'])
        })
    })

    it('shows why the user directory cannot be read and keeps the upload that repairs it', async () => {
        const detail = 'The user directory on the server cannot be read (line 1, column 40).'
        vi.mocked(api.getRoles).mockRejectedValue(
            Object.assign(new Error('Request failed with status code 409'), { response: { status: 409, data: { detail } } }),
        )
        const wrapper = await mountUserRoles()
        expect(wrapper.text()).toContain(detail)
        expect(wrapper.text()).not.toContain('status code 409')
        expect(wrapper.findAll('.user-card')).toHaveLength(0)
        expect(wrapper.find('input[type="file"]').exists()).toBe(true)
    })
})
