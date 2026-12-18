import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import AutomationTokensPanel from '../AutomationTokensPanel.vue'
import AutomationTokenForm from '../AutomationTokenForm.vue'
import * as api from '../../lib/api'

vi.mock('../../lib/api', () => ({
    createAutomationToken: vi.fn(),
    getDirectProjects: vi.fn(() => Promise.resolve(['Shop API'])),
    listAutomationTokens: vi.fn(),
    revokeAutomationToken: vi.fn(),
}))

const token = (overrides: Record<string, unknown> = {}) => ({
    id: 't1', name: 'shop pipeline', scopes: ['sbom:upload:root/["Shop API","app@1"]', 'sbom:upload:root/["web shop","app@1"]'],
    sbom_grants: [{ project: 'Shop API', root_key: 'app@1' }, { project: 'web shop', root_key: 'app@1' }],
    created_at: '2026-01-01T00:00:00+00:00', expires_at: '2999-01-01T00:00:00+00:00',
    last_used_at: null, revoked_at: null, ...overrides,
})
const listing = (users: any[] = [], enabled = true) => ({ enabled, default_expiry_days: 90, max_expiry_days: 365, users })
const created = { ...token({ id: 't9', name: 'new pipeline' }), username: 'ci-shop', token: 'mosa_plain_value' }

const mountPanel = async () => {
    const wrapper = mount(AutomationTokensPanel)
    await flushPromises()
    return wrapper
}

describe('AutomationTokensPanel', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(api.listAutomationTokens).mockResolvedValue(listing([{ username: 'ci-shop', tokens: [token()] }]))
    })

    it('says that it is loading until the list arrives', async () => {
        let arrive!: (value: ReturnType<typeof listing>) => void
        vi.mocked(api.listAutomationTokens).mockReturnValue(new Promise(resolve => { arrive = resolve }))
        const wrapper = mount(AutomationTokensPanel)
        await flushPromises()
        expect(wrapper.find('[data-testid="automation-loading"]').exists()).toBe(true)

        arrive(listing())
        await flushPromises()
        expect(wrapper.find('[data-testid="automation-loading"]').exists()).toBe(false)
    })

    it('explains how to enable tokens when they are turned off', async () => {
        vi.mocked(api.listAutomationTokens).mockResolvedValue(listing([{ username: 'ci-shop', tokens: [] }], false))
        const wrapper = await mountPanel()

        expect(wrapper.get('[data-testid="automation-tokens-disabled"]').text()).toContain('MOSA_ACCESS_TOKENS_ENABLED=true')
        expect(wrapper.findComponent(AutomationTokenForm).exists()).toBe(false)
        expect(api.getDirectProjects).not.toHaveBeenCalled()
    })

    it('leads to User Roles when there is no automation user yet', async () => {
        vi.mocked(api.listAutomationTokens).mockResolvedValue(listing())
        const wrapper = await mountPanel()

        expect(wrapper.get('[data-testid="automation-no-users"]').text()).toContain('No automation users yet. Mark one under User Roles.')
        expect(wrapper.findComponent(AutomationTokenForm).exists()).toBe(false)
        await wrapper.get('[data-testid="automation-open-user-roles"]').trigger('click')
        expect(wrapper.emitted('open-user-roles')).toHaveLength(1)
    })

    it('shows the reason of the server when the list cannot be loaded', async () => {
        vi.mocked(api.listAutomationTokens).mockRejectedValue({ response: { data: { detail: 'Only a sysadmin can manage the tokens of automation users' } } })
        const wrapper = await mountPanel()

        expect(wrapper.get('[role="alert"]').text()).toBe('Only a sysadmin can manage the tokens of automation users')
        expect(wrapper.find('[data-testid="automation-user"]').exists()).toBe(false)
    })

    it('lists every automation user with its tokens, their projects and their state', async () => {
        vi.mocked(api.listAutomationTokens).mockResolvedValue(listing([
            { username: 'ci-shop', tokens: [
                token(),
                token({ id: 't2', name: 'old pipeline', revoked_at: '2026-02-01T00:00:00+00:00', last_used_at: '2026-01-15T10:00:00+00:00' }),
                token({ id: 't3', name: 'last year', expires_at: '2025-01-01T00:00:00+00:00' }),
            ] },
            { username: 'ci-web', tokens: [] },
        ]))
        const wrapper = await mountPanel()

        const users = wrapper.findAll('[data-testid="automation-user"]')
        expect(users.map(user => user.get('h4').text())).toEqual(['Tokens of ci-shop', 'Tokens of ci-web'])
        const rows = users[0]!.findAll('[data-testid="automation-token-row"]')
        expect(rows[0]!.get('[data-testid="automation-token-row-projects"]').text()).toContain('Shop API, web shop')
        expect(rows[0]!.get('[data-testid="automation-token-row-projects"] code').text()).toBe('app@1')
        expect(rows.map(row => row.get('[data-testid="automation-token-status"]').text())).toEqual(['Active', 'Revoked', 'Expired'])
        expect(rows[0]!.text()).toContain('Never')
        expect(rows[1]!.text()).not.toContain('Never')
        // Only a token that still works can be revoked.
        expect(rows.map(row => row.find('[data-testid="automation-token-revoke"]').exists())).toEqual([true, false, false])
        expect(users[1]!.get('[data-testid="automation-no-tokens"]').text()).toBe('No tokens yet.')
    })

    it('shows a new token once, with a copy button, and reloads the list', async () => {
        const writeText = vi.fn().mockResolvedValue(undefined)
        Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } })
        const wrapper = await mountPanel()
        expect(wrapper.find('[data-testid="automation-created-token"]').exists()).toBe(false)

        wrapper.findComponent(AutomationTokenForm).vm.$emit('created', created)
        await flushPromises()

        const notice = wrapper.get('[data-testid="automation-created-token"]')
        expect(notice.text()).toContain('Token “new pipeline” created for ci-shop')
        expect(notice.text()).toContain('It cannot be shown again.')
        expect(notice.get('[data-testid="automation-created-value"]').text()).toBe('mosa_plain_value')
        expect(api.listAutomationTokens).toHaveBeenCalledTimes(2)

        await notice.get('[data-testid="automation-copy-token"]').trigger('click')
        await flushPromises()
        expect(writeText).toHaveBeenCalledWith('mosa_plain_value')
        expect(notice.get('[data-testid="automation-copy-token"]').text()).toBe('Copied')
    })

    it('says so when the token cannot be copied', async () => {
        Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: vi.fn().mockRejectedValue(new Error('denied')) } })
        const wrapper = await mountPanel()
        wrapper.findComponent(AutomationTokenForm).vm.$emit('created', created)
        await flushPromises()

        await wrapper.get('[data-testid="automation-copy-token"]').trigger('click')
        await flushPromises()
        expect(wrapper.get('[role="alert"]').text()).toBe('Copying failed. Select the token and copy it by hand.')
    })

    it('revokes a token only after the confirmation, then reloads the list', async () => {
        const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
        vi.mocked(api.revokeAutomationToken).mockResolvedValue(undefined)
        const wrapper = await mountPanel()

        await wrapper.get('[data-testid="automation-token-revoke"]').trigger('click')
        expect(confirm).toHaveBeenCalledWith('Revoke “shop pipeline” of ci-shop? A pipeline that uses it can no longer upload.')
        expect(api.revokeAutomationToken).not.toHaveBeenCalled()

        confirm.mockReturnValue(true)
        await wrapper.get('[data-testid="automation-token-revoke"]').trigger('click')
        await flushPromises()
        expect(api.revokeAutomationToken).toHaveBeenCalledWith('t1')
        expect(api.listAutomationTokens).toHaveBeenCalledTimes(2)
        confirm.mockRestore()
    })

    it('shows the reason of the server when a token cannot be revoked, and keeps the list', async () => {
        const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
        vi.mocked(api.revokeAutomationToken).mockRejectedValue({ response: { data: { detail: 'Token not found' } } })
        const wrapper = await mountPanel()

        await wrapper.get('[data-testid="automation-token-revoke"]').trigger('click')
        await flushPromises()

        expect(wrapper.get('[role="alert"]').text()).toBe('Token not found')
        expect(wrapper.findAll('[data-testid="automation-token-row"]')).toHaveLength(1)
        expect(wrapper.get('[data-testid="automation-token-revoke"]').attributes('disabled')).toBeUndefined()
        confirm.mockRestore()
    })

    it('reloads the list on Refresh and keeps the shown list when that fails', async () => {
        const wrapper = await mountPanel()
        vi.mocked(api.listAutomationTokens).mockRejectedValueOnce(new Error('network'))

        await wrapper.get('[data-testid="automation-refresh"]').trigger('click')
        await flushPromises()

        expect(wrapper.get('[role="alert"]').text()).toBe('The upload tokens could not be loaded.')
        expect(wrapper.findAll('[data-testid="automation-token-row"]')).toHaveLength(1)
    })
})
