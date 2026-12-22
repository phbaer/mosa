import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import AutomationTokenForm from '../AutomationTokenForm.vue'
import MembershipPicker from '../MembershipPicker.vue'
import * as api from '../../lib/api'

vi.mock('../../lib/api', () => ({
    createAutomationToken: vi.fn(),
    getDirectProjects: vi.fn(),
}))

const createdToken = {
    id: 't1', name: 'shop pipeline', username: 'ci-shop', token: 'mosa_secret',
    scopes: ['sbom:upload:Shop API'], created_at: '2026-01-01T00:00:00+00:00',
    expires_at: '2026-04-01T00:00:00+00:00', last_used_at: null, revoked_at: null,
}

const mountForm = async (users = ['ci-shop', 'ci-web']) => {
    const wrapper = mount(AutomationTokenForm, { props: { users, defaultExpiryDays: 90, maxExpiryDays: 365 } })
    await flushPromises()
    return wrapper
}
const chooseProjects = (wrapper: VueWrapper, projects: string[]) =>
    wrapper.findComponent(MembershipPicker).vm.$emit('update:modelValue', projects)
const createButton = (wrapper: VueWrapper) => wrapper.get('[data-testid="automation-token-create"]')
const fill = async (wrapper: VueWrapper, projects = ['Shop API']) => {
    await wrapper.get('[data-testid="automation-token-name"]').setValue(' shop pipeline ')
    await wrapper.get('[data-testid="automation-token-root"]').setValue('app@1')
    chooseProjects(wrapper, projects)
    await flushPromises()
}

describe('AutomationTokenForm', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(api.getDirectProjects).mockResolvedValue(['Shop API', 'web shop'])
        vi.mocked(api.createAutomationToken).mockResolvedValue(createdToken)
    })

    it('offers the automation users and the direct projects, with the server default for the expiry', async () => {
        const wrapper = await mountForm()

        expect(wrapper.findAll('[data-testid="automation-token-user"] option').map(option => option.text())).toEqual(['ci-shop', 'ci-web'])
        expect(wrapper.findComponent(MembershipPicker).props('options')).toEqual(['Shop API', 'web shop'])
        expect((wrapper.get('[data-testid="automation-token-expiry"]').element as HTMLInputElement).value).toBe('90')
        expect(wrapper.get('[data-testid="automation-token-expiry"]').attributes('max')).toBe('365')
    })

    it('needs a name, at least one project and an expiry within the limit', async () => {
        const wrapper = await mountForm()
        expect(createButton(wrapper).attributes('disabled')).toBeDefined()

        await wrapper.get('[data-testid="automation-token-name"]').setValue('shop pipeline')
        expect(createButton(wrapper).attributes('disabled')).toBeDefined()

        chooseProjects(wrapper, ['Shop API'])
        await flushPromises()
        expect(createButton(wrapper).attributes('disabled')).toBeDefined()
        await wrapper.get('[data-testid="automation-token-root"]').setValue('app@1')
        expect(createButton(wrapper).attributes('disabled')).toBeUndefined()
        expect(wrapper.get('[data-testid="automation-token-chosen"]').text()).toBe('Chosen: Shop API')

        for (const days of [0, 366, 1.5]) {
            await wrapper.get('[data-testid="automation-token-expiry"]').setValue(days)
            expect(createButton(wrapper).attributes('disabled')).toBeDefined()
        }
    })

    it('refuses more projects than the server accepts for one token', async () => {
        const wrapper = await mountForm()
        await fill(wrapper, Array.from({ length: 51 }, (_, index) => `project ${index}`))

        expect(createButton(wrapper).attributes('disabled')).toBeDefined()
        expect(wrapper.text()).toContain('A token names at most 50 projects.')
    })

    it('creates the token for the chosen user and projects, then clears the name and the projects', async () => {
        const wrapper = await mountForm()
        await wrapper.get('[data-testid="automation-token-user"]').setValue('ci-web')
        await fill(wrapper, ['Shop API', 'web shop'])
        await wrapper.get('[data-testid="automation-token-expiry"]').setValue(30)
        await wrapper.get('form').trigger('submit')
        await flushPromises()

        expect(api.createAutomationToken).toHaveBeenCalledWith({
            username: 'ci-web', name: 'shop pipeline', projects: ['Shop API', 'web shop'], root_key: 'app@1', expires_in_days: 30,
        })
        expect(wrapper.emitted('created')).toEqual([[createdToken]])
        expect((wrapper.get('[data-testid="automation-token-name"]').element as HTMLInputElement).value).toBe('')
        expect(wrapper.findComponent(MembershipPicker).props('modelValue')).toEqual([])
        expect((wrapper.get('[data-testid="automation-token-user"]').element as HTMLSelectElement).value).toBe('ci-web')
    })

    it('shows the reason of the server when the token is refused, and keeps the entries', async () => {
        vi.mocked(api.createAutomationToken).mockRejectedValue({ response: { data: { detail: 'Shop API is not a direct project' } } })
        const wrapper = await mountForm()
        await fill(wrapper)
        await wrapper.get('form').trigger('submit')
        await flushPromises()

        expect(wrapper.get('[data-testid="automation-token-error"]').text()).toBe('Shop API is not a direct project')
        expect(wrapper.emitted('created')).toBeUndefined()
        expect(wrapper.findComponent(MembershipPicker).props('modelValue')).toEqual(['Shop API'])
        expect(createButton(wrapper).attributes('disabled')).toBeUndefined()
    })

    it('says that a direct project is needed when there is none', async () => {
        vi.mocked(api.getDirectProjects).mockResolvedValue([])
        const wrapper = await mountForm()

        expect(wrapper.get('[data-testid="automation-no-projects"]').text()).toContain('No direct projects yet')
        expect(wrapper.findComponent(MembershipPicker).exists()).toBe(false)
        expect(createButton(wrapper).attributes('disabled')).toBeDefined()
    })

    it('reports that the direct projects could not be loaded and loads them again on request', async () => {
        vi.mocked(api.getDirectProjects).mockRejectedValueOnce(new Error('network'))
        const wrapper = await mountForm()
        expect(wrapper.get('[data-testid="automation-token-projects"] [role="alert"]').text())
            .toContain('The direct projects could not be loaded.')

        await wrapper.get('[data-testid="automation-projects-retry"]').trigger('click')
        await flushPromises()
        expect(wrapper.findComponent(MembershipPicker).props('options')).toEqual(['Shop API', 'web shop'])
    })

    it('moves to another user when the chosen one is no longer an automation user', async () => {
        const wrapper = await mountForm()
        await wrapper.setProps({ users: ['ci-web'] })

        expect((wrapper.get('[data-testid="automation-token-user"]').element as HTMLSelectElement).value).toBe('ci-web')
    })
})
