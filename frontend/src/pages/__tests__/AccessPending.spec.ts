import { describe, it, expect, vi, beforeEach } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import AccessPending from '../AccessPending.vue'
import * as api from '../../lib/api'

const replace = vi.fn()
vi.mock('vue-router', () => ({ useRouter: () => ({ replace }) }))
vi.mock('../../lib/api', () => ({ getUserInfo: vi.fn(), logout: vi.fn() }))

const render = async () => {
    const wrapper = mount(AccessPending, { global: { stubs: { LocaleSelector: true, AppearanceToggle: true, MosaWordmark: true } } })
    await flushPromises()
    return wrapper
}

describe('AccessPending.vue', () => {
    beforeEach(() => vi.clearAllMocks())

    it('tells a user without a grant that they wait, and signs them out', async () => {
        vi.mocked(api.getUserInfo).mockResolvedValue({ username: 'newcomer', access: 'pending' })
        const wrapper = await render()
        expect(wrapper.get('h1').text()).toBe('Your access is pending')
        expect(wrapper.get('[data-testid="access-pending-body"]').text()).toContain('newcomer')
        await wrapper.get('[data-testid="access-pending-sign-out"]').trigger('click')
        expect(api.logout).toHaveBeenCalled()
    })

    it('tells a blocked user that their access is blocked', async () => {
        vi.mocked(api.getUserInfo).mockResolvedValue({ username: 'mallory', access: 'blocked' })
        const wrapper = await render()
        expect(wrapper.get('h1').text()).toBe('Your access is blocked')
    })

    it('sends a user with access to the dashboard and a signed-out one to sign-in', async () => {
        vi.mocked(api.getUserInfo).mockResolvedValue({ username: 'ann', access: 'granted' })
        await render()
        expect(replace).toHaveBeenCalledWith('/')
        vi.mocked(api.getUserInfo).mockRejectedValue(new Error('401'))
        await render()
        expect(replace).toHaveBeenCalledWith('/login')
    })
})
