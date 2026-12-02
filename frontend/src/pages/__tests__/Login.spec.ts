import { describe, it, expect, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import Login from '../Login.vue'
import { login } from '../../lib/api'

const route = { query: {} as Record<string, string> }

vi.mock('vue-router', () => ({
    useRoute: () => route,
}))

// Mock the API module
vi.mock('../../lib/api', () => ({
    login: vi.fn()
}))

describe('Login.vue', () => {
    it('renders login button', () => {
        const wrapper = mount(Login)
        const button = wrapper.findAll('button').find(button => button.text().includes('Sign in with SSO'))!
        expect(button.exists()).toBe(true)
        expect(button.text()).toContain('Sign in with SSO')
        expect(wrapper.get('[data-testid="login-logo"]').text()).toBe('mosa')
        expect(wrapper.get('[data-testid="login-logo"][role="img"]').attributes('aria-label')).toBe('mosa')
    })

    it('calls login on button click', async () => {
        const wrapper = mount(Login)
        const button = wrapper.findAll('button').find(button => button.text().includes('Sign in with SSO'))!

        await button.trigger('click')

        expect(login).toHaveBeenCalled()
    })

    it('explains when an expired session caused the sign-in', () => {
        route.query = { expired: '1' }

        const wrapper = mount(Login)

        expect(wrapper.text()).toContain('Your mosa session ended')
        route.query = {}
    })
})
