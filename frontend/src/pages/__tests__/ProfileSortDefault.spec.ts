// @vitest-environment jsdom
import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import Profile from '../Profile.vue'
import { loadDefaultSort } from '../../lib/projectVulnSort'

vi.mock('../../lib/api', () => ({
    getAccountProfile: vi.fn(() => Promise.resolve({
        username: 'alice', email: null, teams: [], backlog_teams: null, picture_png: null,
        available_teams: [], sysadmin: false, role: 'ANALYST',
    })),
    setBacklogTeams: vi.fn(),
    setAccountPicture: vi.fn(),
    deleteAccountPicture: vi.fn(),
}))

describe('Profile default project sort', () => {
    beforeEach(() => localStorage.clear())

    it('saves and resets the default for this user in this browser', async () => {
        const wrapper = mount(Profile, { global: { provide: { reloadCurrentUser: vi.fn() } } })
        await flushPromises()
        const save = wrapper.get('[data-testid="sort-default-save"]')
        expect(save.attributes('disabled')).toBeDefined()

        await wrapper.get('[data-testid="sort-default-field"]').setValue('id')
        await wrapper.get('[data-testid="sort-default-order"]').setValue('asc')
        expect(save.attributes('disabled')).toBeUndefined()
        await save.trigger('click')
        expect(loadDefaultSort('alice')).toEqual({ sortBy: 'id', sortOrder: 'asc' })

        await wrapper.get('[data-testid="sort-default-reset"]').trigger('click')
        expect(loadDefaultSort('alice')).toEqual({ sortBy: 'exploitation', sortOrder: 'desc' })
        expect((wrapper.get('[data-testid="sort-default-field"]').element as HTMLSelectElement).value).toBe('exploitation')
    })

    it('shows the saved default when the page opens', async () => {
        localStorage.setItem('mosa_default_sort:alice', JSON.stringify({ sortBy: 'rescored', sortOrder: 'asc' }))
        const wrapper = mount(Profile, { global: { provide: { reloadCurrentUser: vi.fn() } } })
        await flushPromises()
        expect((wrapper.get('[data-testid="sort-default-field"]').element as HTMLSelectElement).value).toBe('rescored')
        expect((wrapper.get('[data-testid="sort-default-order"]').element as HTMLSelectElement).value).toBe('asc')
    })
})
