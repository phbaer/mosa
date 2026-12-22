import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { ref } from 'vue'
import DirectProjectsPanel from '../DirectProjectsPanel.vue'
import * as api from '../../lib/api'

vi.mock('../../lib/api', () => ({ createDirectProject: vi.fn() }))

const mountPanel = (sysadmin: boolean) => mount(DirectProjectsPanel, {
    global: { provide: { user: ref({ role: 'REVIEWER', sysadmin }) } },
})

describe('DirectProjectsPanel', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(api.createDirectProject).mockResolvedValue({ name: 'shop-api' })
    })

    it('tells a user who is not a sysadmin who can create a project, instead of a form', () => {
        const wrapper = mountPanel(false)
        expect(wrapper.find('[data-testid="direct-project-create"]').exists()).toBe(false)
        expect(wrapper.find('[data-testid="direct-projects-admin-only"]').text())
            .toBe('Only a system administrator can create a direct project.')
    })

    it('lets a sysadmin create a project and tells the parent its name', async () => {
        const wrapper = mountPanel(true)
        expect(wrapper.find('[data-testid="direct-projects-admin-only"]').exists()).toBe(false)
        await wrapper.find('[data-testid="direct-project-name"]').setValue(' shop-api ')
        await wrapper.find('form').trigger('submit')
        await flushPromises()

        expect(api.createDirectProject).toHaveBeenCalledWith('shop-api')
        expect(wrapper.emitted('created')).toEqual([['shop-api']])
        expect(wrapper.find('[role="status"]').text()).toBe('Created shop-api.')
    })

    it('shows the reason of a refused creation, or a general message when there is no readable one', async () => {
        const wrapper = mountPanel(true)
        vi.mocked(api.createDirectProject).mockRejectedValueOnce({ response: { data: { detail: 'shop-api exists in Dependency-Track' } } })
        await wrapper.find('[data-testid="direct-project-name"]').setValue('shop-api')
        await wrapper.find('form').trigger('submit')
        await flushPromises()
        expect(wrapper.find('[role="alert"]').text()).toBe('shop-api exists in Dependency-Track')

        vi.mocked(api.createDirectProject).mockRejectedValueOnce({ response: { data: { detail: [{ msg: 'too long' }] } } })
        await wrapper.find('form').trigger('submit')
        await flushPromises()
        expect(wrapper.find('[role="alert"]').text()).toBe('The project could not be created.')
    })
})
