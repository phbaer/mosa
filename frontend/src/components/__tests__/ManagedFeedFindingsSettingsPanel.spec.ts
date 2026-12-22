import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import ManagedFeedFindingsSettingsPanel from '../ManagedFeedFindingsSettingsPanel.vue'
import * as api from '../../lib/api'

vi.mock('../../lib/api', () => ({
    getManagedFeedFindingsSettings: vi.fn(),
    saveManagedFeedFindingsSettings: vi.fn(),
}))

describe('ManagedFeedFindingsSettingsPanel', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(api.getManagedFeedFindingsSettings).mockResolvedValue({ settings: { enabled: false }, revision: '"r1"' })
        vi.mocked(api.saveManagedFeedFindingsSettings).mockResolvedValue({ settings: { enabled: true }, revision: '"r2"' })
    })

    it('shows the saved value, off by default', async () => {
        const wrapper = mount(ManagedFeedFindingsSettingsPanel)
        await flushPromises()

        expect((wrapper.get('[data-testid="managed-feed-findings-enabled"]').element as HTMLInputElement).checked).toBe(false)
    })

    it('saves the change with the revision it was read at', async () => {
        const wrapper = mount(ManagedFeedFindingsSettingsPanel)
        await flushPromises()

        await wrapper.get('[data-testid="managed-feed-findings-enabled"]').setValue(true)
        await wrapper.get('form').trigger('submit')
        await flushPromises()

        expect(api.saveManagedFeedFindingsSettings).toHaveBeenCalledWith({ enabled: true }, '"r1"')
    })
})
