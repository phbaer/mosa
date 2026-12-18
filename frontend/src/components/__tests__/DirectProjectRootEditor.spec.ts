import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import DirectProjectRootEditor from '../DirectProjectRootEditor.vue'
import * as api from '../../lib/api'

vi.mock('../../lib/api', () => ({
    updateDirectProjectRoot: vi.fn(),
    resetDirectProjectRoot: vi.fn(),
}))

const UPLOAD_KEY = 'sha256:abc'
const ROOT = {
    uploadKey: UPLOAD_KEY, key: `mosa-root:${UPLOAD_KEY}`, created: true, name: 'ci/app', version: '2.0',
    children: ['x@1'], default_children: ['x@1', 'y@1'], edited: false, dropped_children: [],
}
const COMPONENTS = [
    { 'bom-ref': 'x@1', name: 'x', version: '1' },
    { 'bom-ref': 'y@1', name: 'y', version: '1' },
    { 'bom-ref': 'z@3', name: 'zod', version: '3' },
    { 'bom-ref': ROOT.key, name: 'ci/app', version: '2.0' },
    { name: 'no-key' },
]

const mountEditor = (root = ROOT) => mount(DirectProjectRootEditor, {
    props: { project: 'shop-api', version: '2.0', root, sourceLabel: 'ci/app', components: COMPONENTS },
})
const checked = (wrapper: ReturnType<typeof mountEditor>) =>
    wrapper.findAll('[data-testid="root-choices"] input').map((box) => (box.element as HTMLInputElement).checked)

describe('DirectProjectRootEditor', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(api.updateDirectProjectRoot).mockResolvedValue(ROOT)
        vi.mocked(api.resetDirectProjectRoot).mockResolvedValue({ reset: true })
    })

    it('names the root by the label of its source and offers every component but the root itself', () => {
        const wrapper = mountEditor()
        expect(wrapper.find('#root-editor-heading').text()).toBe('Root of ci/app')
        const choices = wrapper.findAll('[data-testid="root-choices"] li').map((item) => item.text())
        expect(choices).toEqual(['x@1 x@1', 'y@1 y@1', 'zod@3 z@3'])
        expect(checked(wrapper)).toEqual([true, false, false])
    })

    it('saves the trimmed name and version with the chosen components', async () => {
        const wrapper = mountEditor()
        await wrapper.find('[data-testid="root-name"]').setValue(' Frontend ')
        const boxes = wrapper.findAll('[data-testid="root-choices"] input')
        await boxes[1].setValue(true)
        await boxes[0].setValue(false)
        await wrapper.find('[data-testid="root-save"]').trigger('click')
        await flushPromises()

        expect(api.updateDirectProjectRoot).toHaveBeenCalledWith('shop-api', '2.0', UPLOAD_KEY, {
            name: 'Frontend', version: '2.0', children: ['y@1'],
        })
        expect(wrapper.emitted('saved')).toHaveLength(1)
    })

    it('cannot save a root without a name or a version', async () => {
        const wrapper = mountEditor()
        await wrapper.find('[data-testid="root-version"]').setValue('  ')
        expect(wrapper.find('[data-testid="root-save"]').attributes('disabled')).toBeDefined()
    })

    it('filters the choices by name or key and keeps the selection', async () => {
        const wrapper = mountEditor()
        await wrapper.find('[data-testid="root-filter"]').setValue('ZOD')
        expect(wrapper.findAll('[data-testid="root-choices"] li').map((item) => item.text())).toEqual(['zod@3 z@3'])
        await wrapper.find('[data-testid="root-filter"]').setValue('')
        expect(checked(wrapper)).toEqual([true, false, false])
    })

    it('shows why the server refused the save and stays open', async () => {
        vi.mocked(api.updateDirectProjectRoot).mockRejectedValue({ response: { data: { detail: 'x@1 is not a component' } } })
        const wrapper = mountEditor()
        await wrapper.find('[data-testid="root-save"]').trigger('click')
        await flushPromises()

        expect(wrapper.find('[role="alert"]').text()).toBe('x@1 is not a component')
        expect(wrapper.emitted('saved')).toBeUndefined()
    })

    it('offers the reset only for an edited root and asks before it resets', async () => {
        expect(mountEditor().find('[data-testid="root-reset"]').exists()).toBe(false)

        const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
        const wrapper = mountEditor({ ...ROOT, edited: true })
        await wrapper.find('[data-testid="root-reset"]').trigger('click')
        await flushPromises()
        expect(confirm).toHaveBeenCalledWith(expect.stringContaining('ci/app'))
        expect(api.resetDirectProjectRoot).not.toHaveBeenCalled()

        confirm.mockReturnValue(true)
        await wrapper.find('[data-testid="root-reset"]').trigger('click')
        await flushPromises()
        expect(api.resetDirectProjectRoot).toHaveBeenCalledWith('shop-api', '2.0', UPLOAD_KEY)
        expect(wrapper.emitted('reset')).toHaveLength(1)
    })

    it('tells the parent when the user cancels', async () => {
        const wrapper = mountEditor()
        await wrapper.find('[data-testid="root-cancel"]').trigger('click')
        expect(wrapper.emitted('cancel')).toHaveLength(1)
        expect(api.updateDirectProjectRoot).not.toHaveBeenCalled()
    })
})
