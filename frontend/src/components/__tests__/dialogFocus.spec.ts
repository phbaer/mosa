import { afterEach, describe, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import { vDialogFocus } from '../../lib/dialogFocus'

const Host = {
    directives: { dialogFocus: vDialogFocus },
    props: ['outer', 'inner'],
    template: `<div><button id="opener">open</button>
        <div v-if="outer" id="outer" v-dialog-focus><button id="first">a</button><button id="last">b</button></div>
        <div v-if="inner" id="inner" v-dialog-focus><input id="field" data-autofocus></div></div>`,
}
const tab = (shiftKey = false) => {
    const event = new KeyboardEvent('keydown', { key: 'Tab', shiftKey, bubbles: true, cancelable: true })
    document.activeElement!.dispatchEvent(event)
    return document.activeElement!.id
}

describe('dialog focus', () => {
    afterEach(() => vi.restoreAllMocks())

    it('keeps the keyboard in the topmost dialog and gives the focus back', async () => {
        vi.spyOn(HTMLElement.prototype, 'getClientRects').mockReturnValue([{}] as unknown as DOMRectList)
        const wrapper = mount(Host, { attachTo: document.body, props: { outer: false, inner: false } })
        const focused = () => document.activeElement!.id
        wrapper.get<HTMLElement>('#opener').element.focus()

        await wrapper.setProps({ outer: true })
        expect(focused()).toBe('outer')
        expect(tab(true)).toBe('last')
        expect(tab()).toBe('first')
        wrapper.get<HTMLElement>('#opener').element.focus()
        expect(tab()).toBe('first')

        await wrapper.setProps({ inner: true })
        expect(focused()).toBe('field')
        expect(tab()).toBe('field')

        await wrapper.setProps({ inner: false })
        expect(focused()).toBe('first')
        await wrapper.setProps({ outer: false })
        expect(focused()).toBe('opener')
        wrapper.unmount()
    })
})
