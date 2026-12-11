import { flushPromises, mount } from '@vue/test-utils'
import { expect, it } from 'vitest'
import MembershipPicker from '../MembershipPicker.vue'

it('keeps the menu and search open while toggling multiple memberships', async () => {
    const picker = mount(MembershipPicker, { global: { stubs: { teleport: true } }, props: {
        modelValue: ['Legacy'], options: ['A', 'B', 'C', 'D', 'E'], label: 'Teams',
    } })
    try {
        const trigger = picker.get('button[aria-label="Teams"]')
        expect(trigger.text()).toContain('Legacy')
        await trigger.trigger('click')
        await flushPromises()
        await picker.get('input').setValue('e')
        const options = picker.findAll('[role="checkbox"]')
        expect(options.map(button => button.text())).toEqual(['E', 'Legacy'])
        await options[0]!.trigger('click')
        expect(picker.emitted('update:modelValue')?.at(-1)).toEqual([['Legacy', 'E']])
        await picker.setProps({ modelValue: ['Legacy', 'E'] })
        expect(trigger.text()).toContain('Legacy +1')
        expect(trigger.attributes('aria-expanded')).toBe('true')
        await options[1]!.trigger('click')
        expect(picker.emitted('update:modelValue')?.at(-1)).toEqual([['E']])
    } finally { picker.unmount() }
})
