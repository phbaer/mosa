import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import TicketTags from '../TicketTags.vue'

describe('ticket tags', () => {
    it('keeps entered text in the draft before blur and deduplicates comma-separated references', async () => {
        const wrapper = mount(TicketTags, { props: { editable: true, modelValue: 'SEC-1' } })
        const input = wrapper.get('input')
        await input.setValue('SEC-2')
        expect(wrapper.emitted('update:modelValue')?.at(-1)).toEqual(['SEC-1, SEC-2'])
        await wrapper.setProps({ modelValue: 'SEC-1, SEC-2' })
        expect(input.element.value).toBe('SEC-2')
        await input.trigger('blur')
        expect(input.element.value).toBe('')
        await input.setValue(' SEC-1, SEC-3, SEC-3, ')
        expect(wrapper.emitted('update:modelValue')?.at(-1)).toEqual(['SEC-1, SEC-2, SEC-3'])
        await input.trigger('keydown', { key: 'Backspace' })
        expect(wrapper.emitted('update:modelValue')?.at(-1)).toEqual(['SEC-1, SEC-2'])
        await wrapper.setProps({ modelValue: 'OTHER-4' })
        expect(wrapper.findAll('button').map(button => button.attributes('aria-label'))).toEqual(['Remove ticket OTHER-4'])
    })

    it('cannot remove inherited tickets or add a copy by typing or pasting', async () => {
        const wrapper = mount(TicketTags, { props: {
            editable: true, modelValue: '', inherited: [{ ticket: 'TEAM-1', teams: ['Core'] }],
        } })
        const input = wrapper.get('input')
        await input.trigger('keydown', { key: 'Backspace' })
        await input.setValue('TEAM-1')
        await input.trigger('keydown', { key: 'Enter' })
        expect(wrapper.emitted('update:modelValue')).toBeUndefined()
        expect(wrapper.find('button').exists()).toBe(false)
        await input.setValue('TEAM-1, GLOBAL-2')
        expect(wrapper.emitted('update:modelValue')?.at(-1)).toEqual(['GLOBAL-2'])
        await wrapper.get('button').trigger('click')
        expect(wrapper.emitted('update:modelValue')?.at(-1)).toEqual([''])
        expect(wrapper.get('[role="listitem"]').text()).toBe('TEAM-1')
    })

    it('renders only read-only tags for saved and previewed decisions', () => {
        const wrapper = mount(TicketTags, { props: { modelValue: 'SEC-1, SEC-2' } })
        expect(wrapper.findAll('.ticket-tag')).toHaveLength(2)
        expect(wrapper.find('input, button').exists()).toBe(false)
    })
})
