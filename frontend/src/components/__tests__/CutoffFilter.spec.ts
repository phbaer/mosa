import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import CutoffFilter from '../CutoffFilter.vue'

const chooseDropdownOption = async (wrapper: ReturnType<typeof mount>, testId: string, label: string) => {
    await wrapper.get(`[data-testid="${testId}"]`).trigger('click')
    const option = [...document.querySelectorAll<HTMLButtonElement>('.select-popup .select-option')]
        .find(button => button.textContent?.trim().startsWith(label))
    expect(option).toBeTruthy()
    option?.click()
    await wrapper.vm.$nextTick()
}

const chooseCalendarDate = async (wrapper: ReturnType<typeof mount>, target: string) => {
    await wrapper.get('[data-testid="cutoff-date"]').trigger('click')
    const targetMonth = target.slice(0, 7)
    const monthDistance = (value: string) => Number(value.slice(0, 4)) * 12 + Number(value.slice(5, 7))
    while (true) {
        const calendar = document.querySelector<HTMLElement>('[data-testid="cutoff-calendar"]')
        const month = calendar?.dataset.calendarMonth
        if (!calendar || !month || month === targetMonth) break
        const previous = monthDistance(month) > monthDistance(targetMonth)
        document.querySelector<HTMLButtonElement>(`[data-testid="cutoff-calendar-${previous ? 'previous' : 'next'}"]`)?.click()
        await wrapper.vm.$nextTick()
    }
    document.querySelector<HTMLButtonElement>(`[data-testid="cutoff-calendar-day-${target}"]`)?.click()
    await wrapper.vm.$nextTick()
}

describe('CutoffFilter', () => {
    it('sets a date, a rolling preset and the mode, and shows the unknown count', async () => {
        const wrapper = mount(CutoffFilter, { props: { cutoff: '', mode: 'before' } })
        expect(wrapper.find('[data-testid="cutoff-clear"]').exists()).toBe(false)
        await chooseCalendarDate(wrapper, '2026-03-01')
        expect(wrapper.emitted('update:selection')?.[0]).toEqual([{
            cutoff: '2026-03-01', mode: 'before', startDate: '', endDate: '',
        }])
        await wrapper.get('[data-testid="cutoff-preset-14d"]').trigger('click')
        expect(wrapper.emitted('update:selection')?.[1]).toEqual([{
            cutoff: '14d', mode: 'before', startDate: '', endDate: '',
        }])
        await chooseDropdownOption(wrapper, 'cutoff-mode', 'After')
        expect(wrapper.emitted('update:selection')?.[2]).toEqual([{
            cutoff: '', mode: 'after', startDate: '', endDate: '',
        }])

        await wrapper.setProps({ cutoff: '14d', count: 12, unknownCount: 3 })
        expect(wrapper.get('[data-testid="cutoff-preset-14d"]').attributes('aria-pressed')).toBe('true')
        expect(wrapper.text()).toContain('14 days before today')
        expect(wrapper.get('[data-testid="cutoff-count"]').text()).toBe('12')
        expect(wrapper.get('[data-testid="cutoff-unknown"]').text()).toContain('3 listed without a published date')
        await wrapper.get('[data-testid="cutoff-clear"]').trigger('click')
        expect(wrapper.emitted('update:selection')?.[2]).toEqual([{
            cutoff: '', mode: 'after', startDate: '', endDate: '',
        }])
    })

    it('names the FDA purpose of each date and explains it on request', async () => {
        const wrapper = mount(CutoffFilter, { props: { cutoff: '2026-03-01', mode: 'before', basis: 'published' } })
        await wrapper.get('[data-testid="cutoff-basis"]').trigger('click')
        const options = [...document.querySelectorAll('.select-popup .select-option')].map(option => option.textContent?.trim())
        expect(options).toEqual(['Published ✓', 'First attributed'])
        const attributed = [...document.querySelectorAll<HTMLButtonElement>('.select-popup .select-option')]
            .find(option => option.textContent?.includes('First attributed'))
        attributed?.click()
        await wrapper.vm.$nextTick()
        expect(wrapper.emitted('update:basis')?.[0]).toEqual(['attributed'])

        const toggle = wrapper.get('[data-testid="cutoff-help-toggle"]')
        expect(toggle.attributes('title')).toContain('FDA premarket guidance (Feb 2026, §V.A.4)')
        expect(toggle.attributes('aria-expanded')).toBe('false')
        await toggle.trigger('click')
        expect(toggle.attributes('aria-expanded')).toBe('true')
        const help = wrapper.get('[data-testid="cutoff-help"]')
        expect(wrapper.get('[data-testid="cutoff-help-published"]').text()).toContain(
            'a submission should identify all known vulnerabilities of the device and its software components',
        )
        expect(wrapper.get('[data-testid="cutoff-help-attributed"]').text()).toContain(
            'FDA postmarket guidance (Dec 2016, §VI.B): for uncontrolled risk, communicate within 30 days and fix within 60 days',
        )
        expect(help.text()).toContain('A cutoff is a planning aid, not a compliance boundary')
        expect(help.text()).toContain('it is not regulatory advice')
        expect(wrapper.get('[data-testid="cutoff-help-docs"]').attributes('href')).toContain('review-workflows.md#cutoff-and-the-fda-guidance')
    })
})
