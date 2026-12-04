import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import AssessmentReopeningBanner from '../AssessmentReopeningBanner.vue'

describe('AssessmentReopeningBanner', () => {
    it('names the cause, actor and previous approver, rendering rationale as text', async () => {
        const wrapper = mount(AssessmentReopeningBanner, { props: { reasons: [{
            team: 'General', reviewer: 'rita', reviewed_at_ms: null,
            reason: 'Changes requested: <script>bad()</script>', reason_code: 'changes_requested',
            author: 'alice', created_at: '2026-11-18T10:00:00Z', project_version: '2.0', component_name: 'lib',
        }] } })
        expect(wrapper.text()).toContain('Reopened after approval')
        expect(wrapper.text()).toContain('Global · Changes requested: <script>bad()</script>')
        expect(wrapper.text()).toContain('Previous approver: rita')
        expect(wrapper.text()).toContain('Changed by alice')
        expect(wrapper.find('script').exists()).toBe(false)
        await wrapper.setProps({ reasons: [] })
        expect(wrapper.find('aside').exists()).toBe(false)
    })
})

describe('review context without recorded reopening evidence', () => {
    it('explains a pending assessment with no reopening reason without claiming it was reopened', () => {
        const wrapper = mount(AssessmentReopeningBanner, { props: { reasons: [], pending: true } })
        expect(wrapper.text()).toContain('Awaiting approval')
        expect(wrapper.text()).toContain('No reopening reason is recorded for this submission')
        expect(wrapper.text()).not.toContain('Reopened after approval')
    })

    it('distinguishes unavailable history and offers an actual reload', async () => {
        const wrapper = mount(AssessmentReopeningBanner, { props: { reasons: [], pending: true, historyAvailable: false } })
        expect(wrapper.text()).toContain('Review history unavailable')
        expect(wrapper.text()).not.toContain('No reopening reason is recorded')
        await wrapper.get('button').trigger('click')
        expect(wrapper.emitted('reload')).toHaveLength(1)
    })
})
