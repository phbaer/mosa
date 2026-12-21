import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import VulnGroupCardHeader from '../VulnGroupCardHeader.vue'

const mountHeader = (displayState: string, affected_versions: any[] = [], metadata: Record<string, any> = {}, headerProps: Record<string, any> = {}) => mount(VulnGroupCardHeader, {
    props: {
        group: {
            id: 'CVE-TEST', tags: ['Team A', 'Team B'], affected_versions,
            list_metadata: { lifecycle: displayState, assessed_teams: ['Team A'], ...metadata },
        },
        displayState, technicalState: 'NOT_AFFECTED',
        normalizedTags: ['Team A', 'Team B'], assessedTeams: new Set(['Team A']),
        expanded: false, canApprove: false, isPendingReview: false,
        dependencyRelationship: 'UNKNOWN',
        ...headerProps,
    },
})

describe('lifecycle presentation', () => {
    it.each([
        ['OPEN', 'Open'], ['INCOMPLETE', 'Incomplete'],
        ['INCONSISTENT', 'Conflicting'], ['NEEDS_APPROVAL', 'Ready for approval'],
        ['ASSESSED', 'Assessed'], ['ASSESSED_LEGACY', 'Assessed'],
    ])('labels %s as %s', (state, label) => {
        const wrapper = mountHeader(state)
        expect(wrapper.get('[data-testid="lifecycle-badge"]').text()).toBe(label)
        expect(wrapper.find('[data-testid="legacy-assessment-badge"]').exists()).toBe(state === 'ASSESSED_LEGACY')
        wrapper.unmount()
    })

    it('explains missing teams from summary metadata without claiming General is required', () => {
        const wrapper = mountHeader('INCOMPLETE')
        expect(wrapper.find('[data-testid="team-coverage-context"]').exists()).toBe(false)
        const title = wrapper.get('[data-testid="lifecycle-badge"]').attributes('title')
        expect(title).toContain('No completed assessment for Team B.')
        expect(title).not.toContain('Team A')
        expect(title).not.toContain('General')
        wrapper.unmount()
    })
})

describe('new findings', () => {
    afterEach(() => {
        vi.useRealTimers()
    })

    it.each([
        ['CRITICAL', 'Critical', 'text-red-300'],
        ['HIGH', 'High', 'text-orange-300'],
        ['MEDIUM', 'Medium', 'text-amber-300'],
        ['LOW', 'Low', 'text-blue-300'],
        ['INFO', 'Info', 'text-slate-300'],
        ['UNKNOWN', 'Unknown', 'text-gray-400'],
    ])('labels and colors %s severity and places its icons before both scores', (severity, label, colour) => {
        const wrapper = mountHeader('OPEN', [], {}, { originalSeverity: severity })
        const badge = wrapper.get('[data-testid="severity-badge"]')
        expect(badge.text()).toBe(label)
        expect(badge.classes()).toContain(colour)
        const originalIcon = wrapper.get('[data-testid="original-severity-icon"]')
        const currentIcon = wrapper.get('[data-testid="current-severity-icon"]')
        expect(originalIcon.attributes('data-severity-icon')).toBe(severity.toLowerCase())
        expect(currentIcon.attributes('data-severity-icon')).toBe(severity.toLowerCase())
        expect(originalIcon.element.compareDocumentPosition(wrapper.get('[data-testid="base-score-value"]').element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
        expect(currentIcon.element.compareDocumentPosition(wrapper.get('[data-testid="current-score-value"]').element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
        expect(originalIcon.element.tagName.toLowerCase()).toBe('svg')
        wrapper.unmount()
    })

    it('uses visibly different critical and info icon shapes', () => {
        const critical = mountHeader('OPEN', [], {}, { originalSeverity: 'CRITICAL' })
        const info = mountHeader('OPEN', [], {}, { originalSeverity: 'INFO' })
        expect(critical.get('[data-testid="original-severity-icon"] path').attributes('d'))
            .not.toBe(info.get('[data-testid="original-severity-icon"] path').attributes('d'))
        critical.unmount()
        info.unmount()
    })

    it('uses visibly different low and info icon shapes', () => {
        const low = mountHeader('OPEN', [], {}, { originalSeverity: 'LOW' })
        const info = mountHeader('OPEN', [], {}, { originalSeverity: 'INFO' })
        expect(low.get('[data-testid="original-severity-icon"]').element.innerHTML)
            .not.toBe(info.get('[data-testid="original-severity-icon"]').element.innerHTML)
        low.unmount()
        info.unmount()
    })

    it('uses visibly different low and critical icon shapes', () => {
        const low = mountHeader('OPEN', [], {}, { originalSeverity: 'LOW' })
        const critical = mountHeader('OPEN', [], {}, { originalSeverity: 'CRITICAL' })
        expect(low.get('[data-testid="original-severity-icon"]').element.innerHTML)
            .not.toBe(critical.get('[data-testid="original-severity-icon"]').element.innerHTML)
        low.unmount()
        critical.unmount()
    })

    it.each([
        ['EXPLOITABLE', 'lucide-bug'],
        ['IN_TRIAGE', 'lucide-clock-3'],
        ['FALSE_POSITIVE', 'lucide-circle-slash-2'],
        ['RESOLVED', 'lucide-check'],
        ['NOT_AFFECTED', 'lucide-shield-check'],
        ['NOT_SET', 'lucide-circle-help'],
    ])('shows the %s verdict icon before its label', (state, iconClass) => {
        const wrapper = mountHeader('OPEN', [], {}, { technicalState: state })
        const icon = wrapper.get('[data-testid="effective-verdict-icon"]')
        const label = wrapper.get('[data-testid="effective-verdict-label"]')
        expect(icon.classes()).toContain(iconClass)
        expect(wrapper.get('[data-testid="analysis-state-badge"]').classes()).toEqual(expect.arrayContaining(['inline-flex', 'items-center', 'whitespace-nowrap']))
        expect(icon.element.compareDocumentPosition(label.element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
        wrapper.unmount()
    })

    it('does not repeat missing teams in a separate text label', () => {
        const wrapper = mountHeader('INCOMPLETE')
        expect(wrapper.find('[data-testid="missing-team-assessments"]').exists()).toBe(false)
        expect(wrapper.text()).not.toContain('Missing assessments:')
        wrapper.unmount()
    })

    it('places the package summary below the vulnerability ID in smaller text', () => {
        const wrapper = mountHeader('OPEN', [{
            project_version: '1.0.0', components: [{ component_name: 'ffmpeg', is_direct_dependency: null }],
        }])
        const id = wrapper.get('[data-testid="vuln-primary-id"]')
        const component = wrapper.get('[data-testid="component-summary"]')

        expect(id.element.compareDocumentPosition(component.element) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
        expect(component.classes()).toContain('text-xs')
        expect(component.text()).toBe('ffmpeg')
        wrapper.unmount()
    })

    it('falls back to finding publication dates when summary cutoff metadata is empty', () => {
        const published = Date.UTC(2026, 2, 1)
        const wrapper = mountHeader('OPEN', [{
            project_version: '1.0.0',
            components: [{ component_name: 'ffmpeg', published_ms: published }],
        }], { cutoff_dates: { published: { by_version: {}, unknown: ['1.0.0'] } } })
        const date = wrapper.get('[data-testid="vulnerability-dates"] time')
        expect(date.attributes('title')).toBe('Published 2026-03-01')
        expect(date.text()).toContain('Published')
        expect(date.text()).toContain('9mo')
        expect(date.text()).not.toContain('2026-03-01')
        wrapper.unmount()
    })

    it('shows publication and attribution ages in the card, with exact dates in tooltips', () => {
        vi.useFakeTimers()
        vi.setSystemTime(new Date('2026-12-07T12:00:00Z'))
        const published = Date.UTC(2026, 2, 1)
        const attributed = Date.UTC(2026, 2, 5)
        const wrapper = mount(VulnGroupCardHeader, {
            props: {
                group: {
                    id: 'CVE-TEST', tags: [], affected_versions: [{
                        project_version: '1.0.0', components: [{ component_name: 'ffmpeg', published_ms: published }],
                    }],
                } as any,
                displayState: 'OPEN', technicalState: 'NOT_SET', normalizedTags: [], assessedTeams: new Set<string>(),
                expanded: false, compact: true, canApprove: false, isPendingReview: false,
                dependencyRelationship: 'UNKNOWN', oldestAttributedOnMsOverride: attributed,
            },
        })
        const dates = wrapper.get('[data-testid="vulnerability-dates"]')
        expect(dates.findAll('time')).toHaveLength(2)
        expect(dates.findAll('time')[0].text()).toContain('Published')
        expect(dates.findAll('time')[0].text()).toContain('9mo')
        expect(dates.findAll('time')[0].text()).not.toContain('2026-03-01')
        expect(dates.findAll('time')[0].attributes('title')).toBe('Published 2026-03-01')
        expect(dates.findAll('time')[1].text()).toContain('Discovered')
        expect(dates.findAll('time')[1].text()).toContain('9mo')
        expect(dates.findAll('time')[1].text()).not.toContain('2026-03-05')
        expect(dates.findAll('time')[1].attributes('title')).toBe('Discovered 2026-03-05')
        wrapper.unmount()
    })

    it('counts findings added after the assessment and names their version', () => {
        const wrapper = mountHeader('INCOMPLETE', [
            { project_version: '7.1.0', components: [{ component_name: 'ffmpeg', component_version: '7.1.1' }] },
            {
                project_version: '7.1.2',
                components: [{
                    component_name: 'ffmpeg', component_version: '7.1.1',
                    is_new_finding: true, attributed_on: Date.UTC(2026, 10, 18),
                }],
            },
        ])
        const chip = wrapper.get('[data-testid="new-findings-chip"]')
        expect(chip.text()).toBe('+1')
        expect(wrapper.get('[data-testid="instance-count"]').text()).toContain('findings+1')
        expect(chip.attributes('title')).toContain('version 7.1.2')
        expect(chip.attributes('title')).toContain('first reported 2026-11-18')
        wrapper.unmount()
    })

    it('shows nothing when no finding is new', () => {
        const wrapper = mountHeader('INCOMPLETE', [
            { project_version: '7.1.0', components: [{ component_name: 'ffmpeg', component_version: '7.1.1' }] },
        ])
        expect(wrapper.find('[data-testid="new-findings-chip"]').exists()).toBe(false)
        wrapper.unmount()
    })
})


describe('product modules', () => {
    it('keeps the opened card library and module in the same aligned icon rows', () => {
        const wrapper = mountHeader('OPEN', [], {
            product_components: ['Gateway'],
        }, { dialogHeading: true, expanded: true, componentSummaryOverride: 'openssl' })
        const library = wrapper.get('[data-testid="component-summary"]')
        const modules = wrapper.get('[data-testid="product-components"]')
        expect(library.text()).toBe('openssl')
        expect(library.find('svg').exists()).toBe(true)
        expect(modules.text()).toBe('Gateway')
        expect(library.element.parentElement).toBe(modules.element.parentElement)
        expect(library.element.parentElement?.classList.contains('vuln-header-component--dialog')).toBe(true)
        expect(wrapper.find('.mosa-dialog-heading__subtitle').exists()).toBe(false)
        wrapper.unmount()
    })
    it('shows resolved owning modules independently of the affected library', () => {
        const wrapper = mountHeader('OPEN', [], {
            product_components: ['Gateway', 'Worker'], component_names: ['openssl'],
        }, { componentSummaryOverride: 'openssl' })
        expect(wrapper.get('[data-testid="product-components"]').text()).toBe('Gateway, Worker')
        expect(wrapper.get('[data-testid="product-components"]').attributes('title')).toBe('Product components: Gateway, Worker')
        expect(wrapper.get('[data-testid="product-components"] [role="img"]').attributes('aria-label')).toBe('Product components')
        expect(wrapper.get('[data-testid="component-summary"]').text()).toContain('openssl')
        wrapper.unmount()
    })
})

describe('EPSS in the finding totals', () => {
    it('shows the percentile headline and probability in the fixed EPSS column, first in the footer', () => {
        const wrapper = mountHeader('OPEN', [], {}, { group: { id: 'CVE-TEST', tags: [], affected_versions: [], list_metadata: {}, epss: 0.94, epss_percentile: 0.995 } })
        const badge = wrapper.get('[data-testid="epss-badge"]')
        expect(badge.text()).toBe('EPSS top 0.5% · 94%')
        expect(badge.classes()).toContain('text-red-300')
        const slot = wrapper.get('[data-testid="epss-slot"]').element
        expect(slot.parentElement!.firstElementChild).toBe(slot)
        expect(slot.contains(badge.element)).toBe(true)
        expect(wrapper.find('.vuln-header-finding-context [data-testid="epss-badge"]').exists()).toBe(false)
        wrapper.unmount()
    })

    it('keeps the EPSS column with a placeholder when there is no score', () => {
        const wrapper = mountHeader('OPEN', [], {}, { group: { id: 'CVE-TEST', tags: [], affected_versions: [], list_metadata: {}, epss: null, epss_percentile: null } })
        expect(wrapper.find('[data-testid="epss-badge"]').exists()).toBe(false)
        expect(wrapper.get('[data-testid="epss-slot"]').text()).toBe('EPSS —')
        wrapper.unmount()
    })
})

describe('published date in the footer', () => {
    it('shows Published unknown when no publication date is known', () => {
        const wrapper = mountHeader('OPEN', [], {}, { group: { id: 'CVE-TEST', tags: [], affected_versions: [], list_metadata: {}, epss: null, epss_percentile: null } })
        expect(wrapper.get('[data-testid="vulnerability-dates"]').text()).toContain('Published')
        expect(wrapper.get('[data-testid="vulnerability-dates"]').text()).toContain('unknown')
        wrapper.unmount()
    })
})
