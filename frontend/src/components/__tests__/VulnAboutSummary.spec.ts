import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import VulnAboutSummary from '../VulnAboutSummary.vue'

const mountSummary = (props: Record<string, unknown> = {}) => mount(VulnAboutSummary, {
    props,
})

describe('VulnAboutSummary', () => {
    it('describes the attack conditions of CVSS 2, 3 and 4 vectors in words', () => {
        const attack = (cvssVector: string) => mountSummary({ cvssVector }).find('[data-testid="vuln-about-attack"]')
        expect(attack('AV:N/AC:M/Au:S/C:P/I:P/A:P').text()).toContain('network, medium complexity, single authentication')
        expect(attack('CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:H').text())
            .toContain('local, high complexity, high privileges, user interaction')
        expect(attack('CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N').text())
            .toContain('adjacent network, low complexity, attack requirements present, low privileges, passive user interaction')
        expect(attack('').exists()).toBe(false)
    })

    it('keeps compact CWE identifiers with full names on hover and for assistive technology', () => {
        const wrapper = mountSummary({
            cwes: [{ id: 79, name: 'XSS' }, { id: 20 }],
        })
        const cwe = wrapper.get('[data-testid="vuln-about-cwe"]')
        expect(cwe.get('dd').text()).toBe('CWE-79, CWE-20')
        expect(cwe.attributes('title')).toContain('CWE-79: XSS')
        expect(cwe.get('dd').attributes('aria-label')).toBe('CWE-79: XSS\nCWE-20')
        expect(cwe.get('dt').text()).toBe('Weakness')
    })

    it('gives each fact a descriptive hover text and an accessible label', () => {
        const wrapper = mountSummary({
            cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L',
            recommendation: 'Upgrade to **2.0**.',
        })
        const facts = wrapper.findAll('dt')
        expect(facts.map(term => term.attributes('title'))).toEqual([
            'CVSS attack conditions from the advisory base vector', 'Advisory remediation recommendation',
        ])
        expect(facts.map(term => term.text())).toEqual(['Attack', 'Fix'])
        // The advice is shown as plain text, without Markdown marks.
        expect(wrapper.get('[data-testid="vuln-about-fix"] dd').text()).toBe('Upgrade to 2.0.')
    })
})
