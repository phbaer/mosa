import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import ReportedFindingScope from '../ReportedFindingScope.vue'

describe('reported component versions', () => {
    it.each([undefined, 'Security'])('groups matching components and separates conflicting decisions per product version for %s', team => {
        const finding = (product: string, version: string, state = 'NOT_AFFECTED') => ({
            project_version: product, component_name: 'lib', component_version: version,
            analysis_state: state, analysis_details: `--- [Team: Security] [State: ${state}] ---\nReviewed.`,
        })
        const wrapper = mount(ReportedFindingScope, { props: { team, instances: [
            finding('10.0', '3.0'), finding('2.0', '4.0'), finding('2.0', '3.0'),
            finding('2.0', '3.0'), finding('2.0', '3.0', 'EXPLOITABLE'), { component_name: 'other' },
        ] } })
        expect(wrapper.findAll('h5').map(item => item.text())).toEqual(['Product 2.0', 'Product 10.0', 'Unknown product version'])
        expect(wrapper.findAll('dl').map(list => list.findAll('div').map(row =>
            [row.get('dt').text(), row.get('dd').text()]))).toEqual([
            [['lib 3.0', 'Exploitable'], ['lib 3.0, 4.0', 'Not affected']],
            [['lib 3.0', 'Not affected']],
            [['other Unknown component version', 'Not assessed']],
        ])
    })

    it('uses the decision stored on each product version', () => {
        const decisions = [
            '--- [Team: Core] [State: RESOLVED] ---',
            '--- [Team: Core] [State: IN_TRIAGE] ---',
        ]
        const wrapper = mount(ReportedFindingScope, { props: { team: 'Core', instances: ['1', '2'].map((version, index) => ({
            project_uuid: 'p' + version, project_version: version, analysis_details: decisions[index],
        })) } })
        expect(wrapper.findAll('dd').map(row => row.text())).toEqual(['Resolved', 'In triage'])
    })

    it('updates with the team-filtered input and distinguishes no findings from unaffected', async () => {
        const wrapper = mount(ReportedFindingScope, { props: { instances: [
            { component_name: 'only-this-team' },
        ] } })
        await wrapper.setProps({ instances: [] })
        expect(wrapper.find('dl').exists()).toBe(false)
        expect(wrapper.text()).toContain('No reported components.')
        expect(wrapper.text()).not.toContain('only-this-team')
    })

    it('shows only the selected team’s own current decisions, resolving aliases and retaining conflicting states', () => {
        const wrapper = mount(ReportedFindingScope, { props: {
            team: 'Runtime', teamAliases: ['Legacy Runtime'],
            instances: [{
                component_name: 'library', component_version: '2.0', project_version: '7.1',
                analysis_state: 'EXPLOITABLE',
                analysis_details: [
                    '--- [Team: General] [State: EXPLOITABLE] ---\nGlobal state.',
                    '--- [Team: Legacy Runtime] [State: NOT_AFFECTED] ---\nAlias decision.',
                    '--- [Team: Runtime] [State: FALSE_POSITIVE] ---\nConflicting team decision.',
                    '--- [Team: Runtime] [State: RESOLVED] [Historical: yes] ---\nOld decision.',
                ].join('\n\n'),
            }],
        } })
        expect(wrapper.get('h4').text()).toContain('Runtime')
        expect(wrapper.findAll('dd').map(row => row.text())).toEqual(['False positive', 'Not affected'])
    })

    it('does not present a Global decision as an explicit team decision', () => {
        const wrapper = mount(ReportedFindingScope, { props: {
            team: 'Security', instances: [{
                component_name: 'library', analysis_state: 'EXPLOITABLE',
                analysis_details: '--- [Team: General] [State: EXPLOITABLE] ---\nGlobal decision.',
            }],
        } })
        expect(wrapper.get('dl').text()).toContain('Not assessed')
        expect(wrapper.get('dl').text()).not.toContain('Exploitable')
    })
})
