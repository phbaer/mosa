import { describe, expect, it } from 'vitest'
import type { Instance } from '../../types'
import { savedDecisionRows } from '../savedDecisionRows'

function finding(version: string, text: string, state = 'NOT_SET'): Instance {
    return {
        component_name: 'lib', component_version: '1.0', finding_uuid: version, project_version: version,
        analysis_details: text, analysis_state: state, project_name: 'App', project_uuid: version,
        vulnerability_uuid: 'vuln', component_uuid: 'component', is_suppressed: false,
    }
}

describe('saved decision rows', () => {
    it('groups matching team aliases and identifies exactly which findings carry each rationale', () => {
        const header = '--- [Team: Core] [State: EXPLOITABLE] [Assessed By: alice] ---'
        const rows = savedDecisionRows([
            finding('1.0', header + '\nPath one.'),
            finding('2.0', header.replace('Team: Core', 'Team: C') + '\nPath one.'),
            finding('3.0', header + '\nPath two.'),
        ], { Core: ['C'] })
        expect(rows.map(row => [row.owner, row.rationale, row.partial, row.locations])).toEqual([
            ['Core', 'Path one.', true, ['1.0 · lib@1.0', '2.0 · lib@1.0']],
            ['Core', 'Path two.', true, ['3.0 · lib@1.0']],
        ])
    })

    it('distinguishes plain legacy text from a reviewer-set Global decision and excludes historical blocks', () => {
        const rows = savedDecisionRows([
            finding('1.0', 'Deployed only in the build image.', 'NOT_AFFECTED'),
            finding('2.0', '--- [Team: Core] [Historical: yes] [State: EXPLOITABLE] ---\nOld rationale', 'EXPLOITABLE'),
            finding('3.0', '[Status: Pending Review]'),
        ], {})
        expect(rows).toHaveLength(1)
        expect(rows[0]).toMatchObject({ global: false, owner: '', state: 'NOT_AFFECTED', partial: true,
            rationale: 'Deployed only in the build image.', locations: ['1.0 · lib@1.0'] })
    })

    it('keeps rationale-only Global records distinct from full decision coverage', () => {
        const rows = savedDecisionRows([
            finding('1.0', '--- [Team: General] [State: NOT_AFFECTED] ---\nDisabled.'),
            finding('2.0', '--- [Team: General] [State: NOT_SET] ---\nInvestigating.'),
        ], {})
        expect(rows).toHaveLength(2)
        expect(rows.every(row => row.partial && row.global)).toBe(true)
    })
})
