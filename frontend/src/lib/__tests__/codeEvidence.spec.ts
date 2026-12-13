import { describe, expect, it } from 'vitest'
import { ALL_COMPONENTS, formatRelativeTime, groupEvidence, unusableEvidenceId } from '../codeEvidence'
import { savedSelections } from '../useEvidenceSelections'
import type { CodeEvidence } from '../api'

const evidence = (id: string, overrides: Partial<CodeEvidence> = {}): CodeEvidence => ({
    kind: 'agent',
    evidence_id: id,
    project_name: 'App',
    vuln_id: 'CVE-1',
    scope: 'components',
    targets: [{ component: 'lib-a', finding_uuid: 'f1' }],
    title: `Title ${id}`,
    body_markdown: 'Body',
    references: [],
    suggested_state: null,
    author: { username: 'alice', agent_label: 'bot', token_id: 'tok', authority: 'ANALYST' },
    created_at: '2026-07-02T00:00:00Z',
    withdrawn: null,
    applications: [],
    ...overrides,
})

it('groups visible finding evidence and whole-vulnerability evidence', () => {
    const groups = groupEvidence([evidence('one'), evidence('whole', { scope: 'vulnerability' }),
        evidence('hidden', { targets: [{ component: 'other' }] })], ['lib-a'])
    expect(groups.map(group => group.label)).toEqual([ALL_COMPONENTS, 'lib-a'])
    expect(groups.flatMap(group => group.rows.map(row => row.id))).toEqual(['whole', 'one'])
})

describe('unusableEvidenceId', () => {
    it('names the evidence a rejected save could not use', () => {
        expect(unusableEvidenceId('Code evidence ev_1 was withdrawn and cannot be used')).toBe('ev_1')
        expect(unusableEvidenceId('Unknown code evidence ev_9')).toBe('ev_9')
        expect(unusableEvidenceId('Code evidence ev_3 belongs to another project')).toBe('ev_3')
        expect(unusableEvidenceId('Code evidence is not available')).toBeNull()
        expect(unusableEvidenceId(undefined)).toBeNull()
    })
})

describe('formatRelativeTime', () => {
    it('is short and falls back to the date', () => {
        const now = Date.parse('2026-07-10T12:00:00Z')
        expect(formatRelativeTime('2026-07-10T11:59:30Z', now)).toBe('just now')
        expect(formatRelativeTime('2026-07-10T11:00:00Z', now)).toBe('1 h ago')
        expect(formatRelativeTime('2026-07-08T12:00:00Z', now)).toBe('2 d ago')
        expect(formatRelativeTime('2026-01-01T00:00:00Z', now)).toBe('2026-01-01')
        expect(formatRelativeTime('', now)).toBe('unknown time')
    })
})

it('uses the latest selection for each visible finding and team regardless of response order', () => {
    const use = (finding_uuid: string, assessment_revision: number, selected = true) => ({
        finding_uuid, assessment_revision, selected, team: 'Core', applied_by: 'rita', applied_at: '2026-07-02',
    })
    const items = [
        evidence('old', { applications: [use('f1', 1), use('f2', 4)] }),
        evidence('removed', { applications: [use('f1', 2, false), use('f1', 1)] }),
        evidence('new', { applications: [use('f1', 2)] }),
    ]
    for (const records of [items, [...items].reverse()]) {
        expect(savedSelections(records, new Set(['f1'])).get('Core')).toEqual(new Set(['new']))
        expect(savedSelections(records, new Set(['f1', 'f2'])).get('Core')).toEqual(new Set(['old', 'new']))
    }
})
