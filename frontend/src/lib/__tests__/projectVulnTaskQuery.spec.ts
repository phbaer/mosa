import { describe, expect, it } from 'vitest'
import type { } from '../../types'
import {
    buildTaskVulnGroupListQuery,
    NO_MATCH_FILTER,
    type BuildTaskVulnGroupListQueryInput,
} from '../projectVulnTaskQuery'
import { parseVulnSearchQuery } from '../vulnListIndex'
import {
    DEFAULT_ANALYSIS_FILTERS,
    DEFAULT_ANALYST_LIFECYCLE_FILTERS,
    DEFAULT_REVIEWER_LIFECYCLE_FILTERS,
} from '../useProjectVulnFilters'

const baseInput = (overrides: Partial<BuildTaskVulnGroupListQueryInput> = {}): BuildTaskVulnGroupListQueryInput => ({
    parsedSearch: parseVulnSearchQuery(''),
    filtersReady: true,
    lifecycleFilters: DEFAULT_REVIEWER_LIFECYCLE_FILTERS,
    inconsistencyReasonFilters: [],
    defaultLifecycleFilters: DEFAULT_REVIEWER_LIFECYCLE_FILTERS,
    analysisFilters: DEFAULT_ANALYSIS_FILTERS,
    defaultAnalysisFilters: DEFAULT_ANALYSIS_FILTERS,
    tagFilter: '',
    idFilter: '',
    componentFilter: '',
    assigneeFilter: '',
    dependencyFilters: ['DIRECT', 'TRANSITIVE', 'UNKNOWN'],
    versionFilters: [],
    cvssVersionMismatchOnly: false,
    cutoff: '',
    cutoffMode: 'before',
    cutoffBasis: 'published',
    sortBy: 'rescored-severity',
    sortOrder: 'desc',
    ...overrides,
})

describe('projectVulnTaskQuery', () => {
    it('sends exact releases and range expressions independently', () => {
        expect(buildTaskVulnGroupListQuery(baseInput({
            versionFilters: ['7.1.0'],
            versionRanges: ['>=6.0.0 <=6.15.6', '>8.0.0'],
        }))).toMatchObject({
            versions: ['7.1.0'],
            version_ranges: ['>=6.0.0 <=6.15.6', '>8.0.0'],
        })
    })
    it('keeps each quoted alternative together in server queries', () => {
        const parsedSearch = parseVulnSearchQuery('component:"Spring Core" component:openssl "memory leak" timeout')
        expect(buildTaskVulnGroupListQuery(baseInput({ parsedSearch }))).toMatchObject({
            component: '"spring core" openssl', q: '"memory leak" timeout',
        })
    })
    it('passes separate module and library filters to server and bulk queries', () => {
        expect(buildTaskVulnGroupListQuery(baseInput({ productComponentFilter: 'Gateway', componentFilter: 'openssl' }))).toMatchObject({
            product_component: 'Gateway', component: 'openssl',
        })
    })
    it('passes evidence selections to server and bulk queries', () => {
        expect(buildTaskVulnGroupListQuery(baseInput({ evidenceFilters: ['KEV', 'CISA_SSVC'] }))).toMatchObject({ evidence: ['KEV', 'CISA_SSVC'] })
        expect(buildTaskVulnGroupListQuery(baseInput())).toMatchObject({ evidence: [] })
    })
    it('passes original severity and SSVC through to server and bulk queries', () => {
        expect(buildTaskVulnGroupListQuery(baseInput({ originalSeverityFilters: ['CRITICAL'], ssvcFilters: ['IMMEDIATE', 'MIXED'] }))).toMatchObject({ original_severity: ['CRITICAL'], ssvc: ['IMMEDIATE', 'MIXED'] })
    })
    it('requests only unrescored vulnerabilities from the sidebar toggle or a search token', () => {
        expect(buildTaskVulnGroupListQuery(baseInput()).not_rescored).toBeFalsy()
        expect(buildTaskVulnGroupListQuery(baseInput({ notRescoredOnly: true })).not_rescored).toBe(true)
        expect(buildTaskVulnGroupListQuery(baseInput({
            parsedSearch: parseVulnSearchQuery('has:no_rescore'),
        })).not_rescored).toBe(true)
    })
    it('requests only vulnerabilities with new findings from the sidebar toggle or a search token', () => {
        expect(buildTaskVulnGroupListQuery(baseInput()).new_findings).toBeFalsy()
        expect(buildTaskVulnGroupListQuery(baseInput({ newFindingsOnly: true })).new_findings).toBe(true)
        expect(buildTaskVulnGroupListQuery(baseInput()).awaiting_review).toBeFalsy()
        expect(buildTaskVulnGroupListQuery(baseInput({ awaitingReviewOnly: true })).awaiting_review).toBe(true)
        expect(buildTaskVulnGroupListQuery(baseInput({
            parsedSearch: parseVulnSearchQuery('has:awaiting_review'),
        })).awaiting_review).toBe(true)
        expect(buildTaskVulnGroupListQuery(baseInput({
            parsedSearch: parseVulnSearchQuery('has:new_findings'),
        })).new_findings).toBe(true)
    })
    it('combines sidebar filters and smart-search tokens into a backend task-window query', () => {
        const query = buildTaskVulnGroupListQuery(baseInput({
            parsedSearch: parseVulnSearchQuery('urgent lifecycle:open analysis:resolved team:platform id:CVE-2026-9999 component:spring assignee:alice version:2.0.0 dependency:direct has:cvss_mismatch'),
            lifecycleFilters: ['OPEN', 'INCOMPLETE'],
            inconsistencyReasonFilters: ['ANALYSIS_STATE_MISMATCH'],
            analysisFilters: DEFAULT_ANALYSIS_FILTERS,
            tagFilter: 'backend',
            idFilter: 'GHSA-1234',
            componentFilter: 'gateway',
            assigneeFilter: 'bob',
            versionFilters: ['1.0.0', '2.0.0'],
            cutoff: '2026-03-01',
            cutoffMode: 'after',
            cutoffBasis: 'published',
            sortBy: 'id',
            sortOrder: 'asc',
        }))

        expect(query).toMatchObject({
            q: 'urgent',
            lifecycle: ['__NO_MATCH__'],
            inconsistency_reason: ['ANALYSIS_STATE_MISMATCH'],
            analysis: ['RESOLVED'],
            tag: '',
            team: 'backend',
            id: 'GHSA-1234 cve-2026-9999',
            component: 'gateway spring',
            assignee: 'bob alice',
            dependency: ['DIRECT'],
            versions: ['1.0.0', '2.0.0'],
            cvss_mismatch: true,
            cutoff: '2026-03-01',
            cutoff_mode: 'after',
            sort: 'id',
            order: 'asc',
        })
    })

    it('uses role defaults before filters are hydrated', () => {
        const query = buildTaskVulnGroupListQuery(baseInput({
            filtersReady: false,
            lifecycleFilters: [],
            analysisFilters: [],
        }))

        expect(query.lifecycle).toEqual(['OPEN', 'INCOMPLETE', 'INCONSISTENT', 'READY_FOR_APPROVAL', 'ASSESSED'])
        expect(query.analysis).toEqual(DEFAULT_ANALYSIS_FILTERS)
    })

    it.each([false, true])('includes conflicts in the analyst work default before and after hydration (%s)', (filtersReady) => {
        const query = buildTaskVulnGroupListQuery(baseInput({
            filtersReady,
            defaultLifecycleFilters: DEFAULT_ANALYST_LIFECYCLE_FILTERS,
            lifecycleFilters: filtersReady ? DEFAULT_ANALYST_LIFECYCLE_FILTERS : [],
        }))
        expect(query.lifecycle).toEqual(['OPEN', 'INCOMPLETE', 'INCONSISTENT'])
    })

    it('groups conflicts with incomplete work but keeps approval ready separate', () => {
        const incomplete = buildTaskVulnGroupListQuery(baseInput({ lifecycleFilters: ['INCOMPLETE'] }))
        expect(incomplete.lifecycle).toEqual(['INCOMPLETE', 'INCONSISTENT'])
        const searched = buildTaskVulnGroupListQuery(baseInput({
            lifecycleFilters: ['INCOMPLETE'],
            parsedSearch: parseVulnSearchQuery('state:incomplete'),
        }))
        expect(searched.lifecycle).toEqual(['INCOMPLETE', 'INCONSISTENT'])
        const ready = buildTaskVulnGroupListQuery(baseInput({ lifecycleFilters: ['READY_FOR_APPROVAL'] }))
        expect(ready.lifecycle).toEqual(['READY_FOR_APPROVAL'])
        const conflicting = buildTaskVulnGroupListQuery(baseInput({
            lifecycleFilters: ['INCOMPLETE'],
            parsedSearch: parseVulnSearchQuery('state:conflicting'),
        }))
        expect(conflicting.lifecycle).toEqual(['INCONSISTENT'])
    })

    it('keeps the open lifecycle restriction when searching by vulnerability ID', () => {
        const query = buildTaskVulnGroupListQuery(baseInput({
            lifecycleFilters: ['OPEN'],
            idFilter: 'CVE-2026-CLOSED',
        }))

        expect(query.lifecycle).toEqual(['OPEN'])
        expect(query.id).toBe('CVE-2026-CLOSED')
    })

    it('returns a no-match sentinel when token restrictions exclude every selected value', () => {
        const query = buildTaskVulnGroupListQuery(baseInput({
            parsedSearch: parseVulnSearchQuery('lifecycle:open dependency:direct'),
            lifecycleFilters: ['ASSESSED'],
            dependencyFilters: ['TRANSITIVE'],
        }))

        expect(query.lifecycle).toEqual([NO_MATCH_FILTER])
        expect(query.dependency).toEqual([NO_MATCH_FILTER])
    })
})

it('passes reopening reasons to the server without changing lifecycle selections', () => {
    const query = buildTaskVulnGroupListQuery(baseInput({ reopenedOnly: true, reopenReasonFilter: 'team_removed' }))
    expect(query.reopened).toBe(true)
    expect(query.reopen_reason).toBe('team_removed')
    expect(query.lifecycle).toEqual(buildTaskVulnGroupListQuery(baseInput()).lifecycle)
})
