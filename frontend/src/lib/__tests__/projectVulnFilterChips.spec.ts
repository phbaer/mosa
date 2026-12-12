import { describe, expect, it } from 'vitest'
import {
    buildActiveFilterChips,
    hasCustomProjectVulnFilterState,
    optionLabel,
    sameStringSet,
} from '../projectVulnFilterChips'
import {
    DEFAULT_ANALYSIS_FILTERS,
    DEFAULT_REVIEWER_LIFECYCLE_FILTERS,
} from '../useProjectVulnFilters'

const lifecycleOptions = [
    { value: 'OPEN', label: 'Open' },
    { value: 'ASSESSED', label: 'Assessed' },
    { value: 'INCOMPLETE', label: 'Incomplete' },
    { value: 'INCONSISTENT', label: 'Conflicting' },
    { value: 'READY_FOR_APPROVAL', label: 'Ready for Approval' },
]

const analysisOptions = DEFAULT_ANALYSIS_FILTERS.map(value => ({
    value,
    label: value.replace(/_/g, ' '),
}))

const inconsistencyReasonOptions = [
    { value: 'ANALYSIS_STATE_MISMATCH', label: 'Analysis states differ' },
    { value: 'ASSESSMENT_DETAILS_MISMATCH', label: 'Assessment details differ' },
]

const dependencyOptions = [
    { value: 'DIRECT', label: 'Direct' },
    { value: 'TRANSITIVE', label: 'Transitive' },
    { value: 'UNKNOWN', label: 'Unknown' },
]

describe('projectVulnFilterChips', () => {
    it('builds labels for only the active non-default filters', () => {
        const chips = buildActiveFilterChips({
            evidenceFilters: ['KEV', 'CISA_SSVC'],
            lifecycleFilters: ['OPEN'],
            lifecycleOptions,
            inconsistencyReasonFilters: ['ANALYSIS_STATE_MISMATCH'],
            inconsistencyReasonOptions,
            analysisFilters: DEFAULT_ANALYSIS_FILTERS,
            analysisOptions,
            dependencyFilters: ['DIRECT', 'UNKNOWN'],
            dependencyOptions,
            idFilter: 'CVE-2026-0001',
            tagFilter: 'platform',
            componentFilter: '',
            assigneeFilter: 'alice',
            versionFilters: ['1.0.0', '2.0.0'],
            cvssVersionMismatchOnly: true,
            notRescoredOnly: true,
            newFindingsOnly: true,
            awaitingReviewOnly: true,
            teamAssessmentFilter: 'MISSING',
            cutoff: '14d',
            cutoffMode: 'after',
            cutoffBasis: 'published',
        })

        expect(chips).toEqual([
            { key: 'awaitingReview', label: 'Awaiting review' },
            { key: 'lifecycle', label: 'Status: Open' },
            { key: 'tag', label: 'Team: platform' },
            { key: 'teamAssessment', label: 'Team assessment: Not recorded' },
            { key: 'versions', label: 'Versions: 1.0.0, 2.0.0' },
            { key: 'id', label: 'ID: CVE-2026-0001' },
            { key: 'assignee', label: 'Assignee: alice' },
            { key: 'inconsistencyReason', label: 'Conflict: Analysis states differ' },
            { key: 'newFindings', label: 'New findings' },
            { key: 'evidence', label: 'Evidence: KEV listed, CISA SSVC available' },
            { key: 'dependency', label: 'Dependency: Direct, Unknown' },
            { key: 'notRescored', label: 'CVSS: not rescored' },
            { key: 'cvss', label: 'CVSS: version mismatch' },
            {
                key: 'cutoff',
                label: 'Published after 14 days ago',
                title: 'Published after 14 days ago: premarket: what was publicly known by the date (according to the FDA guidance)',
            },
        ])
    })

    it('names a selection of every conflict reason Conflicting', () => {
        const chips = buildActiveFilterChips({
            lifecycleFilters: lifecycleOptions.map(option => option.value),
            lifecycleOptions,
            inconsistencyReasonFilters: ['ANALYSIS_STATE_MISMATCH', 'ASSESSMENT_DETAILS_MISMATCH'],
            inconsistencyReasonOptions,
            analysisFilters: DEFAULT_ANALYSIS_FILTERS,
            analysisOptions,
            dependencyFilters: ['DIRECT', 'TRANSITIVE', 'UNKNOWN'],
            dependencyOptions,
            idFilter: '',
            tagFilter: '',
            componentFilter: '',
            assigneeFilter: '',
            versionFilters: [],
            cvssVersionMismatchOnly: false,
            cutoff: '',
            cutoffMode: 'before',
            cutoffBasis: 'published',
        })
        expect(chips).toEqual([{ key: 'inconsistencyReason', label: 'Conflicting' }])
    })

    it('detects default versus customized filter state', () => {
        const defaultInput = {
            smartSearchInput: '',
            idFilter: '',
            tagFilter: '',
            componentFilter: '',
            assigneeFilter: '',
            versionFilters: [],
            cvssVersionMismatchOnly: false,
            cutoff: '',
            sortBy: 'rescored-severity',
            sortOrder: 'desc' as const,
            lifecycleFilters: DEFAULT_REVIEWER_LIFECYCLE_FILTERS,
            inconsistencyReasonFilters: [],
            defaultLifecycleFilters: DEFAULT_REVIEWER_LIFECYCLE_FILTERS,
            analysisFilters: DEFAULT_ANALYSIS_FILTERS,
            defaultAnalysisFilters: DEFAULT_ANALYSIS_FILTERS,
            dependencyFilters: ['DIRECT', 'TRANSITIVE', 'UNKNOWN'] as const,
            defaultDependencyFilters: ['DIRECT', 'TRANSITIVE', 'UNKNOWN'] as const,
        }

        expect(hasCustomProjectVulnFilterState(defaultInput)).toBe(false)
        expect(hasCustomProjectVulnFilterState({ ...defaultInput, evidenceFilters: ['KEV'] })).toBe(true)
        expect(hasCustomProjectVulnFilterState({
            ...defaultInput,
            sortBy: 'id',
        })).toBe(true)
        expect(hasCustomProjectVulnFilterState({
            ...defaultInput,
            lifecycleFilters: ['OPEN'],
        })).toBe(true)
        expect(hasCustomProjectVulnFilterState({
            ...defaultInput,
            inconsistencyReasonFilters: ['ASSESSMENT_DETAILS_MISMATCH'],
        })).toBe(true)
    })

    it('matches option labels and unordered string sets', () => {
        expect(optionLabel('INCONSISTENT', lifecycleOptions)).toBe('Conflicting')
        expect(optionLabel('READY_FOR_APPROVAL', lifecycleOptions)).toBe('Ready for Approval')
        expect(optionLabel('UNKNOWN_VALUE', lifecycleOptions)).toBe('UNKNOWN VALUE')
        expect(sameStringSet(['OPEN', 'ASSESSED'], ['ASSESSED', 'OPEN'])).toBe(true)
        expect(sameStringSet(['OPEN'], ['OPEN', 'ASSESSED'])).toBe(false)
    })
})
