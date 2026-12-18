import { FOUND_BY_LABELS, type FoundBySource } from './foundBy'
import { cardFlagLabel } from './cardFlags'
import { REOPEN_REASON_LABELS } from './assessmentReopening'
import { cutoffLabel, cutoffPurpose } from './cutoff'
import type { DependencyRelationship } from './vulnListIndex'
import type { InconsistencyReason } from '../types'
import { evidenceLabel } from './evidence'

export type ActiveFilterChipKey =
    | 'originalSeverity'
    | 'ssvc'
    | 'evidence'
    | 'flags'
    | 'lifecycle'
    | 'analysis'
    | 'inconsistencyReason'
    | 'foundBy'
    | 'teamAssessment'
    | 'dependency'
    | 'id'
    | 'tag'
    | 'productComponent'
    | 'component'
    | 'assignee'
    | 'versions'
    | 'cvss'
    | 'notRescored'
    | 'newFindings'
    | 'reopened'
    | 'awaitingReview'
    | 'changesRequested'
    | 'mcpAssessments'
    | 'nonCompliant'
    | 'cutoff'

export interface ActiveFilterChip {
    key: ActiveFilterChipKey
    label: string
    /** Longer explanation, for the chip's title. */
    title?: string
}

export interface ProjectVulnFilterOption {
    value: string
    label: string
}

export interface BuildActiveFilterChipsInput {
    originalSeverityFilters?: readonly string[]
    ssvcFilters?: readonly string[]
    evidenceFilters?: readonly string[]
    flagFilters?: readonly string[]
    lifecycleFilters: readonly string[]
    lifecycleOptions: readonly ProjectVulnFilterOption[]
    teamAssessmentFilter?: string
    inconsistencyReasonFilters?: readonly InconsistencyReason[]
    foundByFilters?: readonly FoundBySource[]
    inconsistencyReasonOptions?: readonly ProjectVulnFilterOption[]
    analysisFilters: readonly string[]
    analysisOptions: readonly ProjectVulnFilterOption[]
    dependencyFilters: readonly DependencyRelationship[]
    dependencyOptions: readonly ProjectVulnFilterOption[]
    idFilter: string
    teamFilters?: readonly string[]
    tagFilter: string
    productComponentFilter?: string
    componentFilter: string
    assigneeFilter: string
    versionFilters: readonly string[]
    cvssVersionMismatchOnly: boolean
    notRescoredOnly?: boolean
    newFindingsOnly?: boolean
    reopenReasonFilter?: string
    reopenedOnly?: boolean
    awaitingReviewOnly?: boolean
    changesRequestedOnly?: boolean
    mcpAssessmentsOnly?: boolean
    nonCompliantOnly?: boolean
    cutoff: string
    cutoffMode: 'before' | 'after' | 'between'
    cutoffBasis?: 'published' | 'attributed'
    cutoffStart?: string
    cutoffEnd?: string
}

export interface HasCustomProjectVulnFilterStateInput {
    defaultTeamAssessmentFilter?: string
    /** Reviewers start on Awaiting review. */
    defaultAwaitingReviewOnly?: boolean
    originalSeverityFilters?: readonly string[]
    ssvcFilters?: readonly string[]
    evidenceFilters?: readonly string[]
    flagFilters?: readonly string[]
    smartSearchInput: string
    idFilter: string
    teamFilters?: readonly string[]
    tagFilter: string
    productComponentFilter?: string
    componentFilter: string
    assigneeFilter: string
    versionFilters: readonly string[]
    cvssVersionMismatchOnly: boolean
    notRescoredOnly?: boolean
    newFindingsOnly?: boolean
    reopenReasonFilter?: string
    reopenedOnly?: boolean
    awaitingReviewOnly?: boolean
    changesRequestedOnly?: boolean
    mcpAssessmentsOnly?: boolean
    nonCompliantOnly?: boolean
    cutoff: string
    cutoffStart?: string
    cutoffEnd?: string
    sortBy: string
    sortOrder: 'asc' | 'desc'
    lifecycleFilters: readonly string[]
    teamAssessmentFilter?: string
    inconsistencyReasonFilters?: readonly InconsistencyReason[]
    foundByFilters?: readonly FoundBySource[]
    defaultLifecycleFilters: readonly string[]
    analysisFilters: readonly string[]
    defaultAnalysisFilters: readonly string[]
    dependencyFilters: readonly DependencyRelationship[]
    defaultDependencyFilters: readonly DependencyRelationship[]
}

export const optionLabel = (
    value: string,
    options: ReadonlyArray<ProjectVulnFilterOption>,
) => options.find(option => option.value === value)?.label || value.replace(/_/g, ' ')

export const sameStringSet = (a: readonly string[], b: readonly string[]) => {
    if (a.length !== b.length) return false
    const set = new Set(a)
    return b.every(value => set.has(value))
}

const summarizedSelection = (
    values: readonly string[],
    options: ReadonlyArray<ProjectVulnFilterOption>,
    allLabel: string,
) => {
    if (values.length === 0) return 'None'
    if (values.length === options.length) return allLabel
    return values.map(value => optionLabel(value, options)).join(', ')
}

const hasAllOptionsSelected = (
    values: readonly string[],
    options: ReadonlyArray<ProjectVulnFilterOption>,
) => {
    if (values.length !== options.length) return false
    const selected = new Set(values)
    return options.every(option => selected.has(option.value))
}

// Chips follow the sidebar: the primary filters first, then More filters,
// then the legacy ones. Each label starts with the sidebar section's name.
export function buildActiveFilterChips({
    originalSeverityFilters = [],
    ssvcFilters = [],
    evidenceFilters = [],
    flagFilters = [],
    lifecycleFilters,
    lifecycleOptions,
    teamAssessmentFilter = 'ANY',
    inconsistencyReasonFilters = [],
    foundByFilters = [],
    inconsistencyReasonOptions = [],
    analysisFilters,
    analysisOptions,
    dependencyFilters,
    dependencyOptions,
    idFilter,
    tagFilter,
    teamFilters = [],
    productComponentFilter,
    componentFilter,
    assigneeFilter,
    versionFilters,
    cvssVersionMismatchOnly,
    notRescoredOnly,
    newFindingsOnly,
    reopenReasonFilter,
    reopenedOnly,
    awaitingReviewOnly,
    changesRequestedOnly,
    mcpAssessmentsOnly,
    nonCompliantOnly,
    cutoff,
    cutoffMode,
    cutoffBasis = 'published',
    cutoffStart = '',
    cutoffEnd = '',
}: BuildActiveFilterChipsInput): ActiveFilterChip[] {
    const chips: ActiveFilterChip[] = []
    if (awaitingReviewOnly) chips.push({ key: 'awaitingReview', label: 'Awaiting review' })
    if (changesRequestedOnly) chips.push({ key: 'changesRequested', label: 'Changes requested' })
    if (mcpAssessmentsOnly) chips.push({ key: 'mcpAssessments', label: 'MCP assessments' })
    if (nonCompliantOnly) chips.push({ key: 'nonCompliant', label: 'Non-compliant' })
    if (!hasAllOptionsSelected(lifecycleFilters, lifecycleOptions)) {
        chips.push({ key: 'lifecycle', label: `Status: ${summarizedSelection(lifecycleFilters, lifecycleOptions, 'All')}` })
    }
    if (teamFilters.length) chips.push({ key: 'tag', label: `Teams: ${teamFilters.join(', ')}` })
    else if (tagFilter) chips.push({ key: 'tag', label: `Team: ${tagFilter}` })
    if (teamAssessmentFilter !== 'ANY') chips.push({
        key: 'teamAssessment',
        label: `Team assessment: ${teamAssessmentFilter === 'DOCUMENTED' ? 'Recorded' : 'Not recorded'}`,
    })
    if (!hasAllOptionsSelected(analysisFilters, analysisOptions)) {
        chips.push({ key: 'analysis', label: `Analysis: ${summarizedSelection(analysisFilters, analysisOptions, 'All')}` })
    }
    if (versionFilters.length) chips.push({ key: 'versions', label: `Versions: ${versionFilters.join(', ')}` })
    if (idFilter) chips.push({ key: 'id', label: `ID: ${idFilter}` })
    if (productComponentFilter) chips.push({ key: 'productComponent', label: `Product component: ${productComponentFilter}` })
    if (componentFilter) chips.push({ key: 'component', label: `Affected component: ${componentFilter}` })
    if (assigneeFilter) chips.push({ key: 'assignee', label: `Assignee: ${assigneeFilter}` })

    if (inconsistencyReasonFilters.length > 0) {
        chips.push({
            key: 'inconsistencyReason',
            label: inconsistencyReasonOptions.length && hasAllOptionsSelected(inconsistencyReasonFilters, inconsistencyReasonOptions)
                ? 'Conflicting'
                : `Conflict: ${summarizedSelection(inconsistencyReasonFilters, inconsistencyReasonOptions, 'Any reason')}`,
        })
    }
    if (foundByFilters.length > 0) {
        chips.push({ key: 'foundBy', label: `Found by: ${foundByFilters.map(source => FOUND_BY_LABELS[source]).join(', ')}` })
    }
    if (newFindingsOnly) chips.push({ key: 'newFindings', label: 'New findings' })
    if (reopenedOnly || reopenReasonFilter) chips.push({ key: 'reopened', label: reopenReasonFilter ? `Reopened: ${REOPEN_REASON_LABELS[reopenReasonFilter] || reopenReasonFilter}` : 'Reopened after approval' })
    if (originalSeverityFilters.length) chips.push({ key: 'originalSeverity', label: `Original severity: ${originalSeverityFilters.join(', ')}` })
    if (ssvcFilters.length) chips.push({ key: 'ssvc', label: `SSVC: ${ssvcFilters.map(v => v.replaceAll('_', ' ')).join(', ')}` })
    if (evidenceFilters.length) chips.push({ key: 'evidence', label: `Evidence: ${evidenceFilters.map(evidenceLabel).join(', ')}` })
    if (flagFilters.length) chips.push({ key: 'flags', label: `Flags: ${flagFilters.map(cardFlagLabel).join(', ')}` })
    if (!hasAllOptionsSelected(dependencyFilters, dependencyOptions)) {
        chips.push({ key: 'dependency', label: `Dependency: ${summarizedSelection(dependencyFilters, dependencyOptions, 'All')}` })
    }
    if (notRescoredOnly) chips.push({ key: 'notRescored', label: 'CVSS: not rescored' })
    if (cvssVersionMismatchOnly) chips.push({ key: 'cvss', label: 'CVSS: version mismatch' })
    if (cutoffMode === 'between' && cutoffStart && cutoffEnd) {
        const label = `${cutoffBasis === 'attributed' ? 'First attributed' : 'Published'} between ${cutoffStart} and ${cutoffEnd}`
        chips.push({ key: 'cutoff', label, title: `${label}: ${cutoffPurpose(cutoffBasis)} (according to the FDA guidance)` })
    } else if (cutoff) {
        const label = cutoffLabel(cutoff, cutoffMode, cutoffBasis)
        chips.push({ key: 'cutoff', label, title: `${label}: ${cutoffPurpose(cutoffBasis)} (according to the FDA guidance)` })
    }

    // Legacy, removed in 2.1.0 (#342).

    return chips
}

export function hasCustomProjectVulnFilterState({
    originalSeverityFilters = [],
    ssvcFilters = [],
    evidenceFilters = [],
    flagFilters = [],
    smartSearchInput,
    idFilter,
    tagFilter,
    teamFilters = [],
    productComponentFilter,
    componentFilter,
    assigneeFilter,
    versionFilters,
    cvssVersionMismatchOnly,
    notRescoredOnly,
    newFindingsOnly,
    reopenReasonFilter,
    reopenedOnly,
    awaitingReviewOnly,
    changesRequestedOnly,
    mcpAssessmentsOnly,
    nonCompliantOnly,
    defaultAwaitingReviewOnly = false,
    cutoff,
    cutoffStart = '',
    cutoffEnd = '',
    sortBy,
    sortOrder,
    lifecycleFilters,
    teamAssessmentFilter = 'ANY',
    defaultTeamAssessmentFilter = 'ANY',
    inconsistencyReasonFilters = [],
    foundByFilters = [],
    defaultLifecycleFilters,
    analysisFilters,
    defaultAnalysisFilters,
    dependencyFilters,
    defaultDependencyFilters,
}: HasCustomProjectVulnFilterStateInput): boolean {
    return !!smartSearchInput.trim()
        || originalSeverityFilters.length > 0
        || ssvcFilters.length > 0
        || evidenceFilters.length > 0
        || flagFilters.length > 0
        || !!idFilter
        || teamFilters.length > 0
        || !!tagFilter
        || !!productComponentFilter
        || !!componentFilter
        || !!assigneeFilter
        || versionFilters.length > 0
        || cvssVersionMismatchOnly
        || notRescoredOnly
        || newFindingsOnly
        || changesRequestedOnly
        || mcpAssessmentsOnly
        || nonCompliantOnly
        || !!reopenReasonFilter
        || reopenedOnly
        || !!awaitingReviewOnly !== defaultAwaitingReviewOnly
        || !!cutoff || !!cutoffStart || !!cutoffEnd
        || sortBy !== 'rescored-severity'
        || sortOrder !== 'desc'
        || !sameStringSet(lifecycleFilters, defaultLifecycleFilters)
        || teamAssessmentFilter !== defaultTeamAssessmentFilter
        || inconsistencyReasonFilters.length > 0
        || foundByFilters.length > 0
        || !sameStringSet(analysisFilters, defaultAnalysisFilters)
        || !sameStringSet(dependencyFilters, defaultDependencyFilters)
}
