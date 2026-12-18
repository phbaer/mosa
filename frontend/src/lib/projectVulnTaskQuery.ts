import type { FoundBySource } from './foundBy'
import type { TaskVulnGroupListQuery } from './api'
import { expandLifecycleSelection } from './projectLifecycleFilters'
import type { InconsistencyReason } from '../types'
import {
    type DependencyRelationship,
    type ParsedVulnSearchQuery,
} from './vulnListIndex'

export const NO_MATCH_FILTER = '__NO_MATCH__'

export interface BuildTaskVulnGroupListQueryInput {
    originalSeverityFilters?: readonly string[]
    ssvcFilters?: readonly string[]
    evidenceFilters?: readonly string[]
    flagFilters?: readonly string[]
    parsedSearch: ParsedVulnSearchQuery
    filtersReady: boolean
    lifecycleFilters: readonly string[]
    teamAssessmentFilter?: string
    inconsistencyReasonFilters?: readonly InconsistencyReason[]
    foundByFilters?: readonly FoundBySource[]
    defaultLifecycleFilters: readonly string[]
    analysisFilters: readonly string[]
    defaultAnalysisFilters: readonly string[]
    teamFilters?: readonly string[]
    tagFilter: string
    idFilter: string
    productComponentFilter?: string
    componentFilter: string
    assigneeFilter: string
    dependencyFilters: readonly DependencyRelationship[]
    versionFilters: readonly string[]
    versionRanges?: string[]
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
    cutoffBasis: 'published' | 'attributed'
    cutoffStart?: string
    cutoffEnd?: string
    sortBy: string
    sortOrder: 'asc' | 'desc'
}

export const uniqueStrings = (values: Array<string | null | undefined>) => {
    const result: string[] = []
    const seen = new Set<string>()
    for (const value of values) {
        const text = String(value || '').trim()
        const key = text.toLowerCase()
        if (!text || seen.has(key)) continue
        result.push(text)
        seen.add(key)
    }
    return result
}

const joinSearchTerms = (values: Array<string | null | undefined>) => uniqueStrings(values)
    .map(term => /[\s"]/.test(term) ? JSON.stringify(term) : term).join(' ')

const intersectIfRestricted = <T extends string>(
    base: readonly T[],
    restriction: readonly T[],
): string[] => {
    if (restriction.length === 0) return [...base]
    const restrictionSet = new Set(restriction)
    const intersection = base.filter(value => restrictionSet.has(value))
    return intersection.length > 0 ? intersection : [NO_MATCH_FILTER]
}

const noMatchWhenEmpty = (values: readonly string[]) => values.length > 0 ? [...values] : [NO_MATCH_FILTER]

export function buildTaskVulnGroupListQuery({
    originalSeverityFilters = [],
    ssvcFilters = [],
    evidenceFilters = [],
    flagFilters = [],
    parsedSearch,
    filtersReady,
    lifecycleFilters,
    teamAssessmentFilter = 'ANY',
    inconsistencyReasonFilters = [],
    foundByFilters = [],
    defaultLifecycleFilters,
    analysisFilters,
    defaultAnalysisFilters,
    tagFilter,
    teamFilters,
    idFilter,
    productComponentFilter,
    componentFilter,
    assigneeFilter,
    dependencyFilters,
    versionFilters,
    versionRanges,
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
    cutoffBasis,
    cutoffStart,
    cutoffEnd,
    sortBy,
    sortOrder,
}: BuildTaskVulnGroupListQueryInput): TaskVulnGroupListQuery {
    const lifecycleBase = lifecycleFilters.length > 0 || filtersReady
        ? lifecycleFilters
        : defaultLifecycleFilters
    const analysisBase = analysisFilters.length > 0 || filtersReady
        ? analysisFilters
        : defaultAnalysisFilters
    const lifecycle = noMatchWhenEmpty(intersectIfRestricted(
        expandLifecycleSelection(lifecycleBase), expandLifecycleSelection(parsedSearch.lifecycleTerms),
    ))
    const analysis = noMatchWhenEmpty(intersectIfRestricted(analysisBase, parsedSearch.analysisTerms))
    const dependency = noMatchWhenEmpty(intersectIfRestricted(dependencyFilters, parsedSearch.dependencyTerms))

    return {
        q: joinSearchTerms(parsedSearch.textTerms),
        original_severity: [...originalSeverityFilters],
        ssvc: [...ssvcFilters],
        evidence: [...evidenceFilters],
        flags: [...flagFilters],
        lifecycle: parsedSearch.teamTerms.length ? ['__NO_MATCH__'] : lifecycle,
        inconsistency_reason: [...inconsistencyReasonFilters],
        found_by: [...foundByFilters],
        analysis,
        tag: '',
        team: teamFilters ? '' : tagFilter,
        teams: teamFilters ? [...teamFilters] : undefined,
        team_assessment: (teamFilters?.length || tagFilter) ? teamAssessmentFilter : 'ANY',
        id: joinSearchTerms([idFilter, ...parsedSearch.idTerms]),
        product_component: productComponentFilter || undefined,
        component: joinSearchTerms([componentFilter, ...parsedSearch.componentTerms]),
        assignee: joinSearchTerms([assigneeFilter, ...parsedSearch.assigneeTerms]),
        dependency,
        versions: uniqueStrings([...versionFilters, ...parsedSearch.versionTerms]),
        ...(versionRanges?.length ? { version_ranges: versionRanges } : {}),
        cvss_mismatch: cvssVersionMismatchOnly || parsedSearch.cvssMismatchOnly,
        not_rescored: notRescoredOnly || parsedSearch.notRescoredOnly,
        new_findings: newFindingsOnly || parsedSearch.newFindingsOnly,
        reopen_reason: reopenReasonFilter || undefined,
        reopened: reopenedOnly,
        awaiting_review: awaitingReviewOnly || parsedSearch.awaitingReviewOnly,
        changes_requested: !!changesRequestedOnly,
        mcp_assessments: !!mcpAssessmentsOnly,
        non_compliant: !!nonCompliantOnly,
        cutoff: cutoffMode === 'between' ? '' : cutoff || '',
        cutoff_start: cutoffMode === 'between' && cutoffStart && cutoffEnd ? cutoffStart : undefined,
        cutoff_end: cutoffMode === 'between' && cutoffStart && cutoffEnd ? cutoffEnd : undefined,
        cutoff_mode: cutoffMode === 'between' && !(cutoffStart && cutoffEnd) ? 'before' : cutoffMode,
        cutoff_basis: cutoffBasis,
        sort: sortBy,
        order: sortOrder,
    }
}
