import type { TaskVulnGroupListQuery } from './api'
import { expandLifecycleSelection } from './projectLifecycleFilters'
import type { InconsistencyReason, TMRescoreProposal } from '../types'
import {
    isMeaningfulTMRescoreProposalCandidate,
    type AutomaticAssessmentFilter,
    type DependencyRelationship,
    type ParsedVulnSearchQuery,
    type TMRescoreProposalFilter,
} from './vulnListIndex'
import type {
    AutomaticAssessmentOutcome,
    AutomaticAssessmentRescoreState,
} from './automaticAssessmentFilters'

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
    tmrescoreFilters: readonly TMRescoreProposalFilter[]
    allTMRescoreFilterValues: readonly TMRescoreProposalFilter[]
    meaningfulTMRescoreProposalIds: readonly string[]
    automaticAssessmentFilters: readonly AutomaticAssessmentFilter[]
    allAutomaticAssessmentFilterValues: readonly AutomaticAssessmentFilter[]
    automaticAssessmentIds: readonly string[]
    automaticAssessmentOutcomeFilters: readonly AutomaticAssessmentOutcome[]
    allAutomaticAssessmentOutcomeFilterValues: readonly AutomaticAssessmentOutcome[]
    automaticAssessmentRescoreFilters: readonly AutomaticAssessmentRescoreState[]
    allAutomaticAssessmentRescoreFilterValues: readonly AutomaticAssessmentRescoreState[]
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

const hasSameStringSet = (a: readonly string[], b: readonly string[]) => {
    if (a.length !== b.length) return false
    const set = new Set(a)
    return b.every(value => set.has(value))
}

export function buildMeaningfulTMRescoreProposalIds(
    proposals: Record<string, TMRescoreProposal>,
): string[] {
    const ids: string[] = []
    const seen = new Set<string>()
    for (const [id, proposal] of Object.entries(proposals)) {
        if (!isMeaningfulTMRescoreProposalCandidate(proposal)) continue
        for (const candidate of [id, proposal.vuln_id]) {
            const text = String(candidate || '').trim()
            const key = text.toLowerCase()
            if (!text || seen.has(key)) continue
            ids.push(text)
            seen.add(key)
        }
    }
    return ids
}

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
    tmrescoreFilters,
    allTMRescoreFilterValues,
    meaningfulTMRescoreProposalIds,
    automaticAssessmentFilters,
    allAutomaticAssessmentFilterValues,
    automaticAssessmentIds,
    automaticAssessmentOutcomeFilters,
    allAutomaticAssessmentOutcomeFilterValues,
    automaticAssessmentRescoreFilters,
    allAutomaticAssessmentRescoreFilterValues,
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
    const tmrescore = noMatchWhenEmpty(intersectIfRestricted(tmrescoreFilters, parsedSearch.tmrescoreTerms))
    const isTMRescoreRestricted = !hasSameStringSet(tmrescore, allTMRescoreFilterValues)
    const automaticAssessment = noMatchWhenEmpty(automaticAssessmentFilters)
    const isAutomaticAssessmentRestricted = !hasSameStringSet(automaticAssessment, allAutomaticAssessmentFilterValues)
    const automaticAssessmentOutcome = noMatchWhenEmpty(automaticAssessmentOutcomeFilters)
    const isAutomaticAssessmentOutcomeRestricted = !hasSameStringSet(
        automaticAssessmentOutcome,
        allAutomaticAssessmentOutcomeFilterValues,
    )
    const automaticAssessmentRescore = noMatchWhenEmpty(automaticAssessmentRescoreFilters)
    const isAutomaticAssessmentRescoreRestricted = !hasSameStringSet(
        automaticAssessmentRescore,
        allAutomaticAssessmentRescoreFilterValues,
    )

    return {
        q: joinSearchTerms(parsedSearch.textTerms),
        original_severity: [...originalSeverityFilters],
        ssvc: [...ssvcFilters],
        evidence: [...evidenceFilters],
        flags: [...flagFilters],
        lifecycle: parsedSearch.teamTerms.length ? ['__NO_MATCH__'] : lifecycle,
        inconsistency_reason: [...inconsistencyReasonFilters],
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
        tmrescore: isTMRescoreRestricted ? tmrescore : [],
        // Proposal IDs are also needed when the selection is unrestricted so
        // the backend can return accurate WITH/WITHOUT facet counts.
        tmrescore_proposal_ids: [...meaningfulTMRescoreProposalIds],
        automatic_assessment: isAutomaticAssessmentRestricted ? automaticAssessment : [],
        automatic_assessment_ids: [...automaticAssessmentIds],
        automatic_assessment_outcome: isAutomaticAssessmentOutcomeRestricted
            ? automaticAssessmentOutcome
            : [],
        automatic_assessment_rescore: isAutomaticAssessmentRescoreRestricted
            ? automaticAssessmentRescore
            : [],
        sort: sortBy,
        order: sortOrder,
    }
}
