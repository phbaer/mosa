import type { GroupedVuln } from '../types'
import { stripSsvcDetails } from './ssvc'

// Assessment scopes of a vulnerability (ADR 0033). A port of the server's
// mosa/assessment_scopes.py; both are tested against
// __tests__/fixtures/assessment_scope_cases.json.

export const BASE_SCOPE = 'base'

type Finding = Record<string, any>

export interface AssessmentScope {
    name: string
    label: string | null
    /** The first line of the dedicated record's text; null for base. */
    reason: string | null
    versions: Array<{ project_uuid: string; version: string | null }>
    instances: Finding[]
    pending: boolean
}

export interface AssessmentScopeView {
    scopes: AssessmentScope[]
    versionScopes: Record<string, string>
    hasDedicated: boolean
    primary: AssessmentScope | null
}

export interface ScopeVersion {
    key: string
    label?: string | null
}

const stateOf = (instance: Finding): string => instance.analysis_state || instance.analysisState || 'NOT_SET'
const detailsOf = (instance: Finding): string => instance.analysis_details || instance.analysisDetails || ''

const PENDING_REVIEW_MARKER = '[Status: Pending Review]'

/** Whether an assessment text waits for review: the marker outside the SSVC
 * details. As the server's has_pending_review_marker (assessment_scopes.py). */
export const hasPendingReviewMarker = (details: string | undefined | null): boolean => {
    const text = String(details || '')
    return text.includes(PENDING_REVIEW_MARKER) && stripSsvcDetails(text).includes(PENDING_REVIEW_MARKER)
}

const IGNORED_FOR_UNTOUCHED = /\[(?:Version Coverage|Status: Pending Review)[^\]]*\]/g

/** No state and no text other than the coverage and pending tags. */
export const isUntouched = (instance: Finding): boolean =>
    stateOf(instance) === 'NOT_SET' && !detailsOf(instance).replace(IGNORED_FOR_UNTOUCHED, '').trim()

export const scopeFindingKey = (instance: Finding): string =>
    ['project_uuid', 'component_uuid', 'vulnerability_uuid'].map(name => String(instance[name] || '')).join(':')

const versionKey = (version: Finding, instance: Finding): string =>
    String(instance.project_uuid || version.project_uuid || version.project_version || version.version || '')

const labelKey = (label: string): string => label.toLowerCase()

const compareLabels = (left: AssessmentScope, right: AssessmentScope) => {
    const a = labelKey(left.label || '')
    const b = labelKey(right.label || '')
    return a < b ? -1 : a > b ? 1 : 0
}

interface Block {
    index: number
    team: string
    coverage: string[]
    historical: boolean
    text: string
}

export const coverageOf = (value: string | null | undefined): string[] =>
    String(value || '').split(',').map(item => item.trim()).filter(Boolean)

const teamKey = (team: string): string => team.trim().split(/\s+/).join(' ').toLowerCase()

/** The text ahead of the team blocks, and the blocks in order. */
const splitBlocks = (details: string): { head: string; blocks: Block[] } => {
    const starts = [...details.matchAll(/---(?=\s*\[Team:)/g)].map(match => match.index!)
    const blocks = starts.map((start, index): Block => {
        const text = details.slice(start, starts[index + 1] ?? details.length)
        const header = text.split('\n', 1)[0]!
        const coverage = /\[Decides Versions: ([^\]]*)\]/.exec(header)
        return {
            index,
            team: /\[Team: ([^\]]*)\]/.exec(header)?.[1]?.trim() || '',
            coverage: coverageOf(coverage?.[1]),
            historical: /\[Historical: yes\]/.test(header),
            text,
        }
    })
    return { head: details.slice(0, starts[0] ?? details.length), blocks }
}

const covers = (version: ScopeVersion, coverage: string[]): boolean =>
    coverage.some(item => item === version.key
        || (!!version.label && item.toLowerCase() === version.label.toLowerCase()))

const listedBlocks = (details: string, version: ScopeVersion): Block[] =>
    splitBlocks(details).blocks.filter(block =>
        !block.historical && block.coverage.length > 0 && covers(version, block.coverage))

/** The assessment text `version` is judged by: per team the block that lists
 * it, else the block without a version list. Text without version lists is
 * returned unchanged. */
export const decisiveDetails = (details: string, version: ScopeVersion): string => {
    const { head, blocks } = splitBlocks(details)
    if (!blocks.some(block => block.coverage.length > 0)) return details
    const listed = new Map<string, number>()
    for (const block of listedBlocks(details, version)) {
        if (!listed.has(teamKey(block.team))) listed.set(teamKey(block.team), block.index)
    }
    const decisive = blocks.filter(block => {
        if (block.historical) return true
        if (block.coverage.length > 0) return listed.get(teamKey(block.team)) === block.index
        return !listed.has(teamKey(block.team))
    })
    let result = head + decisive.map(block => block.text).join('')
    // The pending marker belongs to the finding, not to the last block.
    const trailing = /\n[^\S\n]*\[Status: Pending Review\]\s*$/
    if (trailing.test(details) && !trailing.test(result)) {
        result = `${result.trimEnd()}\n\n${PENDING_REVIEW_MARKER}`
    }
    return result
}

/** Whether a finding's text holds a current block that lists `version`. */
export const recordsVersion = (details: string, version: ScopeVersion): boolean =>
    listedBlocks(details, version).length > 0

const recordReason = (details: string, version: ScopeVersion): string | null => {
    for (const block of listedBlocks(details, version)) {
        const line = block.text.split('\n').slice(1).map(item => item.trim()).find(Boolean)
        if (line) return line
    }
    return null
}

export function getAssessmentScopes(group: GroupedVuln): AssessmentScopeView {
    const byVersion = new Map<string, { version: Finding; instances: Finding[] }>()
    for (const version of (group.affected_versions || []) as Finding[]) {
        for (const instance of (version.components || []) as Finding[]) {
            const key = versionKey(version, instance)
            if (!byVersion.has(key)) byVersion.set(key, { version, instances: [] })
            byVersion.get(key)!.instances.push(instance)
        }
    }

    const newScope = (name: string, label: string | null): AssessmentScope => ({
        name, label, reason: null, versions: [], instances: [], pending: false,
    })
    const base = newScope(BASE_SCOPE, null)
    const dedicatedScopes = new Map<string, AssessmentScope>()
    const versionScopes: Record<string, string> = {}

    for (const [key, { version, instances }] of byVersion) {
        const label = version.project_version || version.version || null
        const scopeVersion = { key, label }
        const dedicated = instances.filter(instance => recordsVersion(detailsOf(instance), scopeVersion))
        let scope = base
        if (dedicated.length > 0) {
            if (!dedicatedScopes.has(key)) dedicatedScopes.set(key, newScope(key, label))
            scope = dedicatedScopes.get(key)!
            scope.reason ??= dedicated.map(instance => recordReason(detailsOf(instance), scopeVersion)).find(Boolean) || null
        }
        versionScopes[key] = scope.name
        scope.versions.push({ project_uuid: key, version: label })
        scope.instances.push(...instances)
    }

    const scopes = [base, ...[...dedicatedScopes.values()].sort(compareLabels)]
    for (const scope of scopes) {
        scope.pending = scope.instances.some(instance => hasPendingReviewMarker(detailsOf(instance)))
    }
    const withFindings = scopes.filter(scope => scope.instances.length > 0)
    const primary = base.instances.length > 0
        ? base
        : [...withFindings].sort((left, right) => right.instances.length - left.instances.length || compareLabels(left, right))[0] || null

    return { scopes, versionScopes, hasDedicated: dedicatedScopes.size > 0, primary }
}

/** `group` with only `instances`, each judged by the blocks that decide its
 * own version, for rules that run per scope. */
export function scopedGroup(group: GroupedVuln, instances: Finding[]): GroupedVuln {
    const wanted = new Set(instances)
    const affected_versions = ((group.affected_versions || []) as Finding[])
        .map(version => ({
            ...version,
            components: ((version.components || []) as Finding[])
                .filter(component => wanted.has(component))
                .map(component => {
                    const text = detailsOf(component)
                    const label = version.project_version || version.version || null
                    const decided = decisiveDetails(text, { key: versionKey(version, component), label })
                    return decided === text
                        ? component
                        : { ...component, analysis_details: decided, analysisDetails: decided }
                }),
        }))
        .filter(version => version.components.length > 0)
    // A scope's own lifecycle is derived from its findings, never from the
    // whole group's list metadata.
    const { list_metadata: _metadata, ...rest } = group as GroupedVuln & { list_metadata?: unknown }
    return { ...rest, affected_versions } as unknown as GroupedVuln
}

/** Combined in this order (ADR 0010 section 5, kept by ADR 0033). */
export function combineLifecycles(lifecycles: string[]): string {
    if (lifecycles.includes('INCONSISTENT')) return 'INCONSISTENT'
    if (lifecycles.includes('INCOMPLETE') || (lifecycles.includes('OPEN') && lifecycles.some(value => value !== 'OPEN'))) {
        return 'INCOMPLETE'
    }
    if (lifecycles.includes('NEEDS_APPROVAL')) return 'NEEDS_APPROVAL'
    if (lifecycles.every(value => value === 'OPEN')) return 'OPEN'
    if (lifecycles.includes('ASSESSED_LEGACY')) return 'ASSESSED_LEGACY'
    return 'ASSESSED'
}
