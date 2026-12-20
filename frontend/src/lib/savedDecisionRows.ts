import { parseAssessmentBlocks, parseJustificationFromText, STATE_PRIORITY } from './assessment-helpers'
import { cleanStructuredAssessmentDetails } from './assessmentFormState'
import { stripSsvcDocumentation } from './ssvc'
import { resolveTeamAlias } from './teamOverview'
import type { Instance } from '../types'

export interface SavedDecisionRow {
    key: string
    owner: string
    global: boolean
    state: string
    rationale: string
    justification: string
    ticket?: string
    author: string
    reviewer?: string
    reviewedAt?: number
    locations: string[]
    partial: boolean
}

/** Keep distinct saved rationales and approvals even when the decisions agree. */
export function savedDecisionRows(instances: Instance[], aliases: Record<string, string[]>): SavedDecisionRow[] {
    const rows = new Map<string, { decision: Omit<SavedDecisionRow, 'locations' | 'partial'>; locations: Set<string>; findings: Set<number> }>()
    for (const [findingIndex, instance] of instances.entries()) {
        const text = instance.analysis_details ?? instance.analysisDetails ?? ''
        const blocks = parseAssessmentBlocks(text).filter(block => !block.historical)
        const legacyState = instance.analysis_state || instance.analysisState || 'NOT_SET'
        if (!text.includes('--- [Team:')) {
            blocks.splice(0, blocks.length, {
                team: '', state: legacyState, user: '', details: blocks[0]?.details ?? '',
                justification: instance.justification || parseJustificationFromText(text) || 'NOT_SET',
            })
        }
        for (const block of blocks) {
            const global = block.team.toLowerCase() === 'general'
            const owner = global ? 'Global' : resolveTeamAlias(block.team, aliases)
            const rationale = cleanStructuredAssessmentDetails(stripSsvcDocumentation(block.details || ''))
            if (block.state === 'NOT_SET' && !rationale && !block.ticket && !block.reviewer) continue
            const author = block.user && block.user.toLowerCase() !== 'unknown' ? block.user : ''
            const key = JSON.stringify([owner.toLowerCase(), global, block.state, rationale, block.justification, block.ticket, author, block.reviewer, block.reviewedAt])
            let row = rows.get(key)
            if (!row) {
                row = {
                    decision: { key, owner, global, state: block.state, rationale, justification: block.justification, ticket: block.ticket,
                        author, reviewer: block.reviewer, reviewedAt: block.reviewedAt },
                    locations: new Set(), findings: new Set(),
                }
                rows.set(key, row)
            }
            const component = [instance.component_name, instance.component_version].filter(Boolean).join('@')
            const location = [instance.project_version, component].filter(Boolean).join(' · ')
            if (location) row.locations.add(location)
            row.findings.add(findingIndex)
        }
    }
    return [...rows.values()].map(({decision, locations, findings}) => ({
        ...decision,
        locations: [...locations],
        partial: findings.size !== instances.length,
    })).sort((a, b) => Number(b.global) - Number(a.global)
        || (STATE_PRIORITY[a.state] ?? 10) - (STATE_PRIORITY[b.state] ?? 10)
        || a.owner.localeCompare(b.owner))
}
