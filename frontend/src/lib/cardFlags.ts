import { evidenceSources } from './evidence'
import type { VulnListItem } from './vulnListIndex'

export const CARD_FLAGS = {
    MCP_ASSESSMENTS: 'MCP assessments',
    NON_COMPLIANT: 'Non-compliant',
    CHANGES_REQUESTED: 'Changes requested',
    REVIEW_NEEDED: 'Review needed',
    NEEDS_MAPPING: 'Needs mapping',
    NEEDS_ANALYSIS: 'Needs analysis',
    KEV: 'KEV',
} as const
type CardFlag = keyof typeof CARD_FLAGS
export const cardFlagLabel = (key: string) => CARD_FLAGS[key as CardFlag] ?? key


type FlagContext = Pick<VulnListItem, 'group' | 'lifecycle' | 'changesRequestedTeams' | 'technicalState' | 'isPending' | 'normalizedTags'>

export function workflowFlag(item: FlagContext): CardFlag | undefined {
    if (item.changesRequestedTeams?.length) return 'CHANGES_REQUESTED'
    if (['INCONSISTENT', 'ASSESSED', 'ASSESSED_LEGACY', 'NEEDS_APPROVAL'].includes(item.lifecycle)) return
    if (item.isPending || item.technicalState !== 'NOT_SET') return 'REVIEW_NEEDED'
    if (!item.normalizedTags.some(team => team.toLowerCase() !== 'automation')) return 'NEEDS_MAPPING'
    return 'NEEDS_ANALYSIS'
}

export function cardFlags(item: VulnListItem): CardFlag[] {
    const primary = workflowFlag(item)
    const flags = primary ? [primary] : []
    if (item.mcpAssessmentTeams?.length) flags.push('MCP_ASSESSMENTS')
    if (item.group.non_compliant_assessment_teams?.length) flags.push('NON_COMPLIANT')
    if (evidenceSources(item.group).includes('KEV')) flags.push('KEV')
    return flags
}
