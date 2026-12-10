import { computed } from 'vue'
import { analysisQueueStore } from './analysisQueueStore'
import { evidenceSources } from './evidence'
import type { VulnListItem } from './vulnListIndex'

export const CARD_FLAGS = {
    MCP_ASSESSMENTS: 'MCP assessments',
    NON_COMPLIANT: 'Non-compliant',
    CHANGES_REQUESTED: 'Changes requested',
    REVIEW_NEEDED: 'Review needed',
    NEEDS_MAPPING: 'Needs mapping',
    NEEDS_ANALYSIS: 'Needs analysis',
    RESULT_READY: 'Result ready',
    ANALYSIS_QUEUED: 'Analysis queued',
    ANALYSIS_RUNNING: 'Analysis running',
    KEV: 'KEV',
} as const
type CardFlag = keyof typeof CARD_FLAGS
export const cardFlagLabel = (key: string) => CARD_FLAGS[key as CardFlag] ?? key

export const activeQueueStates = computed(() => {
    const states = new Map<string, string>()
    for (const job of analysisQueueStore.items.value) {
        if (job.status !== 'queued' && job.status !== 'running') continue
        const key = JSON.stringify([job.project_name || '', job.vuln_id.toLowerCase()])
        if (states.get(key) !== 'running') states.set(key, job.status)
    }
    return states
})

type FlagContext = Pick<VulnListItem, 'group' | 'lifecycle' | 'changesRequestedTeams' | 'technicalState' | 'isPending' | 'normalizedTags' | 'hasAutomaticAssessment'>

export function workflowFlag(item: FlagContext): CardFlag | undefined {
    if (item.changesRequestedTeams?.length) return 'CHANGES_REQUESTED'
    if (['INCONSISTENT', 'ASSESSED', 'ASSESSED_LEGACY', 'NEEDS_APPROVAL'].includes(item.lifecycle)) return
    const projects = new Set(['', ...(item.group.affected_versions || []).map(v => v.project_name || '')])
    const ids = [item.group.id, ...(item.group.aliases || [])]
    const states = ids.flatMap(id => [...projects].map(project =>
        activeQueueStates.value.get(JSON.stringify([project, id.toLowerCase()]))))
    if (states.includes('running')) return 'ANALYSIS_RUNNING'
    if (states.includes('queued')) return 'ANALYSIS_QUEUED'
    if (item.isPending || item.technicalState !== 'NOT_SET') return 'REVIEW_NEEDED'
    if (!item.normalizedTags.some(team => team.toLowerCase() !== 'automation')) return 'NEEDS_MAPPING'
    return item.hasAutomaticAssessment ? 'RESULT_READY' : 'NEEDS_ANALYSIS'
}

export function cardFlags(item: VulnListItem): CardFlag[] {
    const primary = workflowFlag(item)
    const flags = primary ? [primary] : []
    if (item.mcpAssessmentTeams?.length) flags.push('MCP_ASSESSMENTS')
    if (item.group.non_compliant_assessment_teams?.length) flags.push('NON_COMPLIANT')
    if (evidenceSources(item.group).includes('KEV')) flags.push('KEV')
    return flags
}
