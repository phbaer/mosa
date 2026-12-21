import type { GroupedVuln } from '../types'
import { calculateScoreFromVector } from './cvss'

export const savedRescoredScore = (group: GroupedVuln) =>
    group.rescored_cvss ?? (group.rescored_vector ? calculateScoreFromVector(group.rescored_vector) : null)

const severityColours: Record<string, string> = {
    CRITICAL: 'text-red-300',
    HIGH: 'text-orange-300',
    MEDIUM: 'text-amber-300',
    LOW: 'text-blue-300',
    INFO: 'text-slate-300',
}

export const severityTextColour = (severity: string | null) =>
    severityColours[severity || ''] || 'text-gray-400'

/**
 * EPSS on the severity palette, by percentile: the nearer the top of the ranking, the warmer
 * the colour. Bands are top 1%, 5%, 20% and the rest.
 */
export const epssRankTextColour = (percentile: number | null | undefined) => {
    if (typeof percentile !== 'number' || Number.isNaN(percentile)) return 'text-gray-500'
    if (percentile >= 0.99) return 'text-red-300'
    if (percentile >= 0.95) return 'text-orange-300'
    if (percentile >= 0.8) return 'text-amber-300'
    return 'text-blue-300'
}
