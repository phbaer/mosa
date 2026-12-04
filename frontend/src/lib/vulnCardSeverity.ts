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
