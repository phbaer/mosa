/** Shared labels and theme colours for vulnerability lifecycle summaries. */
export const lifecycleLabel = (state: string): string => {
    switch (state) {
        case 'OPEN':
        case 'NOT_SET': return 'Open'
        case 'INCOMPLETE': return 'Incomplete'
        case 'INCONSISTENT': return 'Conflicting'
        case 'ASSESSED':
        case 'ASSESSED_LEGACY': return 'Assessed'
        case 'NEEDS_APPROVAL': return 'Ready for approval'
        default: return state
    }
}

export const lifecycleClass = (state: string): string => {
    switch (state) {
        case 'OPEN':
        case 'NOT_SET': return 'text-red-300'
        case 'INCOMPLETE': return 'text-amber-300'
        case 'INCONSISTENT': return 'text-indigo-300'
        case 'ASSESSED': return 'text-emerald-300'
        case 'ASSESSED_LEGACY': return 'text-sky-300'
        case 'READY_FOR_APPROVAL':
        case 'NEEDS_APPROVAL': return 'text-violet-300'
        default: return 'text-gray-400'
    }
}

export const lifecycleDescription = (state: string): string => {
    switch (state) {
        case 'OPEN':
        case 'NOT_SET': return 'No assessment has been recorded yet.'
        case 'INCOMPLETE': return 'Some findings or required teams still need an assessment.'
        case 'INCONSISTENT': return 'Findings carry different assessments; review the differences.'
        case 'ASSESSED': return 'The required assessments are complete; no reviewer decision is pending.'
        case 'ASSESSED_LEGACY': return 'The assessment was recorded using the legacy assessment format.'
        case 'NEEDS_APPROVAL': return 'The required assessments are complete; reviewer sign-off is pending.'
        default: return `Assessment lifecycle: ${state}.`
    }
}

export const analysisStateColour = (state: string) => {
  switch (state) {
    case 'EXPLOITABLE': return 'text-red-300'
    case 'IN_TRIAGE': return 'text-amber-300'
    case 'FALSE_POSITIVE': return 'text-teal-300'
    case 'RESOLVED': return 'text-emerald-300'
    case 'NOT_AFFECTED': return 'text-emerald-300'
    default: return 'text-gray-300'
  }
}

export const workflowFlagClass = (flag: string) => flag === 'Review needed'
  ? 'text-violet-300'
  : ['Analysis running', 'Analysis queued', 'Result ready', 'MCP assessments'].includes(flag)
    ? 'text-cyan-300'
    : 'text-amber-300'
