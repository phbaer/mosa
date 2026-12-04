export const REOPEN_REASON_LABELS: Record<string, string> = {
    assessment_changed: 'Assessment changed',
    assessment_cleared: 'Assessment cleared',
    team_removed: 'Team removed or historical',
    changes_requested: 'Changes requested',
    resubmitted: 'Resubmitted without a recorded change',
    unknown: 'Reason unknown',
}

import type { AssessmentReopening } from '../types'

/** One recorded change may cover several findings or product versions. */
export const mergeReopeningReasons = (reasons: AssessmentReopening[]): AssessmentReopening[] => {
    const events = new Map<string, { event: AssessmentReopening; versions: Set<string>; components: Set<string> }>()
    for (const reason of reasons) {
        const { project_version, component_name, ...event } = reason
        const key = JSON.stringify([event.team, event.reviewer, event.reviewed_at_ms, event.reason_code, event.reason, event.author, event.created_at])
        let merged = events.get(key)
        if (!merged) {
            merged = { event, versions: new Set(), components: new Set() }
            events.set(key, merged)
        }
        if (project_version) merged.versions.add(project_version)
        if (component_name) merged.components.add(component_name)
    }
    return [...events.values()].map(({ event, versions, components }) => ({
        ...event, project_version: [...versions].sort().join(', '), component_name: [...components].sort().join(', '),
    }))
}
