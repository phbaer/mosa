import type { CodeEvidence } from './api'

export const ALL_COMPONENTS = 'All components'

export interface EvidenceRow {
    key: string
    kind: 'agent'
    id: string
    createdAt: string
    title: string
    decision: string
    confidence: string
    sourceLabel: string
    author: string
    used: boolean
    withdrawn: boolean
    evidence: CodeEvidence
}

export interface EvidenceGroup {
    key: string
    label: string
    rows: EvidenceRow[]
}

const timestamp = (value?: string | null) => Date.parse(String(value || '')) || 0

const newestFirst = (left: EvidenceRow, right: EvidenceRow) =>
    timestamp(right.createdAt) - timestamp(left.createdAt) || right.id.localeCompare(left.id)

export const agentRow = (evidence: CodeEvidence): EvidenceRow => ({
    key: `agent:${evidence.evidence_id}`,
    kind: 'agent',
    id: evidence.evidence_id,
    createdAt: evidence.created_at,
    title: evidence.title,
    decision: [evidence.suggested_state, evidence.suggested_justification].filter(Boolean).join(' · '),
    confidence: String(evidence.confidence || ''),
    sourceLabel: `Agent: ${evidence.author?.agent_label || 'unknown'}`,
    author: evidence.author?.username || '',
    used: (evidence.applications || []).length > 0,
    withdrawn: Boolean(evidence.withdrawn),
    evidence,
})

const agentComponents = (evidence: CodeEvidence, scope: Map<string, string>) => {
    const names = new Set<string>()
    for (const target of evidence.targets || []) {
        const key = String(target.component || '').trim().toLocaleLowerCase()
        if (!key) continue
        if (scope.size === 0) names.add(String(target.component))
        else if (scope.has(key)) names.add(scope.get(key) as string)
    }
    return [...names].sort((a, b) => a.localeCompare(b))
}

export function groupEvidence(agentEvidence: CodeEvidence[], componentNames: string[]): EvidenceGroup[] {
    const scope = new Map(
        componentNames
            .map(name => String(name || '').trim())
            .filter(Boolean)
            .map(name => [name.toLocaleLowerCase(), name] as const),
    )
    const groups = new Map<string, EvidenceGroup>()
    const groupFor = (label: string) => {
        const key = label === ALL_COMPONENTS ? '*' : label.toLocaleLowerCase()
        let group = groups.get(key)
        if (!group) {
            group = { key, label, rows: [] }
            groups.set(key, group)
        }
        return group
    }

    for (const evidence of agentEvidence) {
        const components = evidence.scope === 'vulnerability' ? [] : agentComponents(evidence, scope)
        if (evidence.scope !== 'vulnerability' && components.length === 0) continue
        const label = components.length === 0 ? ALL_COMPONENTS : components.join(', ')
        groupFor(label).rows.push(agentRow(evidence))
    }

    const result = [...groups.values()].filter(group => group.rows.length > 0)
    result.forEach(group => {
        group.rows.sort(newestFirst)
    })
    return result.sort((left, right) => {
        if (left.key === '*') return -1
        if (right.key === '*') return 1
        return left.label.localeCompare(right.label)
    })
}

/** The evidence id a rejected save names when that evidence can no longer be
 * used (unknown, withdrawn, another project or vulnerability), else null. */
export const unusableEvidenceId = (message: unknown): string | null => {
    if (typeof message !== 'string') return null
    const match = /^(?:Unknown code evidence (\S+)|Code evidence (\S+) (?:was withdrawn|belongs to another))/.exec(message)
    return match ? (match[1] || match[2] || null) : null
}

/** "3 min ago", "2 h ago", "4 d ago", or the date. */
export const formatRelativeTime = (value: string | null | undefined, now = Date.now()) => {
    const time = timestamp(value)
    if (!time) return 'unknown time'
    const seconds = Math.round((now - time) / 1000)
    if (seconds < 60) return 'just now'
    const minutes = Math.round(seconds / 60)
    if (minutes < 60) return `${minutes} min ago`
    const hours = Math.round(minutes / 60)
    if (hours < 24) return `${hours} h ago`
    const days = Math.round(hours / 24)
    if (days < 30) return `${days} d ago`
    return new Date(time).toISOString().slice(0, 10)
}

/** Local time for display; the exact UTC time belongs in a title attribute. */
export const formatLocalTime = (value: string | null | undefined) => {
    const time = timestamp(value)
    return time ? new Date(time).toLocaleString() : 'unknown'
}

export const formatUtcTime = (value: string | null | undefined) => {
    const time = timestamp(value)
    return time ? new Date(time).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : ''
}
