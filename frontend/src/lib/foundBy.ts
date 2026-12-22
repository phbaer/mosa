// The "Found by" filter: which source gives a finding (ADR 0038, decision 15).
// A group matches a source when one of its findings has that source; "both"
// needs a finding that both sources give.

export type FoundBySource = 'dependency-track' | 'feeds' | 'both'

export const FOUND_BY_SOURCES: readonly FoundBySource[] = ['dependency-track', 'feeds', 'both']

export const FOUND_BY_LABELS: Record<FoundBySource, string> = {
    'dependency-track': 'Dependency-Track',
    feeds: 'Vulnerability feeds',
    both: 'Both',
}

export function normalizeFoundBy(values: readonly string[]): FoundBySource[] {
    return FOUND_BY_SOURCES.filter(source => values.includes(source))
}

/** Whether a group whose findings come from ``sources`` matches the selected sources. */
export function groupMatchesFoundBy(sources: readonly string[], filters: readonly FoundBySource[]): boolean {
    if (!filters.length) return true
    return filters.some(filter => filter === 'both'
        ? sources.includes('dependency-track') && sources.includes('feeds')
        : sources.includes(filter))
}
