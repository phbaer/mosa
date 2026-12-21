// The project list's sort options, and each user's own default for them.
// The built-in default is exploitation (KEV, EPSS), descending; a user's
// choice is kept in this browser under a key per username, as the other
// per-user interface preferences are. A missing, unknown or unreadable value
// falls back to the built-in default.

export type SortOrder = 'asc' | 'desc'

export interface SortPreference {
    sortBy: string
    sortOrder: SortOrder
}

export const SORT_OPTIONS = [
    { value: 'severity', label: 'Original Criticality' },
    { value: 'exploitation', label: 'Exploitation (KEV, EPSS)' },
    { value: 'rescored-severity', label: 'Rescored Criticality' },
    { value: 'score', label: 'Score' },
    { value: 'rescored', label: 'Rescored Score' },
    { value: 'analysis', label: 'Analysis' },
    { value: 'component', label: 'Affected component name' },
    { value: 'tags', label: 'Tags' },
    { value: 'id', label: 'CVE ID' },
] as const

export const BUILT_IN_SORT: SortPreference = { sortBy: 'exploitation', sortOrder: 'desc' }

const SORT_KEYS = new Set<string>(SORT_OPTIONS.map(option => option.value))
const keyFor = (username: string) => `mosa_default_sort:${username}`

export function loadDefaultSort(username: string): SortPreference {
    if (!username) return BUILT_IN_SORT
    try {
        const parsed = JSON.parse(localStorage.getItem(keyFor(username)) || 'null')
        if (parsed && SORT_KEYS.has(parsed.sortBy) && (parsed.sortOrder === 'asc' || parsed.sortOrder === 'desc')) {
            return { sortBy: parsed.sortBy, sortOrder: parsed.sortOrder }
        }
    } catch {
        // Unreadable storage: the built-in default applies.
    }
    return BUILT_IN_SORT
}

export function saveDefaultSort(username: string, preference: SortPreference): void {
    if (!username || !SORT_KEYS.has(preference.sortBy)) return
    localStorage.setItem(keyFor(username), JSON.stringify(preference))
}

export function clearDefaultSort(username: string): void {
    if (username) localStorage.removeItem(keyFor(username))
}
