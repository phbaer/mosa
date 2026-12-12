import type { GroupedVuln } from '../types'
import {
    buildVulnListItem,
    type VulnListItem,
} from './vulnListIndex'

interface CacheEntry {
    teamMapping: Record<string, any>
    item: VulnListItem
}

export interface VulnListItemCache {
    build: (
        groups: readonly GroupedVuln[],
        teamMapping: Record<string, any>,
    ) => VulnListItem[]
    clear: () => void
}

export const createVulnListItemCache = (): VulnListItemCache => {
    let byGroup = new WeakMap<GroupedVuln, CacheEntry>()

    return {
        build(groups, teamMapping) {
            return groups.map((group) => {
                const cached = byGroup.get(group)
                if (cached?.teamMapping === teamMapping) {
                    return cached.item
                }

                const item = buildVulnListItem(group, teamMapping)
                byGroup.set(group, { teamMapping, item })
                return item
            })
        },
        clear() {
            byGroup = new WeakMap<GroupedVuln, CacheEntry>()
        },
    }
}
