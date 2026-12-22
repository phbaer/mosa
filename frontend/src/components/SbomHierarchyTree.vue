<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { ChevronDown, ChevronRight, LoaderCircle, Search, X } from '@lucide/vue'
import {
    collapsedForLevels,
    matchesQuery,
    visibleRows,
    type SbomHierarchyNode,
    type SbomTree,
} from '../lib/sbom-hierarchy'

// bare: no card frame, for embedding in another surface such as a bubble.
const props = defineProps<{ tree: SbomTree; initialQuery?: string; bare?: boolean }>()

const DEFAULT_LEVELS = 2
const LEVEL_OPTIONS: Array<number | 'all'> = [1, 2, 3, 'all']

// Rows are folded by ref. Starting state: only the first levels are shown.
const levels = ref<number | 'all'>(DEFAULT_LEVELS)
const collapsed = ref(new Set<string>(collapsedForLevels(props.tree, DEFAULT_LEVELS)))
// The field shows what is typed at once. The filter applies after a short pause,
// because filtering a large tree takes a moment and would otherwise stall typing.
const SEARCH_DELAY_MS = 250
const typed = ref('')
const query = ref('')
const searching = ref(false)
let pendingSearch: ReturnType<typeof setTimeout> | undefined

const trimmedQuery = computed(() => query.value.trim())
const rows = computed(() => visibleRows(props.tree, collapsed.value, query.value))
const matchCount = computed(() =>
    trimmedQuery.value ? props.tree.rows.filter(row => matchesQuery(row.node, trimmedQuery.value)).length : 0,
)
const unreached = computed(() =>
    trimmedQuery.value ? props.tree.unreached.filter(node => matchesQuery(node, trimmedQuery.value)) : props.tree.unreached,
)

watch(() => props.tree, () => {
    clearSearch()
    showLevels(DEFAULT_LEVELS)
})

watch(typed, value => {
    clearTimeout(pendingSearch)
    if (value.trim() === query.value.trim()) {
        searching.value = false
        return
    }
    searching.value = true
    pendingSearch = setTimeout(() => {
        query.value = value
    }, SEARCH_DELAY_MS)
})

watch(query, async () => {
    // Let the filtered rows render before the busy indicator goes away.
    await nextTick()
    searching.value = typed.value.trim() !== query.value.trim()
})

function clearSearch() {
    clearTimeout(pendingSearch)
    typed.value = ''
    query.value = ''
    searching.value = false
}

onBeforeUnmount(() => clearTimeout(pendingSearch))

// A query from the link that opened the view applies at once, without the typing delay.
function applyInitialQuery(value?: string) {
    clearTimeout(pendingSearch)
    typed.value = value ?? ''
    query.value = value ?? ''
    searching.value = false
}
applyInitialQuery(props.initialQuery)
watch(() => props.initialQuery, value => applyInitialQuery(value))

function showLevels(count: number | 'all') {
    levels.value = count
    collapsed.value = count === 'all' ? new Set() : collapsedForLevels(props.tree, count)
}

function toggle(ref: string) {
    const next = new Set(collapsed.value)
    if (next.has(ref)) next.delete(ref)
    else next.add(ref)
    collapsed.value = next
    levels.value = 'all'
}

function isMatch(node: SbomHierarchyNode): boolean {
    return trimmedQuery.value !== '' && matchesQuery(node, trimmedQuery.value)
}
</script>

<template>
    <section
        class="relative flex min-h-0 flex-col overflow-hidden"
        :class="props.bare ? 'h-auto' : 'h-full rounded-2xl border border-white/10 bg-gray-900/50 shadow-2xl backdrop-blur-xl'"
    >
        <div class="flex flex-wrap gap-3 border-b border-white/10" :class="props.bare ? 'items-start p-2' : 'items-center p-4'">
            <label class="relative flex min-w-56 flex-1 items-center">
                <Search :size="16" class="pointer-events-none absolute left-2.5 text-gray-400" aria-hidden="true" />
                <span class="sr-only">Search components</span>
                <input
                    v-model="typed"
                    type="search"
                    placeholder="Search name, version, purl"
                    class="w-full rounded border border-gray-600 bg-gray-950/70 py-1.5 pl-8 pr-8 text-sm text-gray-100 placeholder:text-gray-500"
                    data-testid="sbom-search"
                />
                <LoaderCircle
                    v-if="searching"
                    :size="14"
                    class="absolute right-2 animate-spin text-blue-300"
                    role="status"
                    aria-label="Filtering the tree"
                    data-testid="sbom-search-busy"
                />
                <button
                    v-else-if="typed"
                    type="button"
                    class="absolute right-2 text-gray-400 hover:text-gray-200"
                    aria-label="Clear search"
                    @click="clearSearch"
                >
                    <X :size="14" />
                </button>
            </label>
            <p v-if="trimmedQuery" class="text-xs text-gray-400" role="status">
                {{ matchCount }} {{ matchCount === 1 ? 'match' : 'matches' }}
            </p>
            <div v-else class="flex items-center gap-1 text-xs text-gray-400" role="group" aria-label="Levels shown">
                <span class="mr-1">Show</span>
                <button
                    v-for="option in LEVEL_OPTIONS"
                    :key="String(option)"
                    type="button"
                    class="rounded px-2 py-1 transition-colors"
                    :class="levels === option ? 'bg-blue-600/60 text-white' : 'text-blue-300 hover:bg-white/5'"
                    :aria-pressed="levels === option"
                    @click="showLevels(option)"
                >{{ option === 'all' ? 'all levels' : `${option} level${option === 1 ? '' : 's'}` }}</button>
            </div>
        </div>

        <div class="min-h-0 flex-1 overflow-auto" :class="props.bare ? 'p-2' : 'p-4'">
            <p v-if="trimmedQuery && matchCount === 0" class="text-sm text-gray-400">No components match “{{ trimmedQuery }}”.</p>
            <ul v-else class="font-mono text-sm" role="tree" aria-label="Dependency hierarchy" :aria-busy="searching">
                <li
                    v-for="row in rows"
                    :key="row.node.ref"
                    role="treeitem"
                    :aria-level="row.level + 1"
                    :aria-expanded="row.childCount > 0 && !trimmedQuery ? !collapsed.has(row.node.ref) : undefined"
                    class="flex items-baseline gap-2 rounded py-0.5 pr-2"
                    :class="isMatch(row.node) ? 'bg-blue-900/40' : ''"
                    :style="{ paddingLeft: `${row.level * 1.25}rem` }"
                    :data-testid="`sbom-row-${row.node.ref}`"
                >
                    <button
                        v-if="row.childCount > 0 && !trimmedQuery"
                        type="button"
                        class="inline-flex w-4 shrink-0 items-center justify-center text-gray-400 hover:text-gray-200"
                        :aria-label="collapsed.has(row.node.ref) ? `Expand ${row.node.name}` : `Collapse ${row.node.name}`"
                        @click="toggle(row.node.ref)"
                    >
                        <ChevronRight v-if="collapsed.has(row.node.ref)" :size="14" />
                        <ChevronDown v-else :size="14" />
                    </button>
                    <span v-else class="inline-block w-4 shrink-0" aria-hidden="true" />
                    <span class="text-gray-100">{{ row.node.name || row.node.ref }}</span>
                    <span v-if="row.node.version" class="text-gray-400">{{ row.node.version }}</span>
                    <span v-if="row.node.purl" class="text-xs text-gray-500" :class="props.bare ? 'whitespace-nowrap' : 'truncate'" :title="row.node.purl">{{ row.node.purl }}</span>
                    <span v-if="row.childCount > 0" class="text-xs text-gray-500">{{ row.childCount }} direct</span>
                    <span
                        v-if="row.extraParents > 0"
                        class="rounded bg-gray-700/60 px-1.5 text-xs text-amber-300"
                        :title="`Also a dependency of ${row.extraParents} other component(s)`"
                    >+{{ row.extraParents }} parent{{ row.extraParents === 1 ? '' : 's' }}</span>
                    <span
                        v-if="row.node.findings && row.node.findings.total > 0"
                        class="rounded px-1.5 text-xs"
                        :class="row.node.findings.unassessed > 0 ? 'bg-amber-900/60 text-amber-200' : 'bg-emerald-900/60 text-emerald-200'"
                        :title="`${row.node.findings.unassessed} of ${row.node.findings.total} findings have no analysis yet`"
                        :data-testid="`sbom-findings-${row.node.ref}`"
                    >{{ row.node.findings.total }} finding{{ row.node.findings.total === 1 ? '' : 's' }}{{ row.node.findings.unassessed > 0 ? ` · ${row.node.findings.unassessed} unassessed` : ' · assessed' }}</span>
                </li>
            </ul>

            <div v-if="unreached.length > 0" class="mt-4 rounded-lg border border-white/10 bg-gray-950/50 p-3">
                <h3 class="mb-2 text-sm font-semibold text-gray-200">
                    Not reachable from the project root ({{ unreached.length }})
                </h3>
                <ul class="font-mono text-sm text-gray-400">
                    <li v-for="node in unreached" :key="node.ref" class="py-0.5">
                        {{ node.name || node.ref }}<span v-if="node.version"> {{ node.version }}</span>
                    </li>
                </ul>
            </div>
        </div>
    </section>
</template>
