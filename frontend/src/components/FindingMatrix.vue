<script setup lang="ts">
import { computed, inject, onBeforeUnmount, reactive, ref, watch, type Ref } from 'vue'
import { normalizeLegacyTags, wildcardTeams } from '../lib/dependency-team-selection'
import { GitBranch, GitCompare, ListTree } from '@lucide/vue'
import { buildFindingMatrix, compareVariants, type MatrixVariant } from '../lib/findingMatrix'
import { recordsVersion } from '../lib/assessmentScopes'
import DependencyChainViewer from './DependencyChainViewer.vue'
import SbomHierarchyTree from './SbomHierarchyTree.vue'
import { getSbomHierarchy } from '../lib/api'
import { buildSbomTree, type SbomTree } from '../lib/sbom-hierarchy'

const props = defineProps<{
    instances: any[]
    /** Reviewers may take one variant over for every finding. */
    canApply?: boolean
}>()

const emit = defineEmits<{
    (e: 'apply-variant', details: string, state: string): void
}>()

const matrix = computed(() => buildFindingMatrix(props.instances))

// The team each component's findings belong to, as the findings carry it
// (resolved from the BOM), including the mapping's catch-all ``*``.
const teamMapping = inject<Ref<Record<string, string | string[]>>>('teamMapping', ref({}))
const rowTeams = (instances: any[]) => {
    const teams = new Map<string, string>()
    for (const instance of instances) {
        for (const team of normalizeLegacyTags(instance.tags, teamMapping.value || {})) {
            if (!teams.has(team.toLocaleLowerCase())) teams.set(team.toLocaleLowerCase(), team)
        }
    }
    const catchAll = wildcardTeams(teamMapping.value)
    return [...teams.values()].sort().map(team => ({ team, catchAll: catchAll.has(team.toLocaleLowerCase()) }))
}
const comparison = computed(() => compareVariants(matrix.value.variants))
const differingRows = computed(() => comparison.value.filter(row => row.differs))
const hasDifferences = computed(() => matrix.value.variants.length > 1)

// One dropdown at a time: the chains or the hierarchy of a version line, or
// the differences between the assessments. It renders at the body level,
// positioned from its trigger, so no scroll container clips it.
type BubbleKind = 'chains' | 'hierarchy'
type RowLike = { key: string; name: string; instances: any[] }
type Dropdown =
    | { kind: BubbleKind; row: RowLike; version: string; anchor: DOMRect }
    // No anchor when the card opens the differences from its own button.
    | { kind: 'differences'; anchor: DOMRect | null }
const openDropdown = ref<Dropdown | null>(null)
const closeDropdown = () => { openDropdown.value = null }
const activeBubble = computed(() => (openDropdown.value?.kind === 'differences' ? null : openDropdown.value))
const showDifferences = computed(() => openDropdown.value?.kind === 'differences')
const isBubbleOpen = (kind: BubbleKind, row: RowLike, version: string) =>
    activeBubble.value?.kind === kind && activeBubble.value.row.key === row.key && activeBubble.value.version === version

type HierarchyLoad = { tree?: SbomTree; loading?: boolean; error?: string }
const hierarchies = reactive<Record<string, HierarchyLoad>>({})
// Loads one product version's SBOM hierarchy; the dropdown filters it to the
// component. A loaded tree is kept. A failed load is not: opening the
// dropdown again, or "Try again", asks once more.
const loadHierarchy = async (projectUuid: string) => {
    const known = hierarchies[projectUuid]
    if (!projectUuid || known?.tree || known?.loading) return
    hierarchies[projectUuid] = { loading: true }
    try {
        hierarchies[projectUuid] = { tree: buildSbomTree(await getSbomHierarchy(projectUuid)) }
    } catch {
        hierarchies[projectUuid] = { error: 'Could not load the SBOM hierarchy.' }
    }
}
const versionInstances = (row: RowLike, version: string) =>
    row.instances.filter(instance => String(instance.project_version || '(unknown)') === version)
// The versions the matcher compared (those of the package URLs) where they are
// not the version text of the SBOM, so both can be read.
const comparedVersions = (row: RowLike, version: string) => [...new Set(
    versionInstances(row, version)
        .filter(instance => instance.matched_version && instance.matched_version !== instance.component_version)
        .map(instance => instance.matched_version as string),
)]
const anchorOf = (event: Event) => (event.currentTarget as HTMLElement).getBoundingClientRect()
const toggleBubble = (kind: BubbleKind, row: RowLike, version: string, event: Event) => {
    if (isBubbleOpen(kind, row, version)) {
        closeDropdown()
        return
    }
    openDropdown.value = { kind, row, version, anchor: anchorOf(event) }
    if (kind === 'hierarchy') {
        for (const instance of versionInstances(row, version)) void loadHierarchy(instance.project_uuid)
    }
}
const toggleDifferences = (event: Event) => {
    if (showDifferences.value) closeDropdown()
    else openDropdown.value = { kind: 'differences', anchor: anchorOf(event) }
}
/** For the card's "Show differences" button, which is not a trigger of this component. */
const openDifferences = () => {
    if (!showDifferences.value) openDropdown.value = { kind: 'differences', anchor: null }
}
defineExpose({ openDifferences })

const dropdownStyle = computed(() => {
    const anchor = openDropdown.value?.anchor
    const position = anchor
        ? { top: `${anchor.bottom + 6}px`, right: `${Math.max(0, window.innerWidth - anchor.right)}px` }
        : { top: '6rem', right: '1.5rem' }
    return { ...position, backdropFilter: 'blur(12px)', WebkitBackdropFilter: 'blur(12px)' }
})

// Escape, an outside click, resizing, or scrolling the page close the
// dropdown, as with a menu.
const DROPDOWN_ROOT = '[data-bubble-root]'
const isInsideDropdown = (target: EventTarget | null) => target instanceof Element && !!target.closest(DROPDOWN_ROOT)
const onPointerDown = (event: Event) => {
    const target = event.target
    if (isInsideDropdown(target) || (target instanceof Element && target.closest('[data-bubble-trigger]'))) return
    closeDropdown()
}
// The dropdown takes the key: marking it handled keeps a host that also
// listens for Escape, such as the assessment workspace, from closing as well.
const onKeydown = (event: KeyboardEvent) => {
    if (event.key !== 'Escape') return
    event.preventDefault()
    closeDropdown()
}
// The dropdown's own content scrolls (a long tree, a wide table); only
// scrolling outside moves the trigger away from the dropdown.
const onScroll = (event: Event) => {
    if (!isInsideDropdown(event.target)) closeDropdown()
}
const stopListening = () => {
    document.removeEventListener('pointerdown', onPointerDown, true)
    document.removeEventListener('keydown', onKeydown, true)
    window.removeEventListener('resize', closeDropdown)
    window.removeEventListener('scroll', onScroll, true)
}
watch(() => openDropdown.value !== null, (open) => {
    if (!open) {
        stopListening()
        return
    }
    document.addEventListener('pointerdown', onPointerDown, true)
    document.addEventListener('keydown', onKeydown, true)
    window.addEventListener('resize', closeDropdown)
    window.addEventListener('scroll', onScroll, true)
})
onBeforeUnmount(stopListening)

const showAllFields = ref(false)
const comparisonRows = computed(() => (showAllFields.value ? comparison.value : differingRows.value))

const STATE_LABELS: Record<string, string> = {
    EXPLOITABLE: 'Exploitable',
    IN_TRIAGE: 'In triage',
    FALSE_POSITIVE: 'False positive',
    NOT_AFFECTED: 'Not affected',
    RESOLVED: 'Resolved',
    NOT_SET: 'Not set',
}
const stateLabel = (state: string) => STATE_LABELS[state] || state.replaceAll('_', ' ')
const stateClass = (state: string) => ({
    EXPLOITABLE: 'border-red-500/50 bg-red-500/15 text-red-200',
    IN_TRIAGE: 'border-amber-500/50 bg-amber-500/15 text-amber-200',
    FALSE_POSITIVE: 'border-teal-500/50 bg-teal-500/15 text-teal-200',
    NOT_AFFECTED: 'border-green-500/50 bg-green-500/15 text-green-200',
    RESOLVED: 'border-sky-500/50 bg-sky-500/15 text-sky-200',
}[state] || 'border-gray-600 bg-gray-800 text-gray-400')

const variantWhere = (variant: MatrixVariant) => {
    const versions = new Set(variant.instances.map(instance => String(instance.project_version || '(unknown)')))
    const components = new Set(variant.instances.map(instance => String(instance.component_name || '')))
    return `${components.size} component${components.size === 1 ? '' : 's'} · ${[...versions]
        .sort((left, right) => left.localeCompare(right, undefined, { numeric: true }))
        .join(', ')}`
}

const cellTitle = (rowName: string, version: string, cell: NonNullable<ReturnType<typeof cellOf>>) => [
    `${rowName}${cell.componentVersions.length ? `@${cell.componentVersions.join(', ')}` : ''} in ${version}`,
    stateLabel(cell.state),
    hasDifferences.value ? `Assessment ${cell.variantLabels.join(', ')}` : '',
    cell.isNew ? 'New finding' : '',
    cell.suppressed ? 'Suppressed' : '',
].filter(Boolean).join(' · ')

// Versions with a dedicated assessment (ADR 0033): a team block on one of
// their findings lists them.
const dedicatedVersions = computed(() => new Set(props.instances
    .filter(instance => recordsVersion(instance.analysis_details || instance.analysisDetails || '', {
        key: String(instance.project_uuid || ''),
        label: instance.project_version,
    }))
    .map(instance => String(instance.project_version || '(unknown)'))))

const cellOf = (row: (typeof matrix.value.rows)[number], version: string) => row.cells[version]

// Components list their product versions as subsections; a long list folds after this many.
const VERSIONS_SHOWN = 8
const expandedVersions = ref(new Set<string>())
const toggleVersions = (key: string) => {
    const next = new Set(expandedVersions.value)
    if (next.has(key)) next.delete(key)
    else next.add(key)
    expandedVersions.value = next
}
const visibleVersions = (row: (typeof matrix.value.rows)[number]) =>
    expandedVersions.value.has(row.key) ? matrix.value.versions : matrix.value.versions.slice(0, VERSIONS_SHOWN)
</script>

<template>
    <div class="min-w-0 max-w-full space-y-4" data-testid="finding-matrix">
        <div class="space-y-2">
        <div class="flex flex-wrap items-center justify-between gap-2">
            <p class="text-xs text-gray-400" data-testid="finding-matrix-summary">
                {{ matrix.rows.length }} component{{ matrix.rows.length === 1 ? '' : 's' }} in {{ matrix.versions.length }} product version{{ matrix.versions.length === 1 ? '' : 's' }}
            </p>
                <button
                    v-if="hasDifferences"
                    type="button"
                    data-testid="finding-differences-toggle"
                    data-bubble-trigger
                    class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] transition-colors"
                    :class="showDifferences ? 'bg-gray-700/70 text-gray-100' : 'text-gray-400 hover:text-gray-100'"
                    :aria-expanded="showDifferences ? 'true' : 'false'"
                    :aria-label="showDifferences ? 'Hide differences' : 'Show differences'"
                    :title="showDifferences ? 'Hide differences' : 'Show differences'"
                    @click="toggleDifferences($event)"
                >
                    <GitCompare :size="12" /> differences
                </button>
        </div>

        <ul class="divide-y divide-gray-800 border-y border-gray-800" data-testid="finding-matrix-components">
            <li v-for="row in matrix.rows" :key="row.key" class="min-w-0 py-3" data-testid="finding-matrix-row">
                <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <span class="inline-flex min-w-0 h-5 items-center break-all font-mono text-sm font-semibold leading-none text-gray-100" data-testid="finding-matrix-row-name">{{ row.name }}<span v-if="row.version" class="font-normal text-gray-500">@{{ row.version }}</span></span>
                    <span class="inline-flex h-5 flex-wrap items-center gap-1">
                        <span
                            v-for="entry in rowTeams(row.instances)"
                            :key="entry.team"
                            data-testid="finding-matrix-team"
                            :data-catch-all="entry.catchAll ? 'true' : undefined"
                            class="inline-flex h-5 max-w-48 items-center whitespace-nowrap rounded border px-1.5 text-[10px] font-semibold leading-none"
                            :class="entry.catchAll
                                ? 'border-amber-700/50 bg-amber-950/30 text-amber-200'
                                : 'border-blue-800/40 bg-blue-950/20 text-blue-300'"
                            :title="entry.catchAll
                                ? `No team mapping matches this component or its dependency chain; the catch-all '*' assigns ${entry.team}.`
                                : `Team ${entry.team}`"
                        >{{ entry.team }}<template v-if="entry.catchAll"> · catch-all</template></span>
                    </span>
                </div>

                <ul class="mt-2 space-y-1 pl-5" data-testid="finding-matrix-versions">
                    <li v-for="version in visibleVersions(row)" :key="version" class="relative min-w-0 text-xs">
                    <div class="grid min-w-0 grid-cols-[minmax(0,8rem)_minmax(0,1fr)_auto] items-center justify-items-start gap-3">
                        <span class="min-w-0 truncate font-mono text-gray-300" data-testid="context-project-version" :title="version">
                            {{ version }}
                        </span>
                        <span class="flex min-w-0 flex-wrap items-center justify-start gap-2 justify-self-start">
                            <template v-if="cellOf(row, version)">
                                <span
                                    data-testid="finding-matrix-cell"
                                    :data-differs="cellOf(row, version)!.differs ? 'true' : 'false'"
                                    class="inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 text-micro font-semibold"
                                    :class="[
                                        stateClass(cellOf(row, version)!.state),
                                        cellOf(row, version)!.differs ? 'border-2' : '',
                                    ]"
                                    :title="cellTitle(row.name, version, cellOf(row, version)!)"
                                >
                                    {{ stateLabel(cellOf(row, version)!.state) }}
                                    <span v-if="!row.version && cellOf(row, version)!.componentVersions.length" class="font-mono font-normal opacity-70">
                                        {{ cellOf(row, version)!.componentVersions.join(', ') }}
                                    </span>
                                    <span v-if="hasDifferences" class="rounded bg-gray-950/30 px-1 font-mono">{{ cellOf(row, version)!.variantLabels.join('') }}</span>
                                    <span v-if="cellOf(row, version)!.isNew" class="rounded bg-emerald-500/20 px-1 text-emerald-200">new</span>
                                    <span v-if="cellOf(row, version)!.suppressed" class="rounded bg-gray-500/30 px-1 text-gray-200">suppressed</span>
                                </span>
                                <span
                                    v-if="dedicatedVersions.has(version)"
                                    data-testid="matrix-version-scope"
                                    class="text-micro font-semibold text-sky-300"
                                    title="This version has a dedicated assessment"
                                >dedicated</span>
                                <span
                                    v-if="comparedVersions(row, version).length"
                                    data-testid="matrix-compared-version"
                                    class="font-mono text-micro text-gray-400"
                                    title="The SBOM writes the version differently. The matcher compared the version of the package URL."
                                >compared as {{ comparedVersions(row, version).join(', ') }}</span>
                            </template>
                            <span v-else class="text-gray-600" title="No finding reported for this component in this product version; affectedness is unknown">not reported</span>
                        </span>
                        <div v-if="versionInstances(row, version).length" class="flex shrink-0 items-center justify-end gap-1">
                        <button
                            type="button"
                            data-bubble-trigger
                            class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] transition-colors"
                            :class="isBubbleOpen('chains', row, version) ? 'bg-gray-700/70 text-gray-100' : 'text-gray-400 hover:text-gray-100'"
                            :aria-expanded="isBubbleOpen('chains', row, version) ? 'true' : 'false'"
                            :title="`Show how ${row.name} enters ${version}`"
                            data-testid="finding-matrix-chain-toggle"
                            @click="toggleBubble('chains', row, version, $event)"
                        ><GitBranch :size="12" /> chains</button>
                        <button
                            type="button"
                            data-bubble-trigger
                            class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] transition-colors"
                            :class="isBubbleOpen('hierarchy', row, version) ? 'bg-gray-700/70 text-gray-100' : 'text-gray-400 hover:text-gray-100'"
                            :aria-expanded="isBubbleOpen('hierarchy', row, version) ? 'true' : 'false'"
                            :title="`Show ${row.name} in the SBOM hierarchy of ${version}`"
                            data-testid="finding-matrix-hierarchy-toggle"
                            @click="toggleBubble('hierarchy', row, version, $event)"
                        ><ListTree :size="12" /> hierarchy</button>
                        </div>
                    </div>
                    </li>
                </ul>
                <button
                    v-if="matrix.versions.length > VERSIONS_SHOWN"
                    type="button"
                    class="ml-5 mt-1 text-[11px] text-blue-300 underline decoration-dotted underline-offset-2 hover:text-blue-100"
                    @click="toggleVersions(row.key)"
                >
                    {{ expandedVersions.has(row.key) ? 'Show fewer versions' : `Show all ${matrix.versions.length} versions` }}
                </button>
            </li>
            <li v-if="matrix.rows.length === 0" class="py-3 text-xs text-gray-500">No finding in the current scope.</li>
        </ul>
        </div>

        <!-- z-[66]: one above the assessment workspace (z-[65]), which shows this card full screen. -->
        <Teleport to="body">
        <div
            v-if="hasDifferences && showDifferences"
            data-bubble-root
            data-testid="finding-differences"
            class="fixed z-[66] max-h-[70vh] w-max max-w-[min(64rem,95vw)] overflow-auto rounded-md border border-gray-700/80 bg-gray-900/60 p-2 shadow-xl"
            :style="dropdownStyle"
        >
            <div class="flex flex-wrap items-center justify-between gap-2 border-b border-gray-800 px-3 py-2">
                <h5 class="text-xs font-bold uppercase tracking-wider text-indigo-200">What differs</h5>
                <label class="flex items-center gap-1.5 text-xs text-gray-400">
                    <input v-model="showAllFields" type="checkbox" class="h-3.5 w-3.5 rounded" data-testid="finding-differences-all-fields" />
                    Show equal fields too
                </label>
            </div>
            <div class="overflow-x-auto">
                <table class="w-full border-collapse text-left text-xs">
                    <thead>
                        <tr class="align-top">
                            <th scope="col" class="w-48 px-3 py-2 text-micro font-bold uppercase tracking-wider text-gray-500">Field</th>
                            <th
                                v-for="variant in matrix.variants"
                                :key="variant.label"
                                scope="col"
                                class="px-3 py-2 font-normal"
                                data-testid="finding-variant"
                            >
                                <div class="flex flex-wrap items-center gap-2">
                                    <span class="rounded bg-indigo-500/25 px-1.5 py-0.5 font-mono font-bold text-indigo-100">{{ variant.label }}</span>
                                    <span class="font-semibold text-gray-200">
                                        {{ variant.instances.length }} finding{{ variant.instances.length === 1 ? '' : 's' }}
                                    </span>
                                    <button
                                        v-if="canApply"
                                        type="button"
                                        data-testid="finding-variant-apply"
                                        class="inline-flex h-7 items-center rounded border border-gray-600 bg-gray-800 px-2 text-xs font-bold text-gray-300 transition-colors hover:bg-gray-700 hover:text-gray-100"
                                        title="Put this version into the Global assessment form. It applies to every finding once you save."
                                        @click="emit('apply-variant', variant.details, variant.state)"
                                    >
                                        Use for all findings
                                    </button>
                                </div>
                                <div class="mt-1 text-xs text-gray-500">{{ variantWhere(variant) }}</div>
                            </th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr
                            v-for="row in comparisonRows"
                            :key="row.key"
                            class="border-t border-gray-800 align-top"
                            data-testid="finding-difference-row"
                            :data-differs="row.differs ? 'true' : 'false'"
                        >
                            <th scope="row" class="px-3 py-2 font-semibold" :class="row.differs ? 'text-indigo-200' : 'text-gray-500'">
                                {{ row.label }}
                            </th>
                            <td
                                v-for="(value, index) in row.values"
                                :key="index"
                                class="whitespace-pre-wrap break-words px-3 py-2"
                                :class="row.differs ? 'bg-[var(--mosa-highlight-bg)] text-gray-100' : 'text-gray-400'"
                            >
                                <template v-if="value">{{ value }}</template>
                                <span v-else class="text-gray-600">(none)</span>
                            </td>
                        </tr>
                        <tr v-if="differingRows.length === 0 && !showAllFields">
                            <td :colspan="matrix.variants.length + 1" class="px-3 py-3 text-gray-400" data-testid="finding-differences-none">
                                The assessments differ only in parts that are not shown as fields here. To make the findings agree, use Clean up… in the More menu.
                            </td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </div>
        </Teleport>
        <Teleport to="body">
            <div
                v-if="activeBubble"
                data-bubble-root
                role="dialog"
                :aria-label="activeBubble.kind === 'chains' ? `Dependency chains of ${activeBubble.row.name} in ${activeBubble.version}` : `SBOM hierarchy of ${activeBubble.row.name} in ${activeBubble.version}`"
                class="fixed z-[66] max-h-[70vh] w-max max-w-[min(80rem,95vw)] overflow-auto rounded-md border border-gray-700/80 bg-gray-900/60 p-2 text-left shadow-xl"
                :style="dropdownStyle"
                :data-testid="activeBubble.kind === 'chains' ? 'finding-matrix-chains' : 'finding-matrix-hierarchy'"
            >
                <div class="mb-1 flex items-center justify-between gap-4 text-[11px] text-gray-400">
                    <span class="font-mono">{{ activeBubble.row.name }} in {{ activeBubble.version }}</span>
                    <button type="button" class="px-1 text-gray-400 hover:text-gray-100" aria-label="Close" @click="closeDropdown">×</button>
                </div>
                <div v-if="activeBubble.kind === 'chains'" class="space-y-3">
                    <DependencyChainViewer
                        v-for="instance in versionInstances(activeBubble.row, activeBubble.version)"
                        :key="`${instance.project_uuid}|${instance.component_uuid}`"
                        :project-uuid="instance.project_uuid"
                        :component-uuid="instance.component_uuid"
                        :project-name="instance.project_name || ''"
                        :paths="instance.dependency_chains"
                        :truncated="instance.dependency_chains_truncated"
                        bare
                    />
                </div>
                <div v-else class="space-y-4">
                    <template v-for="instance in versionInstances(activeBubble.row, activeBubble.version)" :key="`${instance.project_uuid}|${instance.component_uuid}`">
                        <p v-if="hierarchies[instance.project_uuid]?.error" class="text-xs text-red-300" role="alert">
                            {{ hierarchies[instance.project_uuid]!.error }}
                            <button
                                type="button"
                                class="ml-2 font-semibold underline underline-offset-2 hover:text-red-100"
                                data-testid="finding-matrix-hierarchy-retry"
                                @click="loadHierarchy(instance.project_uuid)"
                            >Try again</button>
                        </p>
                        <p v-else-if="!hierarchies[instance.project_uuid]?.tree" class="text-xs text-gray-400">Loading the hierarchy…</p>
                        <SbomHierarchyTree
                            v-else
                            :tree="hierarchies[instance.project_uuid]!.tree!"
                            :initial-query="instance.component_name"
                            bare
                        />
                    </template>
                </div>
            </div>
        </Teleport>
    </div>
</template>
