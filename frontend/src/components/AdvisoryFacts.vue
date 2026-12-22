<script setup lang="ts">
// What the advisory feeds say about a vulnerability beyond its summary: every
// description with its feed, each severity statement, the sources, and the
// reference data (CPEs, products, mitigations). Each part is shown only when its data exists.
// A wide card puts the reading material (descriptions, severities) in a main
// column and the reference data in a sidebar on the right; a narrow card
// stacks them in one column.
import { computed, ref } from 'vue'
import SourceBadge from './SourceBadge.vue'
import { renderSafeMarkdown, safeLinkUrl } from '../lib/safeMarkdown'
import type { GroupedVuln } from '../types'

// `references` are the card's own links (NVD, MITRE, GitHub); they are listed with the feed links.
type Reference = { label: string; url: string }
const props = withDefaults(defineProps<{ group: GroupedVuln; references?: Reference[] }>(), { references: () => [] })

const CPE_SHOWN = 20
const DEPENDENCY_TRACK = 'Dependency-Track'
// GitHub, OSV and Snyk advisories write their details in Markdown
// (Dependency-Track calls GitHub's "GITHUB"). Every other feed sends plain
// text, where "<", "_" and "*" are ordinary characters and must not be read
// as formatting.
const MARKDOWN_SOURCES = new Set(['OSV', 'GHSA', 'GITHUB', 'SNYK'])
const isMarkdownSource = (source: string) => MARKDOWN_SOURCES.has(source.toUpperCase())

type Description = { source: string; text: string; markdown: boolean }
// A Dependency-Track group's description has no feed behind it: it is listed
// under Dependency-Track, in the format of the source the record came from.
const descriptionEntries = computed<Description[]>(() => {
    const feedDescriptions = props.group.descriptions ?? []
    if (feedDescriptions.length) {
        return feedDescriptions.map(entry => ({ ...entry, markdown: isMarkdownSource(entry.source) }))
    }
    if (!props.group.description) return []
    return [{
        source: DEPENDENCY_TRACK,
        text: props.group.description,
        markdown: (props.group.advisory_sources ?? []).some(isMarkdownSource),
    }]
})
// One tab per description. A feed that states two descriptions gets numbered
// tabs, so the labels differ.
const descriptionTabs = computed(() => {
    const perSource = new Map<string, number>()
    for (const entry of descriptionEntries.value) perSource.set(entry.source, (perSource.get(entry.source) ?? 0) + 1)
    const seen = new Map<string, number>()
    return descriptionEntries.value.map((entry, index) => {
        const position = (seen.get(entry.source) ?? 0) + 1
        seen.set(entry.source, position)
        return { ...entry, key: `${entry.source}|${index}`, number: perSource.get(entry.source)! > 1 ? position : null }
    })
})
// Descriptions can be long, so only the selected one is shown.
const activeDescription = ref(0)
const selectedDescriptionIndex = computed(() => Math.min(activeDescription.value, Math.max(descriptionTabs.value.length - 1, 0)))
const selectedDescription = computed(() => descriptionTabs.value[selectedDescriptionIndex.value])
const selectedDescriptionHtml = computed(() => (
    selectedDescription.value?.markdown ? renderSafeMarkdown(selectedDescription.value.text) : ''
))
// The bottom block holds two tabs: severity by source and affected CPEs; the first one with data is shown.
type BottomTab = 'severity' | 'cpes'
const bottomTab = ref<BottomTab>('severity')
const bottomTabs = computed(() => [
    ...(severityRows.value.length ? [{ id: 'severity' as BottomTab, label: 'Severity by source' }] : []),
    ...(cpes.value.length ? [{ id: 'cpes' as BottomTab, label: 'Affected CPEs' }] : []),
])
const selectedBottomTab = computed<BottomTab>(() => bottomTabs.value.some(tab => tab.id === bottomTab.value)
    ? bottomTab.value
    : (bottomTabs.value[0]?.id ?? 'severity'))
// Statements that agree on version, vector, score and rating are one row; the row lists every source that states it.
// A statement of a shared record (one that covers several CVEs) may rate another CVE, so it never joins a row of the
// vulnerability's own statements.
type SeverityRow = { version?: string | null; vector?: string | null; score?: number | null; severity?: string | null; sources: string[]; primary: boolean; shared: boolean }
const severityRows = computed<SeverityRow[]>(() => {
    const rows = new Map<string, SeverityRow>()
    for (const entry of props.group.severities ?? []) {
        const shared = entry.shared === true
        const key = [entry.version, entry.vector, entry.score, entry.severity, shared].map(v => v ?? '').join('|')
        const row = rows.get(key) ?? { version: entry.version, vector: entry.vector, score: entry.score, severity: entry.severity, sources: [], primary: false, shared }
        if (!row.sources.includes(entry.source)) row.sources.push(entry.source)
        row.primary = row.primary || Boolean(entry.primary)
        rows.set(key, row)
    }
    return [...rows.values()]
})
const sources = computed(() => props.group.advisory_sources ?? [])
const sharedWith = computed(() => props.group.sharedWith ?? [])
const links = computed(() => props.group.links ?? [])
const cpes = computed(() => props.group.cpes ?? [])
const shownCpes = computed(() => cpes.value.slice(0, CPE_SHOWN))
const mitigations = computed(() => props.group.mitigations ?? [])
const products = computed(() => props.group.products ?? [])
// A URL shortened to its host, last path segment and query; the full address
// stays in the tooltip. The query stays because it often names the page, as in
// "show_bug.cgi?id=111".
const shortUrl = (url: string) => {
    try {
        const parsed = new URL(url)
        const tail = parsed.pathname.split('/').filter(Boolean).pop()
        return `${parsed.hostname.replace(/^www\./, '')}${tail ? ` / … / ${tail}` : ''}${parsed.search}`
    } catch {
        return url
    }
}
// The same page can be written with another scheme, a www. host or a trailing
// slash. Another query is another page.
const urlKey = (url: string) => {
    try {
        const parsed = new URL(url)
        const page = `${parsed.hostname.replace(/^www\./, '')}${parsed.pathname.replace(/\/+$/, '')}`.toLowerCase()
        return `${page}${parsed.search}`
    } catch {
        return url
    }
}
// Addresses come from the feeds. `href` is set only for a plain http(s)
// address; anything else is shown as text and never linked.
const pageLinks = computed(() => props.references.flatMap((reference) => {
    const href = safeLinkUrl(reference.url)
    return href ? [{ label: reference.label, url: reference.url, href }] : []
}))
// The advisory pages (NVD, MITRE, ...) are buttons above the sidebar, so they are not repeated in the list.
const referenceItems = computed(() => {
    const pageKeys = new Set(props.references.map(reference => urlKey(reference.url)))
    const byKey = new Map<string, { label: string; url: string; href: string | null; sources: string[] }>()
    for (const link of links.value) {
        const key = urlKey(link.url)
        if (pageKeys.has(key)) continue
        const item = byKey.get(key) ?? { label: shortUrl(link.url), url: link.url, href: safeLinkUrl(link.url), sources: [] }
        if (link.source && !item.sources.includes(link.source)) item.sources.push(link.source)
        byKey.set(key, item)
    }
    return [...byKey.values()]
})

// The same mitigation from several feeds is one entry, listing every source that states it.
const mitigationItems = computed(() => {
    const byKey = new Map<string, { key: string; text?: string | null; url?: string | null; href: string | null; sources: string[] }>()
    for (const entry of mitigations.value) {
        const key = JSON.stringify([entry.kind, entry.text ?? null, entry.url ?? null])
        const item = byKey.get(key) ?? { key, text: entry.text, url: entry.url, href: safeLinkUrl(entry.url), sources: [] }
        if (entry.source && !item.sources.includes(entry.source)) item.sources.push(entry.source)
        byKey.set(key, item)
    }
    return [...byKey.values()]
})
const ssvc = computed(() => props.group.ssvc_advisories ?? [])
// CISA Vulnrichment's Exploitation point (A, P, N) and KEV's listing (A), in words.
const SSVC_LABELS: Record<string, Record<string, string>> = {
    'CISA Vulnrichment': { A: 'active exploitation', P: 'proof of concept', N: 'none' },
    'CISA KEV': { A: 'known exploited' },
}
const ssvcLabel = (entry: { source: string; value: string }) => SSVC_LABELS[entry.source]?.[entry.value] ?? entry.value

const headingClass = 'text-sm font-bold uppercase tracking-wider text-gray-400'
</script>

<template>
    <!-- Narrow: one column, and this element scrolls. From @2xl (the width of the card,
         not of the window): two columns that fit the height, each cell scrolling on its own. -->
    <div class="@container min-h-0 flex-1 overflow-y-auto" data-testid="advisory-facts">
    <div class="grid gap-y-6 @2xl:h-full @2xl:grid-cols-[minmax(0,1fr)_minmax(13rem,16rem)] @2xl:grid-rows-[minmax(0,1fr)_auto] @2xl:gap-x-10" data-testid="advisory-grid">
        <section v-if="descriptionTabs.length" class="flex min-w-0 flex-col gap-2 @2xl:col-start-1 @2xl:row-start-1 @2xl:min-h-0" data-testid="advisory-descriptions">
            <div role="tablist" aria-label="Descriptions by source" class="flex flex-wrap gap-x-1 border-b border-gray-700">
                <button
                    v-for="(entry, index) in descriptionTabs"
                    :key="entry.key"
                    type="button"
                    role="tab"
                    :aria-selected="index === selectedDescriptionIndex"
                    :tabindex="index === selectedDescriptionIndex ? 0 : -1"
                    class="-mb-px inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-semibold uppercase tracking-wide transition-colors"
                    :class="index === selectedDescriptionIndex ? 'border-cyan-400 text-cyan-100' : 'border-transparent text-gray-500 hover:border-gray-600 hover:text-gray-200'"
                    data-testid="advisory-description-tab"
                    @click="activeDescription = index"
                >
                    <SourceBadge :feed="entry.source" />
                    <span v-if="entry.number">{{ entry.number }}</span>
                </button>
            </div>
            <div
                v-if="selectedDescription"
                :key="selectedDescription.key"
                role="tabpanel"
                class="pt-3 text-sm text-gray-200 break-words @2xl:min-h-0 @2xl:flex-1 @2xl:overflow-y-auto"
                data-testid="advisory-description"
            >
                <div v-if="selectedDescription.markdown" class="advisory-markdown" data-testid="advisory-description-text" v-html="selectedDescriptionHtml"></div>
                <p v-else class="whitespace-pre-line" data-testid="advisory-description-text">{{ selectedDescription.text }}</p>
            </div>
        </section>
        <p v-else class="text-sm text-gray-400 @2xl:col-start-1 @2xl:row-start-1" data-testid="advisory-description-empty">No description available.</p>

        <div class="flex min-w-0 flex-col gap-5 @2xl:col-start-2 @2xl:row-span-2 @2xl:row-start-1 @2xl:min-h-0 @2xl:overflow-y-auto" data-testid="advisory-sidebar">
            <div v-if="pageLinks.length" class="flex flex-wrap gap-2" data-testid="advisory-pages">
                <a
                    v-for="page in pageLinks"
                    :key="page.url"
                    :href="page.href"
                    :title="page.url"
                    target="_blank"
                    rel="noopener noreferrer"
                    class="inline-flex items-center rounded-md border border-gray-600 bg-gray-800/60 px-3 py-1.5 text-xs font-semibold text-gray-200 transition-colors hover:border-cyan-400 hover:text-cyan-100"
                >{{ page.label }}</a>
            </div>
            <section v-if="sharedWith.length" class="space-y-1" data-testid="advisory-shared-with">
                <h3 :class="headingClass">May be the same issue</h3>
                <p class="font-mono text-sm text-gray-100">{{ sharedWith.join(', ') }}</p>
                <p class="text-xs text-gray-400">An advisory record names {{ sharedWith.length === 1 ? 'this CVE' : 'these CVEs' }} together with this vulnerability. Review them together.</p>
            </section>
            <slot name="summary" />

            <section v-if="sources.length" class="space-y-2" data-testid="advisory-sources">
                <h3 :class="headingClass">Sources</h3>
                <p class="flex flex-wrap gap-1.5">
                    <SourceBadge v-for="source in sources" :key="source" :feed="source" />
                </p>
            </section>

            <section v-if="ssvc.length" class="space-y-2" data-testid="advisory-ssvc">
                <h3 :class="headingClass">SSVC exploitation</h3>
                <ul class="space-y-1 text-sm">
                    <!-- An entry does not name its CVE, so a group with two CVEs can list a source twice. -->
                    <li v-for="(entry, index) in ssvc" :key="`${entry.source}|${index}`" class="flex flex-wrap items-center gap-2" data-testid="advisory-ssvc-entry">
                        <SourceBadge :feed="entry.source" />
                        <span class="font-semibold text-gray-100">{{ ssvcLabel(entry) }}</span>
                        <span v-if="entry.assessed_at" class="text-xs text-gray-500">assessed {{ entry.assessed_at.slice(0, 10) }}</span>
                    </li>
                </ul>
            </section>

            <section v-if="referenceItems.length" class="space-y-2" data-testid="advisory-links">
                <h3 :class="headingClass">References</h3>
                <ul class="space-y-1 text-sm">
                    <li v-for="item in referenceItems" :key="item.url" class="flex min-w-0 items-center gap-2">
                        <a v-if="item.href" :href="item.href" :title="item.url" target="_blank" rel="noopener noreferrer" class="min-w-0 flex-1 truncate text-blue-300 underline decoration-dotted underline-offset-2 hover:text-blue-100">{{ item.label }}</a>
                        <span v-else class="min-w-0 flex-1 truncate text-gray-300" :title="item.url">{{ item.url }}</span>
                        <span class="flex shrink-0 flex-wrap justify-end gap-1.5">
                            <SourceBadge v-for="source in item.sources" :key="source" :feed="source" />
                        </span>
                    </li>
                </ul>
            </section>

            <section v-if="mitigationItems.length" class="space-y-2" data-testid="advisory-mitigations">
                <h3 :class="headingClass">Mitigations</h3>
                <ul class="space-y-2 text-sm text-gray-200">
                    <li v-for="item in mitigationItems" :key="item.key" class="space-y-1">
                        <div class="flex min-w-0 items-center gap-2">
                            <a
                                v-if="item.href"
                                :href="item.href"
                                :title="item.url ?? undefined"
                                target="_blank"
                                rel="noopener noreferrer"
                                class="min-w-0 flex-1 truncate text-xs text-blue-300 underline decoration-dotted underline-offset-2 hover:text-blue-100"
                            >{{ shortUrl(item.href) }}</a>
                            <span v-else-if="item.url" class="min-w-0 flex-1 truncate text-xs text-gray-300" :title="item.url">{{ item.url }}</span>
                            <span class="ml-auto flex shrink-0 flex-wrap justify-end gap-1.5">
                                <SourceBadge v-for="source in item.sources" :key="source" :feed="source" />
                            </span>
                        </div>
                        <p v-if="item.text" class="whitespace-pre-line">{{ item.text }}</p>
                    </li>
                </ul>
            </section>

            <section v-if="products.length" class="space-y-2" data-testid="advisory-products">
                <h3 :class="headingClass">Products</h3>
                <p class="text-sm text-gray-200">{{ products.join(', ') }}</p>
            </section>
        </div>

        <section v-if="bottomTabs.length" class="flex h-40 min-w-0 flex-col @2xl:col-start-1 @2xl:row-start-2 @2xl:self-end" data-testid="advisory-severities">
            <div role="tablist" aria-label="Severity and affected products" class="flex flex-wrap gap-x-1 border-b border-gray-700">
                <button
                    v-for="tab in bottomTabs"
                    :key="tab.id"
                    type="button"
                    role="tab"
                    :aria-selected="tab.id === selectedBottomTab ? 'true' : 'false'"
                    class="-mb-px inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-semibold uppercase tracking-wide transition-colors"
                    :class="tab.id === selectedBottomTab ? 'border-cyan-400 text-cyan-100' : 'border-transparent text-gray-500 hover:border-gray-600 hover:text-gray-200'"
                    :data-testid="tab.id === 'severity' ? 'advisory-severity-tab' : 'advisory-cpes-tab'"
                    @click="bottomTab = tab.id"
                >{{ tab.label }}</button>
            </div>
            <ul v-if="selectedBottomTab === 'severity'" class="mt-2 min-h-0 flex-1 overflow-y-auto text-sm">
                <li
                    v-for="(row, index) in severityRows"
                    :key="`${row.vector}|${row.score}|${row.severity}|${index}`"
                    class="flex flex-wrap items-center gap-x-3 gap-y-0.5 py-1"
                    data-testid="advisory-severity"
                >
                    <span class="flex flex-wrap gap-1.5">
                        <SourceBadge v-for="source in row.sources" :key="source" :feed="source" />
                    </span>
                    <span v-if="row.version" class="font-mono text-xs text-gray-400">CVSS {{ row.version }}</span>
                    <span v-if="row.severity" class="font-semibold text-gray-100">{{ row.severity }}</span>
                    <span v-if="row.score != null" class="font-mono text-gray-300">{{ row.score }}</span>
                    <code v-if="row.vector" class="break-all text-xs text-gray-400">{{ row.vector }}</code>
                    <span v-if="row.primary" class="rounded bg-indigo-500/20 px-1.5 text-xs text-indigo-200">primary</span>
                    <span
                        v-if="row.shared"
                        class="rounded bg-amber-500/20 px-1.5 text-xs text-amber-200"
                        title="This rating comes from an advisory record that covers several CVEs. It may belong to another one of them."
                        data-testid="advisory-severity-shared"
                    >shared record</span>
                </li>
            </ul>
            <div v-else class="mt-2 min-h-0 flex-1 overflow-y-auto" data-testid="advisory-cpes">
                <ul class="space-y-1 font-mono text-xs text-gray-300">
                    <li v-for="(cpe, index) in shownCpes" :key="`${cpe.criteria}|${cpe.range ?? ''}|${index}`" class="break-all">
                        {{ cpe.criteria }}<span v-if="cpe.range" class="text-gray-500"> · {{ cpe.range }}</span>
                    </li>
                </ul>
                <p v-if="cpes.length > CPE_SHOWN" class="mt-1 text-xs text-gray-500">and {{ cpes.length - CPE_SHOWN }} more</p>
            </div>
        </section>
    </div>
    </div>
</template>
