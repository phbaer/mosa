<script setup lang="ts">
import { computed } from 'vue'
import { Bug, ExternalLink, Network, Wrench } from '@lucide/vue'
import { markdownToPlainText, renderSafeMarkdown } from '../lib/safeMarkdown'

const props = defineProps<{
    vulnId: string
    title?: string | null
    description?: string | null
    cwes?: Array<{ id: number, name?: string | null }> | null
    recommendation?: string | null
    cvssVector?: string | null
    /** Affected components in scope, with their versions. */
    components: Array<{ name: string, versions: string[] }>
    /** Project versions the components in scope are found in. */
    projectVersions: string[]
    links: Array<{ label: string, url: string }>
}>()

const MAX_COMPONENTS = 3
const shownTitle = computed(() => props.title && props.title !== props.vulnId ? props.title : '')
const renderedDescription = computed(() => renderSafeMarkdown(props.description || 'No description available.'))
const recommendation = computed(() => markdownToPlainText(props.recommendation || '').replace(/\n/g, ' '))

const componentSummary = computed(() => props.components
    .slice(0, MAX_COMPONENTS)
    .map(component => component.versions.length
        ? `${component.name} ${component.versions.join(', ')}`
        : component.name))
const hiddenComponents = computed(() => Math.max(0, props.components.length - MAX_COMPONENTS))

const METRICS: Record<string, Record<string, string>> = {
    AV: { N: 'network', A: 'adjacent network', L: 'local', P: 'physical access' },
    AC: { L: 'low complexity', M: 'medium complexity', H: 'high complexity' },
    AT: { P: 'attack requirements present' },
    PR: { N: 'no privileges', L: 'low privileges', H: 'high privileges' },
    Au: { N: 'no authentication', S: 'single authentication', M: 'multiple authentication' },
}
const USER_INTERACTION: Record<string, Record<string, string>> = {
    '3': { N: 'no user interaction', R: 'user interaction' },
    '4': { N: 'no user interaction', P: 'passive user interaction', A: 'active user interaction' },
}

/** What an attacker needs, in words, from the advisory's CVSS base vector. */
const attackConditions = computed(() => {
    const vector = (props.cvssVector || '').trim()
    if (!vector) return ''
    const major = vector.match(/^CVSS:(\d)/)?.[1] || '2'
    const values = new Map<string, string>()
    for (const part of vector.split('/')) {
        const [key, value] = part.split(':')
        if (key && value && !values.has(key)) values.set(key, value)
    }
    const words: string[] = []
    for (const key of major === '2' ? ['AV', 'AC', 'Au'] : ['AV', 'AC', 'AT', 'PR']) {
        const word = METRICS[key]?.[values.get(key) || '']
        if (word) words.push(word)
    }
    const interaction = USER_INTERACTION[major]?.[values.get('UI') || '']
    if (interaction) words.push(interaction)
    return words.join(', ')
})

/** One CWE with its name; several by number, the names in the tooltip. */
const cweSummary = computed(() => {
    const cwes = props.cwes || []
    if (cwes.length === 1) return [`CWE-${cwes[0].id}`, cwes[0].name].filter(Boolean).join(' ')
    return cwes.map(cwe => `CWE-${cwe.id}`).join(', ')
})
const cweNames = computed(() => (props.cwes || [])
    .map(cwe => cwe.name ? `CWE-${cwe.id}: ${cwe.name}` : `CWE-${cwe.id}`)
    .join('\n'))
</script>

<template>
    <div data-testid="vuln-about" class="space-y-2">
        <p v-if="shownTitle" class="text-sm font-semibold text-gray-100" data-testid="vuln-about-title">{{ shownTitle }}</p>
        <div data-testid="vuln-description" class="text-sm text-gray-400 leading-relaxed">
            <div class="advisory-markdown" data-testid="vuln-about-description" v-html="renderedDescription"></div>
        </div>
        <dl data-testid="vuln-about-facts" class="flex flex-wrap gap-x-4 gap-y-1 text-xs leading-snug">
            <div v-if="components.length" class="flex min-w-0 gap-1" data-testid="vuln-about-affects">
                <dt class="shrink-0 text-gray-500">Affects</dt>
                <dd class="min-w-0 text-gray-300">
                    <span class="font-mono">{{ componentSummary.join(' · ') }}</span>
                    <template v-if="hiddenComponents"> +{{ hiddenComponents }} more</template>
                    <span v-if="projectVersions.length" class="text-gray-500">
                        in {{ projectVersions.length === 1 ? `version ${projectVersions[0]}` : `${projectVersions.length} versions` }}
                    </span>
                </dd>
            </div>
            <div v-if="attackConditions" class="flex min-w-0 gap-1" data-testid="vuln-about-attack" :title="cvssVector || undefined">
                <dt class="shrink-0 text-gray-500" title="CVSS attack conditions from the advisory base vector"><Network :size="12" aria-hidden="true" /><span class="sr-only">Attack</span></dt>
                <dd class="min-w-0 text-gray-300">{{ attackConditions }}</dd>
            </div>
            <div v-if="cweSummary" class="flex min-w-0 gap-1" data-testid="vuln-about-cwe" :title="cweNames || undefined">
                <dt class="shrink-0 text-gray-500" title="Advisory weakness identifiers"><Bug :size="12" aria-hidden="true" /><span class="sr-only">Weakness</span></dt>
                <dd class="min-w-0 text-gray-300" :aria-label="cweNames || undefined">{{ cweSummary }}</dd>
            </div>
            <div v-if="recommendation" class="flex min-w-0 basis-full gap-1" data-testid="vuln-about-fix">
                <dt class="shrink-0 text-gray-500" title="Advisory remediation recommendation"><Wrench :size="12" aria-hidden="true" /><span class="sr-only">Fix</span></dt>
                <dd class="min-w-0 text-gray-300">{{ recommendation }}</dd>
            </div>
            <div v-if="links.length" data-testid="vuln-about-references" class="flex min-w-0 items-center gap-1.5">
                <dt class="shrink-0 text-gray-500" title="External advisory references"><ExternalLink :size="12" aria-hidden="true" /><span class="sr-only">References</span></dt>
                <dd v-for="link in links" :key="link.url">
                    <a
                        :href="link.url"
                        target="_blank"
                        rel="noopener noreferrer"
                        class="inline-flex items-center gap-0.5 text-blue-300 hover:text-blue-200"
                    >
                        {{ link.label }}
                    </a>
                </dd>
            </div>
        </dl>
    </div>
</template>

<style scoped>
@reference "../style.css";
.advisory-markdown :deep(p) {
    @apply mb-3 last:mb-0;
}

.advisory-markdown :deep(ul) {
    @apply mb-3 ml-5 list-disc space-y-1;
}

.advisory-markdown :deep(ol) {
    @apply mb-3 ml-5 list-decimal space-y-1;
}

.advisory-markdown :deep(li) {
    @apply pl-1;
}

.advisory-markdown :deep(a) {
    @apply text-blue-300 underline decoration-blue-500/60 underline-offset-2 break-words;
}

.advisory-markdown :deep(code) {
    @apply rounded bg-gray-900 px-1.5 py-0.5 font-mono text-[0.95em] text-pink-300;
}

.advisory-markdown :deep(pre) {
    @apply mb-3 overflow-x-auto rounded-lg border border-gray-800 bg-gray-950 p-3 text-gray-200;
}

.advisory-markdown :deep(pre code) {
    @apply bg-transparent p-0 text-inherit;
}

.advisory-markdown :deep(blockquote) {
    @apply mb-3 border-l-2 border-gray-700 pl-4 italic text-gray-300;
}

.advisory-markdown :deep(strong) {
    @apply font-semibold text-gray-200;
}
</style>
