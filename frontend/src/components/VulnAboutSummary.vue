<script setup lang="ts">
// The advisory in three facts for the sidebar of the Advisory tab: what an
// attacker needs, the weakness, and the advised fix. The description and the
// reference links are shown beside it by AdvisoryFacts.
import { computed } from 'vue'
import { Wrench } from '@lucide/vue'
import { markdownToPlainText } from '../lib/safeMarkdown'

const props = defineProps<{
    cwes?: Array<{ id: number, name?: string | null }> | null
    recommendation?: string | null
    cvssVector?: string | null
}>()

const recommendation = computed(() => markdownToPlainText(props.recommendation || '').replace(/\n/g, ' '))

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
        <dl data-testid="vuln-about-facts" class="flex flex-wrap gap-x-4 gap-y-5 text-xs leading-snug">
            <div v-if="attackConditions" class="flex min-w-0 basis-full flex-col gap-2" data-testid="vuln-about-attack" :title="cvssVector || undefined">
                <dt class="text-sm font-bold uppercase tracking-wider text-gray-400" title="CVSS attack conditions from the advisory base vector">Attack</dt>
                <dd class="min-w-0 text-gray-300">{{ attackConditions }}</dd>
            </div>
            <div v-if="cweSummary" class="flex min-w-0 basis-full flex-col gap-2" data-testid="vuln-about-cwe" :title="cweNames || undefined">
                <dt class="text-sm font-bold uppercase tracking-wider text-gray-400" title="Advisory weakness identifiers">Weakness</dt>
                <dd class="min-w-0 text-gray-300" :aria-label="cweNames || undefined">{{ cweSummary }}</dd>
            </div>
            <div v-if="recommendation" class="flex min-w-0 basis-full gap-1" data-testid="vuln-about-fix">
                <dt class="shrink-0 text-gray-500" title="Advisory remediation recommendation"><Wrench :size="12" aria-hidden="true" /><span class="sr-only">Fix</span></dt>
                <dd class="min-w-0 text-gray-300">{{ recommendation }}</dd>
            </div>
        </dl>
    </div>
</template>
