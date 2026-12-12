<script setup lang="ts">
import { useAssessmentIdentity } from '../lib/assessmentIdentity'

import type { AssessmentReopening } from '../types'

withDefaults(defineProps<{
    reasons: AssessmentReopening[]
    pending?: boolean
    awaitingLabel?: string
    loading?: boolean
    historyAvailable?: boolean
}>(), { pending: false, awaitingLabel: 'Awaiting approval', loading: false, historyAvailable: true })
defineEmits<{ reload: [] }>()

const displayIdentity = useAssessmentIdentity()

const changeLabel = (entry: AssessmentReopening) => {
    const owner = entry.team.toLowerCase() === 'general' ? 'Global' : entry.team
    const added = entry.reason.match(/^New team assessment: (.+)\.$/)
    if (added) return `A team assessment was added for ${added[1]}.`
    if (entry.reason === 'Assessment changed: team assessment added.') return 'A team assessment was added.'
    const changed = entry.reason.match(/^Assessment changed: (.+)\.$/)
    if (changed) {
        const fields = changed[1]!.split(', ')
        const last = fields.pop()
        const subject = fields.length ? `${fields.join(', ')} and ${last}` : last
        return owner === 'Global' ? `The Global ${subject} changed.` : `The ${subject} for ${owner} changed.`
    }
    return `${owner} · ${entry.reason}`
}
</script>

<template>
    <aside v-if="reasons.length || pending" class="text-sm text-gray-200" aria-label="Assessment review summary" data-testid="assessment-reopening">
        <p class="font-bold">{{ reasons.length ? 'Reopened after approval' : awaitingLabel }}</p>
        <ul v-if="reasons.length" class="mt-1 space-y-2" data-testid="review-reopening-cause">
            <li v-for="(entry, index) in reasons" :key="index">
                <p class="break-words text-sm">{{ changeLabel(entry) }}</p>
                <p class="text-gray-400">
                    <template v-if="entry.author">Changed by {{ entry.author }} · </template>
                    <time :datetime="entry.created_at">{{ new Date(entry.created_at).toLocaleString() }}</time>
                    <template v-if="entry.reviewer"> · Previous approver: {{ displayIdentity(entry.reviewer) }}</template>
                </p>
            </li>
        </ul>
        <p v-else-if="loading" class="mt-1 text-gray-400">Loading review history…</p>
        <p v-else-if="pending && !historyAvailable" class="mt-1 text-gray-400" data-testid="assessment-review-context">
            Review history unavailable. <button type="button" class="text-cyan-300 underline" @click="$emit('reload')">Reload details</button>
        </p>

        <slot />

        <p v-if="!reasons.length && pending && historyAvailable && !loading" class="mt-1 text-gray-400" data-testid="assessment-review-context">No reopening reason is recorded for this submission.</p>
    </aside>
</template>
