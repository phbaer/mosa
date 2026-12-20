<script setup lang="ts">
import TicketTags from './TicketTags.vue'
import type { SavedDecisionRow } from '../lib/savedDecisionRows'
import { stateLabel } from '../lib/teamOverview'

defineProps<{ rows: SavedDecisionRow[] }>()
</script>

<template>
    <dl class="decisions divide-y divide-gray-700/60" data-testid="saved-assessment-decisions">
        <div v-for="row in rows" :key="row.key" class="decision">
            <dt>
                <span class="block text-sm text-gray-400">{{ row.owner || 'Finding decision' }}<template v-if="row.author"> · {{ row.author }}</template></span>
                <strong class="text-base" :class="row.state === 'EXPLOITABLE' ? 'text-red-300' : row.state === 'NOT_AFFECTED' ? 'text-green-300' : 'text-gray-100'">{{ stateLabel(row.state) }}</strong>
            </dt>
            <dd class="min-w-0">
                <p v-if="row.justification && row.justification !== 'NOT_SET'" class="mb-1 text-sm font-semibold text-gray-300">{{ stateLabel(row.justification) }}</p>
                <p class="whitespace-pre-wrap break-words leading-relaxed text-gray-200">{{ row.rationale || 'No rationale recorded.' }}</p>
                <TicketTags v-if="row.ticket" :model-value="row.ticket" class="mt-1" />
                <p v-if="row.partial && row.locations.length" class="mt-1 text-sm text-gray-400">{{ row.locations.join(', ') }}</p>
            </dd>
        </div>
    </dl>
</template>

<style scoped>
.decisions { container-type: inline-size; }
.decision { display: grid; gap: .35rem; padding-block: .9rem; }
@container (min-width: 31rem) {
    .decision { grid-template-columns: minmax(9rem, 1fr) minmax(0, 3fr); gap: 1.25rem; }
}
</style>
