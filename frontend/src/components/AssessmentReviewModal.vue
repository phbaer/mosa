<template>
  <teleport to="body">
    <div v-if="show" class="fixed inset-0 mosa-modal-overlay flex items-center justify-center p-4 overflow-y-auto" style="z-index: 10000">
      <div v-dialog-focus role="dialog" aria-modal="true" aria-labelledby="assessment-review-title" class="bg-gray-800 w-full max-w-2xl rounded-lg border border-gray-700 shadow-2xl overflow-hidden scale-in-center">
        <MosaDialogHeader
          title="Review Assessment Before Submitting"
          :icon="ArrowDownRight"
          tone="downstream"
          title-id="assessment-review-title"
        >
          <template #actions>
            <button @click="$emit('cancel')" aria-label="Close assessment review" class="rounded-lg p-2 text-gray-400 hover:bg-gray-700/60 hover:text-gray-100 transition-colors cursor-pointer">✕</button>
          </template>
        </MosaDialogHeader>

        <AssessmentReopeningBanner v-if="pendingReview || reopening?.length" :reasons="reopening || []" :pending="pendingReview" :history-available="historyAvailable" class="m-4" @reload="$emit('reload')" />

        <div class="flex flex-wrap items-baseline gap-2 px-4 py-2 text-sm">
          <span class="text-gray-400">Overall decision</span>
          <strong>{{ stateLabel(aggregatedState) }}</strong>
          <span v-if="duplicatesRemoved > 0" class="text-xs text-amber-400">
            {{ duplicatesRemoved }} duplicate{{ duplicatesRemoved !== 1 ? 's' : '' }} removed
          </span>
        </div>

        <div class="max-h-[50vh] overflow-y-auto px-4">
          <ul class="divide-y divide-gray-700/60 border-t border-gray-700/60">
            <li v-for="block in visibleBlocks" :key="block.team" class="py-3">
              <div class="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-sm">
                <strong>{{ block.team === 'General' ? 'Global' : block.team }}</strong>
                <span v-if="block.state && block.state !== 'NOT_SET'">{{ stateLabel(block.state) }}</span>
                <span v-if="block.justification && block.justification !== 'NOT_SET'" class="text-xs text-gray-400">{{ stateLabel(block.justification) }}</span>
                <TicketTags v-if="block.ticket" :model-value="block.ticket" />
                <span v-if="block.user" class="ml-auto text-xs text-gray-400">{{ block.user }}</span>
              </div>
              <details v-if="block.details?.trim()" class="mt-1 text-xs text-gray-400">
                <summary class="cursor-pointer">Rationale</summary>
                <p class="mt-1 whitespace-pre-wrap break-words leading-relaxed">{{ block.details }}</p>
              </details>
            </li>
          </ul>
          <p v-if="visibleBlocks.length === 0" class="py-4 text-sm text-gray-400">No assessments to submit.</p>
        </div>

        <!-- Raw text preview (collapsed) -->
        <details class="border-t border-gray-700">
          <summary class="px-4 py-2 text-micro font-bold uppercase tracking-wider text-gray-600 hover:text-gray-400 cursor-pointer select-none">
            Raw details text
          </summary>
          <div class="px-4 py-2 bg-gray-950/20 max-h-[200px] overflow-y-auto">
            <pre class="text-micro text-gray-500 font-mono whitespace-pre-wrap break-words">{{ sanitizedText }}</pre>
          </div>
        </details>

        <div class="p-4 bg-gray-900 border-t border-gray-700 flex justify-end gap-3">
          <button
            @click="$emit('cancel')"
            class="px-4 py-2 rounded bg-gray-700 hover:bg-gray-600 text-white text-sm font-bold transition-colors cursor-pointer"
          >
            Cancel
          </button>
          <button
            @click="$emit('confirm')"
            class="px-6 py-2 rounded bg-blue-600 hover:bg-blue-500 text-white text-sm font-bold shadow-lg shadow-blue-900/20 transition-all active:scale-95 cursor-pointer"
          >
            Submit
          </button>
        </div>
      </div>
    </div>
  </teleport>
</template>

<script setup lang="ts">
import { vDialogFocus } from '../lib/dialogFocus'
import TicketTags from './TicketTags.vue'
import { computed } from 'vue'
import { stateLabel } from '../lib/teamOverview'
import { ArrowDownRight } from '@lucide/vue'
import MosaDialogHeader from './MosaDialogHeader.vue'
import AssessmentReopeningBanner from './AssessmentReopeningBanner.vue'
import type { AssessmentReopening } from '../types'
import type { AssessmentBlock } from '../lib/assessment-helpers'

const props = defineProps<{
  pendingReview?: boolean
  historyAvailable?: boolean
  reopening?: AssessmentReopening[]
  show: boolean
  blocks: AssessmentBlock[]
  aggregatedState: string
  sanitizedText: string
  duplicatesRemoved: number
  isReviewer?: boolean
  selectedTeam?: string
}>()

defineEmits<{
  (e: 'confirm'): void
  (e: 'cancel'): void
  (e: 'reload'): void
}>()

const visibleBlocks = computed(() => {
  if (props.isReviewer) return props.blocks
  if (!props.selectedTeam) return props.blocks
  return props.blocks.filter(b => b.team === props.selectedTeam)
})
</script>
