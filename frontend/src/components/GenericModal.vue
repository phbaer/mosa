<template>
  <teleport to="body">
    <div v-if="show" class="fixed inset-0 mosa-modal-overlay flex items-center justify-center p-4 overflow-y-auto" style="z-index: 10000">
      <div v-dialog-focus role="dialog" aria-modal="true" aria-labelledby="generic-modal-title" class="bg-gray-800 w-full max-w-md rounded-lg border border-gray-700 shadow-2xl overflow-hidden scale-in-center">
        <MosaDialogHeader :title="title" step="Pond · Consider your next step" :icon="CircleHelp" tone="pond" title-id="generic-modal-title">
          <template #actions>
            <button @click="$emit('response', false)" aria-label="Close confirmation" class="rounded-lg p-2 text-gray-400 hover:bg-gray-700/60 hover:text-gray-100 transition-colors">✕</button>
          </template>
        </MosaDialogHeader>
        <div class="p-6 bg-gray-850 text-gray-300">
          <p class="text-sm leading-relaxed">{{ message }}</p>
        </div>
        <div class="p-4 bg-gray-900 border-t border-gray-700 flex justify-end gap-3">
          <button
            v-if="!confirmOnly"
            @click="$emit('response', false)"
            class="px-4 py-2 rounded bg-gray-700 hover:bg-gray-600 text-white text-sm font-bold transition-colors"
          >
            {{ cancelLabel || 'Cancel' }}
          </button>
          <button
            v-if="!confirmOnly && discardLabel"
            @click="$emit('response', 'discard')"
            class="px-4 py-2 rounded border border-red-500/40 bg-red-950/40 hover:bg-red-900/60 text-red-100 text-sm font-bold transition-colors"
          >
            {{ discardLabel }}
          </button>
          <button
            @click="$emit('response', true)"
            class="px-6 py-2 rounded bg-blue-600 hover:bg-blue-500 text-white text-sm font-bold shadow-lg shadow-blue-900/20 transition-all active:scale-95"
          >
            {{ confirmOnly ? (confirmLabel || 'Close') : (confirmLabel || 'Confirm') }}
          </button>
        </div>
      </div>
    </div>
  </teleport>
</template>

<script setup lang="ts">
import { vDialogFocus } from '../lib/dialogFocus'
import { CircleHelp } from '@lucide/vue'
import MosaDialogHeader from './MosaDialogHeader.vue'

const props = defineProps<{
  show: boolean
  title: string
  message: string
  confirmOnly: boolean
  confirmLabel?: string
  cancelLabel?: string
  discardLabel?: string
}>()

const emit = defineEmits<{
  (e: 'response', value: boolean | 'discard'): void
}>()
</script>
