<template>
  <teleport to="body">
    <div v-if="show" class="fixed inset-0 mosa-modal-overlay flex min-h-screen items-center justify-center px-4 py-6 overflow-y-auto" style="z-index: 10000">
      <div v-dialog-focus role="dialog" aria-modal="true" aria-labelledby="conflict-resolution-title" class="bg-gray-800 w-full max-w-3xl max-h-[calc(100vh-3rem)] flex flex-col rounded-lg border border-red-500 shadow-2xl overflow-hidden">
        <MosaDialogHeader :title="title" step="Ripples · Reconcile changes" :icon="GitMerge" tone="ripples" title-id="conflict-resolution-title">
          <template #actions>
            <button @click="$emit('close')" aria-label="Close conflict resolution" class="rounded-lg p-2 text-gray-400 hover:bg-gray-700/60 hover:text-gray-100">✕</button>
          </template>
        </MosaDialogHeader>

        <div class="p-4 bg-red-900/20 border-b border-red-900/50 text-red-200 text-sm">
          {{ intro }}
        </div>

        <div class="flex-1 overflow-y-auto px-4 divide-y divide-gray-700/60">
          <div v-for="(conflict, index) in conflictData || []" :key="conflict.finding_uuid || index" class="py-4">
            <div class="font-bold text-gray-300 mb-2 border-b border-gray-700 pb-1">
              {{ projectLabelOfId(conflict.project_name || '') }} {{ conflict.project_version }} - {{ conflict.component_name }}
            </div>

            <div class="grid gap-4 sm:grid-cols-2">
              <div class="space-y-2">
                <h4 class="text-xs font-bold uppercase text-gray-500">{{ serverHeading }}</h4>
                <div class="text-sm">
                  <span class="text-gray-400">State:</span>
                  <span class="font-mono text-blue-300">{{ conflict.current.analysisState }}</span>
                </div>
                <div class="text-sm">
                  <span class="text-gray-400">Suppressed:</span>
                  <span class="font-mono text-blue-300">{{ conflict.current.isSuppressed }}</span>
                </div>
                <div class="max-h-40 overflow-auto whitespace-pre-wrap break-words text-xs text-gray-300">
                  {{ conflict.current.analysisDetails || conflict.current.analysis_details || '(No details)' }}
                </div>
              </div>

              <div class="space-y-2">
                <h4 class="text-xs font-bold uppercase text-gray-500">{{ localHeading }}</h4>
                <div class="text-sm">
                  <span class="text-gray-400">State:</span>
                  <span class="font-mono text-green-300">{{ conflict.your_change.analysisState }}</span>
                </div>
                <div class="text-sm">
                  <span class="text-gray-400">Suppressed:</span>
                  <span class="font-mono text-green-300">{{ conflict.your_change.isSuppressed }}</span>
                </div>
                <div class="max-h-40 overflow-auto whitespace-pre-wrap break-words text-xs text-gray-300">
                  {{ conflict.your_change.analysisDetails || conflict.your_change.analysis_details || '(No details)' }}
                </div>
              </div>
            </div>
          </div>
        </div>

        <div class="p-4 border-t border-gray-700 bg-gray-850 flex justify-end gap-4">
          <button
            @click="$emit('use-server-state')"
            :disabled="busy"
            data-testid="conflict-use-server"
            class="px-4 py-2 rounded bg-gray-700 hover:bg-gray-600 text-white font-bold transition-colors disabled:opacity-50"
          >
            {{ useServerLabel }}
          </button>
          <button
            @click="$emit('force-overwrite')"
            :disabled="busy"
            data-testid="conflict-overwrite"
            class="px-4 py-2 rounded bg-red-600 hover:bg-red-700 text-white font-bold transition-colors disabled:opacity-50"
          >
            {{ overwriteLabel }}
          </button>
        </div>
      </div>
    </div>
  </teleport>
</template>

<script setup lang="ts">
import { vDialogFocus } from '../lib/dialogFocus'
import { GitMerge } from '@lucide/vue'
import MosaDialogHeader from './MosaDialogHeader.vue'
import { projectLabelOfId } from '../lib/projectNames'

withDefaults(defineProps<{
  show: boolean
  conflictData: Array<any> | null
  title?: string
  intro?: string
  serverHeading?: string
  localHeading?: string
  useServerLabel?: string
  overwriteLabel?: string
  busy?: boolean
}>(), {
  title: 'Conflict Detected',
  intro: 'The analysis data on the server has changed since you started editing. Please review the differences below and choose how to proceed.',
  serverHeading: 'Server State (New)',
  localHeading: 'Your Changes',
  useServerLabel: 'Discard My Changes (Use Server)',
  overwriteLabel: 'Force Overwrite',
  busy: false,
})

defineEmits<{
  (e: 'close'): void
  (e: 'use-server-state'): void
  (e: 'force-overwrite'): void
}>()
</script>
