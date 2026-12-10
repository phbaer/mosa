<script setup lang="ts">
import { computed } from 'vue'
import { Check, ChevronDown } from '@lucide/vue'

const props = defineProps<{
    label: string
    emptyLabel?: string
    selected: string[]
    options: { value: string; label: string; count: number; markerClass: string; description?: string }[]
}>()
defineEmits<{ toggle: [value: string] }>()
const names = computed(() => props.options.filter(option => props.selected.includes(option.value)).map(option => option.label))
const summary = computed(() => {
    if (!names.value.length) return props.emptyLabel || 'None'
    if (names.value.length === 1) return names.value[0]
    if (!props.emptyLabel && names.value.length === props.options.length) return 'All'
    return `${names.value.length} selected`
})
</script>

<template>
    <details class="mosa-dropdown-surface group overflow-hidden rounded-lg border border-gray-700 bg-gray-900/60">
        <summary :data-testid="`facet-${label.toLowerCase().replaceAll(' ', '-')}`"
            class="flex min-h-9 cursor-pointer list-none items-center gap-2 px-2.5 text-sm text-gray-200 focus-visible:outline focus-visible:outline-blue-400">
            <span class="shrink-0">{{ label }}</span>
            <span class="ml-auto truncate text-xs text-gray-400" :title="names.join(', ')">
                {{ summary }}
            </span>
            <ChevronDown :size="14" class="shrink-0 text-gray-400 group-open:rotate-180" aria-hidden="true" />
        </summary>
        <div role="group" :aria-label="label" class="max-h-60 overflow-y-auto border-t border-gray-700 p-1">
            <button v-for="option in options" :key="option.value" type="button"
                :aria-pressed="selected.includes(option.value)" :title="option.description"
                :data-testid="`filter-${option.value.toLowerCase().replaceAll('_', '-')}`"
                class="flex min-h-8 w-full items-center gap-2 rounded px-2 text-left text-sm text-gray-300 hover:bg-gray-700/40 aria-pressed:bg-blue-500/15 aria-pressed:text-blue-200"
                @click="$emit('toggle', option.value)">
                <Check :size="14" :class="{ invisible: !selected.includes(option.value) }" aria-hidden="true" />
                <span aria-hidden="true" class="size-2 shrink-0 rounded-full bg-current" :class="option.markerClass" />
                <span>{{ option.label }}</span>
                <span class="ml-auto text-xs tabular-nums">{{ option.count }}</span>
            </button>
        </div>
    </details>
</template>
