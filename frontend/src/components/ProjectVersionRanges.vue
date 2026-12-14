<script setup lang="ts">
import { computed, nextTick, ref } from 'vue'
import { Plus, X } from '@lucide/vue'
import {
    MAX_VERSION_RANGE_LENGTH,
    MAX_VERSION_RANGES,
    parseVersionRange,
    versionsInRanges,
} from '../lib/projectVersionRanges'

const props = defineProps<{ ranges: readonly string[]; versions: readonly string[] }>()
const emit = defineEmits<{ 'update:ranges': [ranges: string[]] }>()
const editing = ref(false)
const input = ref<HTMLInputElement | null>(null)
const addButton = ref<HTMLButtonElement | null>(null)
const draft = ref('')
const expression = computed(() => draft.value.trim())
const draftRanges = computed(() => [...new Set(expression.value.split(/\s+OR\s+/i))])
const valid = computed(() => draftRanges.value.every(range => parseVersionRange(range) !== null))
const newRanges = computed(() => draftRanges.value.filter(range => !props.ranges.includes(range)))
const fits = computed(() => props.ranges.length + newRanges.value.length <= MAX_VERSION_RANGES)
const canApply = computed(() => valid.value && fits.value && newRanges.value.length > 0)
const preview = computed(() => valid.value ? versionsInRanges(props.versions, draftRanges.value) : [])

const start = async () => {
    editing.value = true
    await nextTick()
    input.value?.focus()
}

const close = async () => {
    editing.value = false
    draft.value = ''
    await nextTick()
    addButton.value?.focus()
}

const add = () => {
    if (!canApply.value) return
    emit('update:ranges', [...props.ranges, ...newRanges.value])
    void close()
}
</script>

<template>
    <div class="space-y-2">
        <ul v-if="ranges.length" aria-label="Project version ranges" class="space-y-1">
            <li v-for="(range, index) in ranges" :key="index"
                class="flex items-center justify-between gap-2 rounded border border-gray-600/50 px-2 py-1 text-sm text-gray-200">
                <span class="min-w-0 break-all">{{ range }}</span>
                <button type="button" class="shrink-0 rounded p-1 text-gray-400 hover:text-gray-100"
                    :aria-label="`Remove range ${range}`" @click="emit('update:ranges', ranges.filter((_, i) => i !== index))">
                    <X :size="14" aria-hidden="true" />
                </button>
            </li>
        </ul>
        <button v-if="!editing" ref="addButton" type="button"
            class="inline-flex items-center gap-1 rounded px-2 py-1 text-sm text-blue-300 hover:bg-gray-800 disabled:opacity-50"
            :disabled="ranges.length >= MAX_VERSION_RANGES" @click="start">
            <Plus :size="14" aria-hidden="true" /> Add range
        </button>
        <form v-else class="space-y-2 rounded-lg border border-gray-600/50 p-2" @submit.prevent="add" @keydown.esc.stop="close">
            <label class="block text-xs text-gray-300">Version range
                <input ref="input" v-model="draft" :maxlength="MAX_VERSION_RANGE_LENGTH" placeholder=">=6.0.0 <=6.15.6"
                    :aria-invalid="!!expression && !valid"
                    class="mt-1 w-full rounded border border-gray-600 bg-gray-900 px-2 py-1 text-sm text-gray-200" />
            </label>
            <p v-if="!expression || !valid" class="text-xs text-gray-400">
                Use one or two numeric bounds with &lt;, &lt;=, &gt; or &gt;=. Bounds separated by a space must both match.
                Use OR to select separate ranges.
            </p>
            <p v-else-if="!fits" class="text-xs text-gray-400">Select up to {{ MAX_VERSION_RANGES }} ranges.</p>
            <p v-else-if="!newRanges.length" class="text-xs text-gray-400">These ranges are already selected.</p>
            <p v-else role="status" class="text-xs text-gray-300">
                {{ preview.length ? `${preview.length} matching releases` : 'No matching releases' }}
            </p>
            <ul v-if="preview.length" aria-label="Matching project releases"
                class="flex max-h-24 flex-wrap gap-1 overflow-y-auto text-xs text-gray-300">
                <li v-for="version in preview" :key="version" class="rounded bg-gray-800 px-1.5 py-0.5">{{ version }}</li>
            </ul>
            <div class="flex justify-end gap-2">
                <button type="button" class="rounded px-2 py-1 text-sm text-gray-400 hover:text-gray-100"
                    @click="close">Cancel</button>
                <button type="submit" class="rounded bg-blue-500/20 px-2 py-1 text-sm text-blue-200 disabled:opacity-50"
                    :disabled="!canApply">{{ draftRanges.length === 1 ? 'Apply range' : 'Apply ranges' }}</button>
            </div>
        </form>
    </div>
</template>
