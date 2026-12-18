<script setup lang="ts">
import { LockKeyhole, X } from '@lucide/vue'
import { computed, ref, useId, watch } from 'vue'
import { ticketKeys } from '../lib/assessment-helpers'

const props = defineProps<{
    modelValue: string
    editable?: boolean
    inherited?: { ticket: string; teams: string[] }[]
    required?: boolean
}>()
const emit = defineEmits<{ 'update:modelValue': [value: string] }>()
const descriptionId = useId()
const input = ref<HTMLInputElement>()
const tags = ref(ticketKeys(props.modelValue))
const inheritedKeys = computed(() => new Set(props.inherited?.map(entry => entry.ticket)))
const pending = ref('')
let lastValue = props.modelValue

// A reload or scope change replaces the draft. Our own keystrokes must not
// turn into tags until the user finishes entering a reference.
watch(() => props.modelValue, value => {
    if (value === lastValue) return
    lastValue = value
    tags.value = ticketKeys(value)
    pending.value = ''
})

function publish(commit: boolean) {
    const next = new Set(tags.value)
    for (const ticket of ticketKeys(pending.value)) {
        if (!inheritedKeys.value.has(ticket)) next.add(ticket)
    }
    if (commit) {
        tags.value = [...next]
        pending.value = ''
    }
    // Include unfinished text so submitting directly or switching tabs never loses it.
    const value = [...next].join(', ')
    if (value === lastValue) return
    lastValue = value
    emit('update:modelValue', value)
}

function onInput(event: Event) {
    const field = event.target as HTMLInputElement
    pending.value = field.value
    if ((event as InputEvent).isComposing) return
    const separated = field.value.includes(',')
    publish(separated)
    if (separated) field.value = ''
}

function remove(ticket: string) {
    tags.value = tags.value.filter(value => value !== ticket)
    publish(false)
    input.value?.focus()
}

function keydown(event: KeyboardEvent) {
    if (event.isComposing || event.ctrlKey || event.metaKey || event.altKey) return
    if (event.key === 'Enter') {
        event.preventDefault()
        event.stopPropagation()
        publish(true)
    } else if (event.key === 'Backspace' && !pending.value && tags.value.length) {
        remove(tags.value[tags.value.length - 1]!)
    }
}
</script>

<template>
    <span
        class="flex min-w-0 flex-wrap items-center gap-1 text-xs font-medium"
        :class="editable && 'min-h-8 w-full cursor-text rounded-lg border border-gray-600/50 bg-gray-950/30 px-2.5 py-1 text-gray-200 hover:border-gray-600/60 hover:bg-gray-950/40 focus-within:border-[var(--mosa-action)]'"
        @click.self="input?.focus()"
    >
        <span v-if="editable" :id="descriptionId" class="sr-only">
            Press Enter or comma to add a ticket. Team tickets are read-only.
            <template v-for="entry in inherited" :key="entry.ticket">{{ entry.ticket }} from {{ entry.teams.join(', ') }}. </template>
        </span>
        <span role="list" v-if="inherited?.length" data-testid="global-team-tickets" aria-label="Team tickets" class="contents">
            <span role="listitem" v-for="entry in inherited" :key="entry.ticket" class="ticket-tag bg-gray-700/50 text-gray-300"
                :title="`From ${entry.teams.join(', ')} · read-only`">
                <LockKeyhole :size="11" aria-hidden="true" class="shrink-0" />
                <span>{{ entry.ticket }}</span>
            </span>
        </span>
        <span v-for="ticket in tags" :key="ticket" class="ticket-tag bg-cyan-500/10 text-cyan-200">
            <span v-if="!editable" class="sr-only">Ticket </span>
            <span>{{ ticket }}</span>
            <button v-if="editable" type="button" class="shrink-0 cursor-pointer rounded hover:bg-cyan-500/20"
                :aria-label="`Remove ticket ${ticket}`" @mousedown.prevent @click="remove(ticket)">
                <X :size="14" aria-hidden="true" />
            </button>
        </span>
        <input v-if="editable" id="assessment-ticket" ref="input" type="text" autocomplete="off"
            :value="pending" :placeholder="tags.length || inherited?.length ? '+ Add' : 'e.g. SEC-1234'"
            :required="required && !tags.length" :aria-required="!!required && !tags.length"
            :aria-invalid="!!required && !ticketKeys(modelValue).length" :aria-describedby="descriptionId"
            class="min-w-0 flex-[1_1_4rem] border-0 bg-transparent p-0 text-xs outline-none"
            @input="onInput" @keydown="keydown" @blur="pending && publish(true)" />
    </span>
</template>

<style scoped>
.ticket-tag {
    display: inline-flex;
    align-items: center;
    max-width: 100%;
    gap: .25rem;
    padding: .125rem .375rem;
    border-radius: 999px;
    font-variant-numeric: tabular-nums;
    overflow-wrap: anywhere;
}
</style>
