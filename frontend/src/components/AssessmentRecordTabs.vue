<script setup lang="ts">
// Which of a team's assessments the form below edits: the one for all versions,
// or a dedicated one for named versions (ADR 0033).

defineProps<{
    records: { key: string; label: string }[]
    versions: { id: string; label: string; taken: boolean }[]
    /** The selected record: null for all versions, "new" while adding one. */
    selected: string | null
    selectedIds: string[]
}>()
const emit = defineEmits<{
    select: [key: string | null]
    add: []
    versions: [ids: string[]]
}>()

const chip = 'rounded border px-1.5 py-0.5 cursor-pointer'
const chipClass = (active: boolean) => [chip, active
    ? 'border-sky-400/60 bg-sky-400/15 text-sky-100'
    : 'border-slate-600 text-slate-400 hover:text-slate-200']

const toggle = (ids: string[], id: string, checked: boolean) =>
    emit('versions', checked ? [...ids, id] : ids.filter(item => item !== id))
</script>

<template>
    <div data-testid="assessment-records" class="mt-2 space-y-1.5 text-xs">
        <div class="flex flex-wrap items-center gap-1.5">
            <button type="button" data-testid="record-default" :class="chipClass(selected === null)" :aria-pressed="selected === null" @click="emit('select', null)">
                All versions
            </button>
            <button
                v-for="record in records"
                :key="record.key"
                type="button"
                data-testid="record-dedicated"
                :class="chipClass(selected === record.key)"
                :aria-pressed="selected === record.key"
                @click="emit('select', record.key)"
            >{{ record.label }}</button>
            <button
                v-if="versions.some(version => !version.taken)"
                type="button"
                data-testid="record-add"
                :class="chipClass(selected === 'new')"
                :aria-pressed="selected === 'new'"
                @click="emit('add')"
            >+ Dedicated assessment</button>
        </div>
        <fieldset v-if="selected === 'new'" class="flex flex-wrap gap-x-3 gap-y-1 text-slate-300">
            <legend class="text-slate-500">Versions this assessment decides</legend>
            <label v-for="version in versions" :key="version.id" class="flex items-center gap-1" :class="{ 'opacity-50': version.taken }">
                <input
                    type="checkbox"
                    data-testid="record-version"
                    :value="version.id"
                    :checked="selectedIds.includes(version.id)"
                    :disabled="version.taken"
                    @change="toggle(selectedIds, version.id, ($event.target as HTMLInputElement).checked)"
                >
                {{ version.label }}
            </label>
        </fieldset>
    </div>
</template>
