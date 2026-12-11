<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import CustomSelect from './CustomSelect.vue'

const props = defineProps<{ modelValue?: string[]; options: string[]; label: string; hideLabel?: boolean }>()
const emit = defineEmits<{ 'update:modelValue': [values: string[]] }>()
const { t } = useI18n()
const selected = computed(() => props.modelValue || [])
const choices = computed(() => [...new Set([...props.options, ...selected.value])].map(value => ({ value, label: value })))
const summary = computed(() => {
    const [first, ...others] = selected.value
    if (!first) return t('membership.choose')
    return others.length ? `${first} +${others.length}` : first
})
function toggle(name: string) {
    emit('update:modelValue', selected.value.includes(name)
        ? selected.value.filter(value => value !== name) : [...selected.value, name])
}
</script>

<template>
    <div class="flex min-w-0 items-center gap-2">
        <span v-if="!hideLabel" class="shrink-0 text-xs text-gray-400">{{ label }}</span>
        <div class="min-w-0 flex-1">
            <CustomSelect :checked-values="selected" :options="choices" :placeholder="summary" :aria-label="label"
                :title="selected.join(', ') || label" :disabled="!choices.length" size="sm" leading-check
                :search-placeholder="t('membership.search', { label })" :empty-results-label="t('membership.noMatches')"
                @toggle-option="toggle" />
        </div>
    </div>
</template>
