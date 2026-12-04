<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { localeOptions, setLocale, type SupportedLocale } from '../lib/i18n'

const { locale, t } = useI18n()
const selectedLocale = computed({
    get: () => locale.value as SupportedLocale,
    set: setLocale,
})
</script>

<template>
    <label class="inline-flex items-center gap-2 text-xs font-semibold text-gray-300">
        <span>{{ t('language.label') }}</span>
        <select
            v-model="selectedLocale"
            :aria-label="t('language.label')"
            class="h-8 min-w-28 rounded-lg border border-gray-600/70 bg-gray-800 px-2 text-xs text-gray-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-[var(--mosa-action)]"
            data-testid="locale-selector"
        >
            <option v-for="option in localeOptions" :key="option.value" :value="option.value">
                {{ option.label }}
            </option>
        </select>
    </label>
</template>
