<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { Moon, Sun } from '@lucide/vue'
import { currentTheme, toggleTheme } from '../lib/theme'

const { t } = useI18n()
const isLight = computed(() => currentTheme.value === 'light')
const label = computed(() => t(isLight.value ? 'appearance.switchToDark' : 'appearance.switchToLight'))
</script>

<template>
    <button
        type="button"
        class="inline-flex h-8 shrink-0 items-center gap-2 rounded-full border border-gray-600/60 bg-gray-800 px-3 text-xs font-semibold text-gray-200 transition-colors hover:bg-gray-700 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--mosa-action)]"
        :aria-label="label"
        :title="label"
        :aria-pressed="isLight"
        data-testid="appearance-toggle"
        @click="toggleTheme"
    >
        <Sun v-if="isLight" :size="15" aria-hidden="true" />
        <Moon v-else :size="15" aria-hidden="true" />
        <span>{{ t(isLight ? 'appearance.light' : 'appearance.dark') }}</span>
    </button>
</template>
