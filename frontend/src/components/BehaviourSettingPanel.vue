<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
    getTicketSettings, saveTicketSettings, type BehaviourSetting,
} from '../lib/api'

import { ANALYSIS_STATES } from '../lib/assessment-helpers'
import { ticketRequiredStates } from '../lib/sourceWritePolicy'

const prefix = 'ticket-requirement'
const { t } = useI18n()
const saved = ref<BehaviourSetting>()
const draft = ref<BehaviourSetting>()
const revision = ref<string>()
const busy = ref(false)
const error = ref('')

const unchanged = computed(() => {
    const current = saved.value
    const next = draft.value
    if (!current || !next) return true
    return current.states.length === next.states.length
        && current.states.every(state => next.states.includes(state))
})

async function load() {
    try {
        const result = await getTicketSettings()
        ticketRequiredStates.value = result.settings.states
        saved.value = result.settings
        revision.value = result.revision
        draft.value = { ...saved.value }
        error.value = ''
    } catch {
        error.value = t('settings.backup.failed')
    }
}

async function save() {
    if (!draft.value || busy.value) return
    busy.value = true
    try {
        const result = await saveTicketSettings(draft.value, revision.value)
        ticketRequiredStates.value = result.settings.states
        saved.value = result.settings
        revision.value = result.revision
        error.value = ''
    } catch {
        error.value = t('settings.backup.failed')
    } finally {
        busy.value = false
    }
}

onMounted(load)
</script>

<template>
    <section class="space-y-4 rounded-lg border border-gray-700 bg-gray-800 p-6 shadow-lg" :data-testid="prefix + '-settings'">
        <form @submit.prevent="save">
            <fieldset :disabled="busy" class="space-y-2" :aria-labelledby="prefix + '-title'">
                <h2 :id="prefix + '-title'" class="text-lg font-semibold">{{ t(`settings.ticketRequirement.title`) }}</h2>
                <template v-if="draft && saved">
                    <p class="text-xs text-gray-400">{{ t(`settings.ticketRequirement.help`) }}</p>
                    <div class="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                        <label v-for="option in ANALYSIS_STATES" :key="option.value" class="flex items-center gap-2">
                            <input v-model="draft.states" type="checkbox" :value="option.value">
                            {{ option.label }}
                        </label>
                    </div>
                    <button class="rounded border px-3 py-1 disabled:opacity-50" :disabled="unchanged">{{ t('settings.panels.saveChanges') }}</button>
                </template>
                <p v-else-if="!error" role="status">{{ t('common.loading') }}</p>
                <p v-if="error" role="alert">{{ error }} <button type="button" class="underline" @click="load">{{ t('common.refresh') }}</button></p>
            </fieldset>
        </form>
    </section>
</template>
