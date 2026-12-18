<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
    getManagedFeedFindingsSettings,
    saveManagedFeedFindingsSettings,
    type ManagedFeedFindingsSettings,
} from '../lib/api'

const { t } = useI18n()
const saved = ref<ManagedFeedFindingsSettings>()
const draft = ref<ManagedFeedFindingsSettings>()
const revision = ref<string>()
const busy = ref(false)
const error = ref('')

async function load() {
    try {
        const result = await getManagedFeedFindingsSettings()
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
        const result = await saveManagedFeedFindingsSettings(draft.value, revision.value)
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
    <section class="space-y-4 rounded-lg border border-gray-700 bg-gray-800 p-6 shadow-lg" data-testid="managed-feed-findings-settings">
        <form @submit.prevent="save">
            <fieldset :disabled="busy" class="space-y-2" aria-labelledby="managed-feed-findings-title">
                <h2 id="managed-feed-findings-title" class="text-lg font-semibold">{{ t('settings.managedFeedFindings.title') }}</h2>
                <template v-if="draft && saved">
                    <label class="flex items-center gap-2">
                        <input v-model="draft.enabled" type="checkbox" data-testid="managed-feed-findings-enabled">
                        {{ t('settings.managedFeedFindings.enabled') }}
                    </label>
                    <p class="text-xs text-gray-400">{{ t('settings.managedFeedFindings.help') }}</p>
                    <button class="rounded border px-3 py-1 disabled:opacity-50" :disabled="draft.enabled === saved.enabled">{{ t('settings.panels.saveChanges') }}</button>
                </template>
                <p v-else-if="!error" role="status">{{ t('common.loading') }}</p>
                <p v-if="error" role="alert">{{ error }} <button type="button" class="underline" @click="load">{{ t('common.refresh') }}</button></p>
            </fieldset>
        </form>
    </section>
</template>
