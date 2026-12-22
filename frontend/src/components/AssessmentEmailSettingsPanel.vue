<script setup lang="ts">
import { inject, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { getAssessmentEmailSettings, saveAssessmentEmailSettings, type AssessmentEmailSettings } from '../lib/api'

const { t } = useI18n()
const reloadUser = inject<() => Promise<void>>('reloadCurrentUser')
const saved = ref<AssessmentEmailSettings>()
const draft = ref<AssessmentEmailSettings>()
const revision = ref<string>()
const busy = ref(false)
const error = ref('')

async function load() {
    try {
        const result = await getAssessmentEmailSettings()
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
        const result = await saveAssessmentEmailSettings(draft.value, revision.value)
        saved.value = result.settings
        revision.value = result.revision
        await reloadUser?.()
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
    <section class="space-y-4 rounded-lg border border-gray-700 bg-gray-800 p-6 shadow-lg">
        <form @submit.prevent="save">
            <fieldset :disabled="busy" class="space-y-2" aria-labelledby="assessment-email-settings-title">
                <h2 id="assessment-email-settings-title" class="text-lg font-semibold">{{ t('settings.assessmentEmails.title') }}</h2>
                <template v-if="draft && saved">
                    <label class="flex items-center gap-2"><input v-model="draft.display" type="checkbox">{{ t('settings.assessmentEmails.display') }}</label>
                    <label class="flex items-center gap-2"><input v-model="draft.export" type="checkbox">{{ t('settings.assessmentEmails.export') }}</label>
                    <label class="flex items-center gap-2"><input v-model="draft.export_agent_label" type="checkbox">{{ t('settings.exportAgentLabel') }}</label>
                    <p class="text-xs text-gray-400">{{ t('settings.assessmentEmails.history') }}</p>
                    <button class="rounded border px-3 py-1 disabled:opacity-50" :disabled="draft.display === saved.display && draft.export === saved.export && draft.export_agent_label === saved.export_agent_label">{{ t('settings.panels.saveChanges') }}</button>
                </template>
                <p v-else-if="!error" role="status">{{ t('common.loading') }}</p>
                <p v-if="error" role="alert">{{ error }} <button type="button" class="underline" @click="load">{{ t('common.refresh') }}</button></p>
            </fieldset>
        </form>
    </section>
</template>
