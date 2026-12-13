<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
    getInstanceBackups, createInstanceBackup, checkInstance, previewInstanceRestore, confirmInstanceRestore,
    type BackupInventory, type RestorePreview,
} from '../lib/api'

const { t } = useI18n()
const data = ref<BackupInventory>()
const evidence = computed(() => data.value?.check?.evidence)
const selected = ref('')
const preview = ref<RestorePreview>()
const busy = ref(false)
const message = ref('')
const error = ref('')
let timer: ReturnType<typeof setTimeout>
let closed = false
watch(selected, () => { preview.value = undefined })
onUnmounted(() => { closed = true; clearTimeout(timer) })

async function refresh() {
    data.value = await getInstanceBackups()
    if (!data.value.files.includes(selected.value)) selected.value = ''
}
async function run(action: () => Promise<void>) {
    if (busy.value) return
    busy.value = true
    error.value = ''
    message.value = ''
    try {
        await action()
    } catch (err: any) {
        error.value = err?.response?.data?.detail || t('settings.backup.failed')
    } finally {
        busy.value = false
    }
}
async function poll() {
    try {
        await refresh()
        if (!['running', 'queued', 'starting'].includes(data.value?.job?.state || '')) return
    } catch {
        // The API is offline while the supervisor swaps the instance.
    }
    if (!closed) timer = setTimeout(poll, 4000)
}
async function restore() {
    if (!preview.value || !window.confirm(t('settings.backup.confirm', { file: selected.value }))) return
    await confirmInstanceRestore(preview.value)
    preview.value = undefined
    message.value = t('settings.backup.queued')
    await poll()
}
async function create() {
    const result = await createInstanceBackup()
    await refresh()
    message.value = [t('settings.backup.created'), ...result.warnings].join(' ')
}
async function check() {
    const result = await checkInstance(selected.value || undefined)
    if (data.value) data.value.check = result
}
onMounted(() => run(async () => {
    await refresh()
    if (['queued', 'running', 'starting'].includes(data.value?.job?.state || '')) await poll()
}))
</script>

<template>
    <section class="space-y-4 rounded-lg border border-gray-700 bg-gray-800 p-6">
        <h2 class="text-lg font-semibold">{{ t('settings.backup.title') }}</h2>
        <p v-if="error" role="alert" class="text-red-300">{{ error }}</p>
        <p v-if="message" role="status">{{ message }}</p>
        <fieldset :disabled="busy" class="space-y-3">
            <label class="block text-sm">{{ t('settings.backup.file') }}
                <select v-model="selected" class="mt-1 block w-full rounded border border-gray-600 bg-gray-900 p-2">
                    <option value="">{{ t('settings.backup.baseline') }}</option>
                    <option v-for="name in data?.files" :key="name" :value="name">{{ name }}</option>
                </select>
            </label>
            <div class="flex flex-wrap gap-2">
                <button class="rounded border border-gray-600 px-3 py-2" @click="run(create)">{{ t('settings.backup.create') }}</button>
                <button class="rounded border border-gray-600 px-3 py-2" @click="run(check)">{{ t('settings.backup.check') }}</button>
                <button class="rounded border border-gray-600 px-3 py-2" :disabled="!selected || !data?.automated"
                    @click="run(async () => { preview = await previewInstanceRestore(selected) })">{{ t('settings.backup.preview') }}</button>
                <button class="rounded border border-gray-600 px-3 py-2" @click="run(refresh)">{{ t('common.refresh') }}</button>
            </div>
            <p v-if="data && !data.automated" class="text-sm">{{ t('settings.backup.offline') }}</p>
            <div v-if="preview" class="space-y-2 rounded border border-amber-500/50 p-3">
                <p>{{ preview.filename }} · {{ t('settings.backup.records', { n: preview.records }) }}</p>
                <p v-for="note in [...preview.refusals, ...preview.warnings]" :key="note">{{ note }}</p>
                <button :disabled="!!preview.refusals.length" class="rounded border border-red-400 px-3 py-2"
                    @click="run(restore)">{{ t('settings.backup.restore') }}</button>
            </div>
        </fieldset>
        <p v-if="busy" role="status">{{ t('common.loading') }}</p>
        <p v-if="data?.job" role="status">{{ data.job.filename }} · {{ data.job.state }} {{ data.job.message }}</p>
        <section v-if="data?.check" class="space-y-1 border-t border-gray-700 pt-3">
            <h3 class="font-semibold">{{ t('settings.backup.check') }} · {{ new Date(data.check.at).toLocaleString() }}</h3>
            <p>{{ t('settings.backup.integrity') }} · {{ data.check.integrity }}</p>
            <p>{{ t('settings.backup.completeness') }} · {{ data.check.completeness }}
                <span v-if="data.check.baseline_at">({{ new Date(data.check.baseline_at).toLocaleString() }})</span>
            </p>
            <p v-for="(state, name) in data.check.stores" :key="name" class="text-sm">{{ name }} · {{ state }}</p>
            <p v-if="data.check.excluded?.length">{{ t('settings.backup.excluded') }} · {{ data.check.excluded.join(', ') }}</p>
            <p v-for="note in [...data.check.errors, ...data.check.warnings, ...data.check.differences]" :key="note">{{ note }}</p>
        </section>
        <section v-if="data?.check" class="space-y-2 border-t border-gray-700 pt-3 text-sm">
            <h3 class="font-semibold">{{ t('settings.backup.history') }}</h3>
            <template v-if="evidence">
                <p class="text-gray-300">{{ t('settings.backup.historyHint') }}</p>
                <dl class="flex flex-wrap gap-x-6 gap-y-2">
                    <div v-for="(count, reason) in evidence.counts" :key="reason">
                        <dt>{{ t('settings.backup.' + reason) }}</dt>
                        <dd class="font-semibold tabular-nums">{{ count }}</dd>
                    </div>
                </dl>
                <p>{{ t('settings.backup.coverage', { linked: evidence.revision_links, legacy: evidence.unversioned_links }) }}</p>
                <details v-if="evidence.issues.length">
                    <summary class="cursor-pointer text-blue-300">{{ t('settings.backup.examples', { n: evidence.issues.length }) }}</summary>
                    <ul class="divide-y divide-gray-700 [overflow-wrap:anywhere]">
                        <li v-for="(issue, i) in evidence.issues" :key="i" class="py-2">
                            <strong>{{ t('settings.backup.' + issue.reason) }}</strong>
                            · {{ t('settings.backup.revision', { n: issue.revision }) }}
                            <span v-if="issue.team"> · {{ issue.team }}</span>
                            <div class="font-mono text-xs">{{ issue.finding_uuid }}</div>
                            <div v-if="issue.evidence_id" class="font-mono text-xs">{{ issue.evidence_id }}</div>
                        </li>
                    </ul>
                </details>
            </template>
            <p v-else>{{ t('settings.backup.unavailable') }}</p>
        </section>
    </section>
</template>
