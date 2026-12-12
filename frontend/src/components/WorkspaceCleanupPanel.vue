<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { RefreshCw, Trash2 } from '@lucide/vue'
import { listCleanupArtifacts, removeCleanupArtifact, type CleanupArtifact } from '../lib/api'

const { t, locale } = useI18n()
const files = ref<CleanupArtifact[]>([])
const busy = ref(false)
const error = ref('')
const notice = ref('')

async function refresh() {
    busy.value = true
    error.value = ''
    notice.value = ''
    try {
        files.value = await listCleanupArtifacts()
    } catch (err: any) {
        error.value = err?.response?.data?.detail || t('settings.cleanup.failed')
    } finally {
        busy.value = false
    }
}

async function remove(file: CleanupArtifact) {
    if (!window.confirm(t('settings.cleanup.confirm', { path: file.path }))) return
    busy.value = true
    error.value = ''
    notice.value = ''
    try {
        await removeCleanupArtifact(file)
        files.value = files.value.filter(item => item.id !== file.id)
        notice.value = t('settings.cleanup.removed', { path: file.path })
    } catch (err: any) {
        error.value = err?.response?.data?.detail || t('settings.cleanup.failed')
    } finally {
        busy.value = false
    }
}

onMounted(refresh)
</script>

<template>
    <section class="space-y-4 rounded-lg border border-gray-700 bg-gray-800 p-6">
        <div class="flex flex-wrap items-center justify-between gap-3">
            <h2 class="text-lg font-semibold">{{ t('settings.cleanup.title') }}</h2>
            <button type="button" class="inline-flex items-center gap-2 rounded border border-gray-600 px-3 py-1.5" :disabled="busy" @click="refresh">
                <RefreshCw :size="15" /> {{ t('common.refresh') }}
            </button>
        </div>
        <p v-if="error" role="alert" class="text-red-300">{{ error }}</p>
        <p v-if="notice" role="status">{{ notice }}</p>
        <ul v-if="files.length" class="divide-y divide-gray-700">
            <li v-for="file in files" :key="file.id" class="flex flex-wrap items-center justify-between gap-3 py-3">
                <div class="min-w-0">
                    <p class="break-all font-mono text-sm">{{ file.path }}</p>
                    <p class="text-sm text-gray-400">{{ t('settings.cleanup.' + file.id) }} · {{ new Intl.NumberFormat(locale, { style: 'unit', unit: 'byte', unitDisplay: 'short' }).format(file.bytes) }}</p>
                </div>
                <button type="button" class="inline-flex items-center gap-2 rounded border border-red-400/50 px-3 py-1.5 text-red-300" :aria-label="t('settings.cleanup.remove') + ' ' + file.path" :disabled="busy || !!error" @click="remove(file)">
                    <Trash2 :size="15" /> {{ t('settings.cleanup.remove') }}
                </button>
            </li>
        </ul>
        <p v-else-if="!error" role="status">{{ busy ? t('common.loading') : t('settings.cleanup.empty') }}</p>
    </section>
</template>
