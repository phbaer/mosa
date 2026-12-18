<script setup lang="ts">
import { projectLabelOfId } from '../lib/projectNames'
import { computed, onMounted, ref } from 'vue'
import { AlertTriangle, RefreshCw, Trash2, Upload } from '@lucide/vue'
import { useI18n } from 'vue-i18n'
import { discardExports, exportAssessments, getExportQueue, getExportTexts, type ExportTexts } from '../lib/api'
import type { ExportQueue, ExportQueueItem } from '../lib/api'
import { sourceWritesDisabled } from '../lib/sourceWritePolicy'

const queue = ref<ExportQueue | null>(null)
const exportDisabled = computed(() => sourceWritesDisabled.value || queue.value?.mode === 'disabled')
const { t, locale } = useI18n()
const loading = ref(false)
const exporting = ref('')
const error = ref('')
const notice = ref('')
const expanded = ref<Set<string>>(new Set())

const errorMessage = (err: any, fallback: string): string =>
    err?.response?.data?.detail || err?.message || fallback

const exportable = computed(() => queue.value?.pending || [])

/** After this many failed attempts an export is not going to fix itself. */
const STUCK_ATTEMPTS = 10
const failing = computed(() =>
    (queue.value?.pending || []).filter(item => item.status === 'error'))

const waitingSince = (item: ExportQueueItem): string => {
    const queued = new Date(item.queued_at).getTime()
    if (Number.isNaN(queued)) return ''
    const hours = Math.floor((Date.now() - queued) / 3_600_000)
    if (hours < 1) return t('exportQueue.waitingLessThanHour')
    if (hours < 48) return t('exportQueue.waitingHours', { hours })
    return t('exportQueue.waitingDays', { days: Math.floor(hours / 24) })
}

const failureHint = (item: ExportQueueItem): string => {
    if (!item.project_known) {
        return t('exportQueue.projectGoneHint')
    }
    if (item.attempts >= STUCK_ATTEMPTS) {
        return t('exportQueue.failedAttempts', { count: item.attempts })
    }
    return ''
}

const discard = async (items: ExportQueueItem[]) => {
    if (exporting.value || items.length === 0) return
    const confirmation = items.length === 1
        ? t('exportQueue.confirmDiscardSingle', { finding: items[0]!.vulnerability_id || t('exportQueue.finding') })
        : t('exportQueue.confirmDiscardMultiple', { count: items.length })
    if (!window.confirm(confirmation)) return
    exporting.value = items.length === 1 ? `discard:${items[0]!.update_id}` : 'discard:all'
    error.value = ''
    notice.value = ''
    try {
        const result = await discardExports(items.map(item => item.update_id))
        notice.value = t('exportQueue.discardedCount', { count: result.discarded })
        await load(true)
    } catch (err: any) {
        error.value = errorMessage(err, t('exportQueue.couldNotDiscard'))
    } finally {
        exporting.value = ''
    }
}

const statusLabel = (item: ExportQueueItem): string => {
    if (item.status === 'error') {
        if (exportDisabled.value) return t('exportQueue.lastAttemptFailed')
        return item.attempts >= STUCK_ATTEMPTS || !item.project_known ? t('exportQueue.stuck') : t('exportQueue.failedRetry')
    }
    return t('exportQueue.waiting')
}

const findingLabel = (item: ExportQueueItem): string => {
    // `project_name` is the project's ID; the row names it by its label.
    const project = [item.project_name && projectLabelOfId(item.project_name), item.project_version].filter(Boolean).join(' ')
    const component = [item.component_name, item.component_version].filter(Boolean).join('@')
    return [project || item.project_uuid, component || item.component_uuid].join(' · ')
}

const formatDate = (value: string | null): string =>
    value ? new Intl.DateTimeFormat(locale.value, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)) : ''

// The list carries no texts; an entry's are loaded when it is opened.
const texts = ref<Record<string, ExportTexts | 'loading' | 'failed'>>({})

const loadTexts = async (id: string) => {
    texts.value = { ...texts.value, [id]: 'loading' }
    try {
        texts.value = { ...texts.value, [id]: await getExportTexts(id) }
    } catch {
        texts.value = { ...texts.value, [id]: 'failed' }
    }
}

const textOf = (id: string, side: 'local' | 'source'): string => {
    const entry = texts.value[id]
    if (entry === undefined || entry === 'loading') return t('exportQueue.textLoading')
    if (entry === 'failed') return t('exportQueue.textLoadFailed')
    if (side === 'source' && !entry.source) return t('exportQueue.notKnown')
    return entry[side]?.analysisDetails || t('exportQueue.noDetails')
}

const toggle = (id: string) => {
    const next = new Set(expanded.value)
    if (next.has(id)) next.delete(id)
    else {
        next.add(id)
        void loadTexts(id)
    }
    expanded.value = next
}

const load = async (keepMessages = false) => {
    loading.value = true
    if (!keepMessages) {
        error.value = ''
        notice.value = ''
    }
    try {
        queue.value = await getExportQueue()
    } catch (err: any) {
        error.value = errorMessage(err, t('exportQueue.queueLoadFailed'))
    } finally {
        loading.value = false
    }
}

const runExport = async (item?: ExportQueueItem) => {
    if (exportDisabled.value || exporting.value) return
    exporting.value = item ? item.update_id : 'all'
    error.value = ''
    notice.value = ''
    try {
        const result = await exportAssessments(item ? [item.update_id] : undefined)
        const parts = [t('exportQueue.exportedCount', { count: result.exported })]
        if (result.dropped > 0) parts.push(t('exportQueue.droppedCount', { count: result.dropped }))
        const failed = result.failed
        if (failed.length > 0) parts.push(t('exportQueue.failedCount', { count: failed.length }))
        if (result.deferred?.length) parts.push(t('exportQueue.deferredCount', { count: result.deferred.length }))
        notice.value = parts.join(', ') + '.'
        if (failed.length > 0 && failed[0]?.error) error.value = failed[0].error
        // Reload the queue but keep the outcome of this export on screen.
        await load(true)
    } catch (err: any) {
        error.value = errorMessage(err, t('exportQueue.exportFailed'))
    } finally {
        exporting.value = ''
    }
}

onMounted(() => load())
</script>

<template>
    <div class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg" data-testid="export-queue-panel">
        <div class="mb-4 flex items-start justify-between gap-4">
            <div>
                <h3 class="text-xl font-bold text-gray-200 flex items-center gap-2">
                    <Upload :size="18" aria-hidden="true" />
                    {{ t('exportQueue.title') }}
                </h3>
                <p v-if="queue" class="mt-1 text-sm text-gray-400" data-testid="export-mode">
                    <template v-if="exportDisabled">
                        {{ t('exportQueue.disabledMode') }}
                    </template>
                    <template v-else-if="queue.mode === 'manual'">
                        {{ t('exportQueue.manualMode') }}
                    </template>
                    <template v-else>
                        {{ t('exportQueue.automaticMode') }}
                    </template>
                </p>
            </div>
            <div class="flex shrink-0 items-center gap-2">
                <button
                    type="button"
                    class="inline-flex items-center gap-2 rounded border border-gray-600 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-700 disabled:opacity-50"
                    :disabled="loading"
                    @click="load()"
                >
                    <RefreshCw :size="14" :class="{ 'animate-spin': loading }" aria-hidden="true" />
                    {{ t('exportQueue.refresh') }}
                </button>
                <button
                    v-if="failing.length > 0"
                    type="button"
                    class="inline-flex items-center gap-2 rounded border border-red-800 px-3 py-1.5 text-xs font-bold text-red-200 hover:bg-red-950/60 disabled:cursor-not-allowed disabled:opacity-50"
                    :disabled="exporting !== ''"
                    data-testid="export-discard-failing"
                    @click="discard(failing)"
                >
                    <Trash2 :size="14" aria-hidden="true" />
                    {{ t('exportQueue.discardFailing', { count: failing.length }) }}
                </button>
                <button
                    type="button"
                    class="inline-flex items-center gap-2 rounded bg-blue-600 px-3 py-1.5 text-xs font-bold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
                    :disabled="exportDisabled || exportable.length === 0 || exporting !== ''"
                    data-testid="export-all"
                    @click="runExport()"
                >
                    <Upload :size="14" aria-hidden="true" />
                    {{ exportDisabled ? t('exportQueue.exportDisabled') : exporting === 'all' ? t('exportQueue.exporting') : t('exportQueue.exportAll', { count: exportable.length }) }}
                </button>
            </div>
        </div>

        <div v-if="notice" role="status" class="mb-4 p-3 bg-green-900/30 border border-green-800 text-green-300 rounded text-sm" data-testid="export-notice">
            {{ notice }}
        </div>
        <div v-if="error" role="alert" class="mb-4 p-3 bg-red-900/30 border border-red-800 text-red-400 rounded text-sm">
            {{ error }}
        </div>

        <p v-if="loading && !queue" class="text-sm text-gray-400">{{ t('exportQueue.loading') }}</p>
        <p v-else-if="queue && queue.pending.length === 0" class="text-sm text-gray-400" data-testid="export-empty">
            {{ t('exportQueue.empty') }}
        </p>

        <div v-else-if="queue" class="overflow-x-auto">
            <table class="w-full text-left text-sm text-gray-300">
                <thead class="text-xs uppercase text-gray-500">
                    <tr>
                        <th class="py-2 pr-4">{{ t('exportQueue.vulnerability') }}</th>
                        <th class="py-2 pr-4">{{ t('exportQueue.finding') }}</th>
                        <th class="py-2 pr-4">{{ t('exportQueue.change') }}</th>
                        <th class="py-2 pr-4">{{ t('exportQueue.by') }}</th>
                        <th class="py-2 pr-4">{{ t('exportQueue.status') }}</th>
                        <th class="py-2"><span class="sr-only">{{ t('exportQueue.actions') }}</span></th>
                    </tr>
                </thead>
                <tbody>
                    <template v-for="item in queue.pending" :key="item.update_id">
                        <tr class="border-t border-gray-700 align-top" data-testid="export-row">
                            <td class="py-2 pr-4 font-medium text-gray-100">
                                {{ item.vulnerability_id || item.vulnerability_uuid }}
                            </td>
                            <td class="py-2 pr-4">
                                {{ findingLabel(item) }}
                                <span v-if="!item.project_known" class="block text-xs text-amber-300" data-testid="export-project-gone">
                                    {{ item.project_name ? t('exportQueue.projectDeleted') : t('exportQueue.unknownProjectDeleted') }}<template v-if="item.project_last_seen_at">, {{ t('exportQueue.lastSeen', { date: formatDate(item.project_last_seen_at) }) }}</template>
                                </span>
                            </td>
                            <td class="py-2 pr-4 whitespace-nowrap">
                                <span class="text-gray-500">{{ item.source?.analysisState ?? 'unknown' }}</span>
                                →
                                <span class="text-gray-100">{{ item.local.analysisState }}</span>
                            </td>
                            <td class="py-2 pr-4">
                                {{ item.author || t('exportQueue.unknown') }}
                                <span class="block text-xs text-gray-500">{{ formatDate(item.updated_at) }}</span>
                            </td>
                            <td class="py-2 pr-4">
                                <span
                                    :class="item.status === 'error' ? 'text-red-400' : 'text-gray-300'"
                                >{{ statusLabel(item) }}</span>
                                <span class="block text-xs text-gray-500">
                                    {{ waitingSince(item) }}<template v-if="item.attempts > 0"> · {{ item.attempts }} {{ t(item.attempts === 1 ? 'exportQueue.attempt' : 'exportQueue.attempts') }}</template>
                                </span>
                            </td>
                            <td class="py-2 text-right whitespace-nowrap">
                                <button
                                    type="button"
                                    class="mr-2 rounded border border-gray-600 px-2 py-1 text-xs text-gray-300 hover:bg-gray-700"
                                    :aria-expanded="expanded.has(item.update_id)"
                                    data-testid="export-toggle"
                                    @click="toggle(item.update_id)"
                                >
                                    {{ t(expanded.has(item.update_id) ? 'exportQueue.hideText' : 'exportQueue.showText') }}
                                </button>
                                <button
                                    type="button"
                                    class="mr-2 rounded border border-blue-700 px-2 py-1 text-xs text-blue-200 hover:bg-blue-900/40 disabled:opacity-50"
                                    :disabled="exportDisabled || exporting !== ''"
                                    data-testid="export-one"
                                    @click="runExport(item)"
                                >
                                    {{ exportDisabled ? t('exportQueue.disabled') : exporting === item.update_id ? t('exportQueue.exporting') : t('exportQueue.export') }}
                                </button>
                                <button
                                    type="button"
                                    class="rounded border border-red-900 px-2 py-1 text-xs text-red-300 hover:bg-red-950/60 disabled:opacity-50"
                                    :disabled="exporting !== ''"
                                    :aria-label="t('exportQueue.confirmDiscardSingle', { finding: item.vulnerability_id || t('exportQueue.finding') })"
                                    data-testid="export-discard"
                                    @click="discard([item])"
                                >
                                    {{ t(exporting === `discard:${item.update_id}` ? 'exportQueue.discarding' : 'exportQueue.discard') }}
                                </button>
                            </td>
                        </tr>
                        <tr v-if="item.last_error || failureHint(item)" class="border-t border-gray-800" data-testid="export-failure">
                            <td colspan="6" class="pb-2 text-xs">
                                <p v-if="failureHint(item)" class="flex items-center gap-1.5 text-amber-300">
                                    <AlertTriangle :size="12" aria-hidden="true" />
                                    {{ failureHint(item) }}
                                </p>
                                <p v-if="item.last_error" class="mt-1 whitespace-pre-wrap break-words font-mono text-xs text-red-300/90">{{ item.last_error }}</p>
                            </td>
                        </tr>
                        <tr v-if="expanded.has(item.update_id)" class="border-t border-gray-800" data-testid="export-detail">
                            <td colspan="6" class="pb-3">
                                <div class="grid gap-3 md:grid-cols-2">
                                    <div>
                                        <h5 class="mb-1 text-xs font-bold uppercase text-gray-500">{{ t('exportQueue.sourceValue') }}</h5>
                                        <pre class="max-h-48 overflow-auto whitespace-pre-wrap rounded border border-gray-700 bg-gray-900 p-2 text-xs text-gray-300">{{ textOf(item.update_id, 'source') }}</pre>
                                    </div>
                                    <div>
                                        <h5 class="mb-1 text-xs font-bold uppercase text-gray-500">{{ t('exportQueue.localValue') }}</h5>
                                        <pre class="max-h-48 overflow-auto whitespace-pre-wrap rounded border border-gray-700 bg-gray-900 p-2 text-xs text-gray-100">{{ textOf(item.update_id, 'local') }}</pre>
                                    </div>
                                </div>
                            </td>
                        </tr>
                    </template>
                </tbody>
            </table>
        </div>
    </div>
</template>
