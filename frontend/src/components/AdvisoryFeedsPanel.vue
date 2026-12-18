<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { RefreshCw, ScanSearch } from '@lucide/vue'
import {
    getAdvisoryFeeds, recheckUploadedProjects, runAdvisoryFeeds, type AdvisoryFeedStatus, type AdvisoryFeeds,
} from '../lib/api'
import { apiErrorDetail } from '../lib/apiError'
import { formatTimestamp } from '../lib/formatTimestamp'

const POLL_MS = 3000
const MAX_POLL_MS = 60_000

const { t, locale } = useI18n()
const feeds = ref<AdvisoryFeeds | null>(null)
const busy = ref(false)
// Two messages, because they end at different times: a failed load ends with
// the next load that works, a refused start with the next start.
const loadError = ref('')
const runError = ref('')
// The re-check of the projects mosa matches itself: its own state, because it
// does not read a feed and may be asked for while a sync runs.
const rechecking = ref(false)
const recheckMessage = ref('')
const recheckError = ref('')
let pollTimer: ReturnType<typeof setTimeout> | null = null
let failedLoads = 0

const rows = computed<AdvisoryFeedStatus[]>(() => feeds.value?.feeds ?? [])

// The units of one source (``nvd:2024``, ``nvd:modified``, ``osv:PyPI``) form a
// group. Units that share a store report the same count, so each store counts once.
interface FeedGroup {
    family: string
    attribution: string
    licence: string
    units: AdvisoryFeedStatus[]
    records: number
    lastSuccess: string | null
}

const groups = computed<FeedGroup[]>(() => {
    const byFamily = new Map<string, AdvisoryFeedStatus[]>()
    for (const feed of rows.value) {
        const family = feed.key.split(':')[0]
        byFamily.set(family, [...(byFamily.get(family) ?? []), feed])
    }
    return [...byFamily].map(([family, units]) => {
        const stores = new Map<string, number>()
        for (const unit of units) stores.set(unit.store ?? unit.key, unit.records)
        const successes = units.map(unit => unit.last_success).filter((stamp): stamp is string => !!stamp).sort()
        return {
            family,
            attribution: units[0].attribution,
            licence: units[0].licence,
            units,
            records: [...stores.values()].reduce((sum, count) => sum + count, 0),
            lastSuccess: successes.length ? successes[successes.length - 1] : null,
        }
    })
})

// The part of a unit's key after its source: ``2024`` for ``nvd:2024``.
const unitLabel = (feed: AdvisoryFeedStatus) => feed.key.slice(feed.key.indexOf(':') + 1)

function pillClass(feed: AdvisoryFeedStatus): string {
    const base = 'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs disabled:opacity-50 '
    if (!feed.enabled) return base + 'border-gray-600 text-gray-500'
    if (feed.status === 'failed') return base + 'border-red-500/60 bg-red-950/30 text-red-200 hover:bg-red-900/40'
    if (feed.status === 'ok') return base + 'border-emerald-500/50 bg-emerald-950/20 text-emerald-100 hover:bg-emerald-900/30'
    return base + 'border-gray-600 text-gray-300 hover:bg-gray-700'
}
const running = computed(() => feeds.value?.running === true)

const when = (stamp: string | null) => (stamp ? formatTimestamp(stamp, locale.value) : '—')

function statusLabel(feed: AdvisoryFeedStatus): string {
    if (!feed.enabled) return t('settings.feeds.status.disabled')
    return t(`settings.feeds.status.${feed.status}`)
}

async function load() {
    try {
        feeds.value = await getAdvisoryFeeds()
        loadError.value = ''
        failedLoads = 0
    } catch {
        loadError.value = t('settings.feeds.failed')
        failedLoads += 1
    }
}

async function run(key?: string) {
    if (busy.value || running.value) return
    busy.value = true
    runError.value = ''
    try {
        await runAdvisoryFeeds(key)
    } catch (err) {
        const reason = apiErrorDetail(err, err instanceof Error ? err.message : '')
        runError.value = t('settings.feeds.runFailed', { reason })
    }
    // Also after a refused start: it often means the state shown is out of date.
    await load()
    busy.value = false
}

async function recheck() {
    if (rechecking.value) return
    rechecking.value = true
    recheckMessage.value = ''
    recheckError.value = ''
    try {
        const result = await recheckUploadedProjects()
        recheckMessage.value = result.requested
            ? t('settings.feeds.recheckRequested', { count: result.requested })
            : t(result.already_requested ? 'settings.feeds.recheckWaiting' : 'settings.feeds.recheckNone')
    } catch (err) {
        const reason = apiErrorDetail(err, err instanceof Error ? err.message : '')
        recheckError.value = t('settings.feeds.recheckFailed', { reason })
    }
    rechecking.value = false
}

function stopPolling() {
    if (pollTimer) clearTimeout(pollTimer)
    pollTimer = null
}

// While a sync runs, the status is refreshed until it finishes. Each failed
// refresh doubles the wait, up to a minute: an expired session or a server
// that is down is not asked every three seconds.
function pollWhileRunning() {
    stopPolling()
    if (!running.value) return
    pollTimer = setTimeout(async () => {
        await load()
        // Null when the panel was closed or the sync ended during the load.
        if (pollTimer) pollWhileRunning()
    }, Math.min(POLL_MS * 2 ** failedLoads, MAX_POLL_MS))
}

watch(running, pollWhileRunning)
onMounted(load)
onBeforeUnmount(stopPolling)
</script>

<template>
    <section class="space-y-4 rounded-lg border border-gray-700 bg-gray-800 p-6 shadow-lg" data-testid="advisory-feeds-panel">
        <div class="flex flex-wrap items-start justify-between gap-3">
            <div>
                <h2 class="text-lg font-semibold">{{ t('settings.feeds.title') }}</h2>
                <p class="mt-1 text-sm text-gray-400">{{ t('settings.feeds.intro') }}</p>
                <p v-if="feeds" class="mt-1 text-xs text-gray-500">
                    {{ t('settings.feeds.interval', { hours: feeds.interval_hours }) }}
                </p>
            </div>
            <div class="flex flex-wrap gap-2">
                <button
                    type="button"
                    data-testid="advisory-recheck"
                    class="inline-flex items-center gap-2 rounded border border-gray-600 px-3 py-1.5 text-sm text-gray-100 hover:bg-gray-700 disabled:opacity-50"
                    :disabled="rechecking"
                    @click="recheck"
                >
                    <ScanSearch :size="14" aria-hidden="true" />
                    {{ t('settings.feeds.recheck') }}
                </button>
                <button
                    type="button"
                    data-testid="advisory-run-all"
                    class="inline-flex items-center gap-2 rounded border border-gray-600 px-3 py-1.5 text-sm text-gray-100 hover:bg-gray-700 disabled:opacity-50"
                    :disabled="busy || running"
                    @click="run()"
                >
                    <RefreshCw :size="14" :class="{ 'animate-spin': running }" />
                    {{ running ? t('settings.feeds.running') : t('settings.feeds.runAll') }}
                </button>
            </div>
        </div>

        <p class="text-xs text-gray-500">{{ t('settings.feeds.recheckHint') }}</p>

        <p v-for="message in [loadError, runError, recheckError].filter(Boolean)" :key="message" role="alert"
            class="rounded border border-red-700 bg-red-950/40 p-3 text-sm text-red-200">{{ message }}</p>
        <p v-if="recheckMessage" role="status" data-testid="advisory-recheck-message"
            class="rounded border border-gray-600 bg-gray-900/40 p-3 text-sm text-gray-200">{{ recheckMessage }}</p>

        <div v-for="group in groups" :key="group.family" class="space-y-3 rounded border border-gray-700 p-4" :data-testid="`advisory-family-${group.family}`">
            <div class="flex flex-wrap items-start justify-between gap-3">
                <div>
                    <div class="font-mono text-gray-100">{{ group.family.toUpperCase() }}</div>
                    <div class="text-xs text-gray-500">{{ group.attribution }}</div>
                    <div class="max-w-xl text-xs text-gray-500">{{ group.licence }}</div>
                </div>
                <div class="text-right text-sm">
                    <div class="tabular-nums text-gray-200" :data-testid="`advisory-family-records-${group.family}`">{{ t('settings.feeds.recordCount', { count: group.records }) }}</div>
                    <div class="text-xs text-gray-400">{{ t('settings.feeds.lastSynced') }}: {{ when(group.lastSuccess) }}</div>
                </div>
            </div>

            <!-- One source: its details are shown here. -->
            <template v-if="group.units.length === 1">
                <div v-for="feed in group.units" :key="feed.key" :data-testid="`advisory-feed-${feed.key}`" class="flex flex-wrap items-start justify-between gap-3 text-sm">
                    <div class="space-y-1">
                        <span>{{ statusLabel(feed) }}</span>
                        <span v-if="feed.mode" class="ml-2 text-gray-400">{{ t(`settings.feeds.mode.${feed.mode}`) }}</span>
                        <div v-if="feed.last_error" class="max-w-xs break-words text-xs text-red-300">{{ t('settings.feeds.error', { error: feed.last_error }) }}</div>
                        <div v-if="feed.note" class="max-w-xs break-words text-xs text-gray-500">{{ t('settings.feeds.note', { note: feed.note }) }}</div>
                    </div>
                    <button
                        type="button"
                        :data-testid="`advisory-run-${feed.key}`"
                        class="rounded border border-gray-600 px-2 py-1 text-xs text-gray-100 hover:bg-gray-700 disabled:opacity-50"
                        :disabled="!feed.enabled || busy || running"
                        @click="run(feed.key)"
                    >
                        {{ t('settings.feeds.run') }}
                    </button>
                </div>
            </template>

            <!-- Several units: one pill each, with its status. -->
            <template v-else>
                <div class="flex flex-wrap gap-2">
                    <span v-for="feed in group.units" :key="feed.key" :data-testid="`advisory-feed-${feed.key}`" class="contents">
                        <button
                            type="button"
                            :data-testid="`advisory-run-${feed.key}`"
                            :class="pillClass(feed)"
                            :title="`${statusLabel(feed)}${feed.last_success ? ' · ' + when(feed.last_success) : ''}${feed.last_error ? ' · ' + feed.last_error : ''}`"
                            :disabled="!feed.enabled || busy || running"
                            @click="run(feed.key)"
                        >
                            <span class="font-mono">{{ unitLabel(feed) }}</span>
                        </button>
                    </span>
                </div>
                <ul v-if="group.units.some(feed => feed.last_error)" class="space-y-1 text-xs text-red-300">
                    <li v-for="feed in group.units.filter(feed => feed.last_error)" :key="feed.key">
                        {{ unitLabel(feed) }}: {{ t('settings.feeds.error', { error: feed.last_error }) }}
                    </li>
                </ul>
            </template>
        </div>
    </section>
</template>
