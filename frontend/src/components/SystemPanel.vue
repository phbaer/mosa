<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
    getSystemOverview, saveVacuumPolicy, setTimerInterval, vacuumDatabase,
    type ManagedDatabaseStats, type RebuildResult, type SystemOverview, type SystemTimer,
} from '../lib/api'

const { t } = useI18n()
const data = ref<SystemOverview>()
const busy = ref(false)
const error = ref('')
const message = ref('')
// Interval drafts per timer name; the saved value is what the server reports.
const drafts = reactive<Record<string, number>>({})
const policy = reactive({ enabled: true, intervalHours: 168, minFreePercent: 20, maxSizeMb: 1024 })

const timers = computed(() => data.value?.timers ?? [])
const databases = computed(() => data.value?.databases ?? [])

function formatBytes(bytes: number): string {
    const units = ['B', 'KB', 'MB', 'GB', 'TB']
    let value = bytes
    let index = 0
    while (value >= 1024 && index < units.length - 1) {
        value /= 1024
        index += 1
    }
    return `${value.toFixed(index ? 1 : 0)} ${units[index]}`
}

function formatSeconds(seconds: number): string {
    if (seconds <= 0) return t('settings.system.off')
    if (seconds % 86400 === 0) return `${seconds / 86400} ${t('settings.system.units.day')}`
    if (seconds % 3600 === 0) return `${seconds / 3600} ${t('settings.system.units.hour')}`
    if (seconds % 60 === 0) return `${seconds / 60} ${t('settings.system.units.minute')}`
    return `${seconds} ${t('settings.system.units.second')}`
}

function formatTime(value: string | null): string {
    return value ? new Date(value).toLocaleString() : t('settings.system.never')
}

function statusLabel(status: string): string {
    return t(`settings.system.status.${status}`)
}

function rebuildLabel(result: RebuildResult | null): string {
    if (!result) return t('settings.system.never')
    const when = formatTime(result.finished_at ?? result.started_at)
    if (result.status === 'ok' && result.bytes_before !== undefined && result.bytes_after !== undefined) {
        return `${statusLabel('ok')} · ${when} · ${formatBytes(result.bytes_before)} → ${formatBytes(result.bytes_after)}`
    }
    return `${statusLabel(result.status)} · ${when}${result.error ? ` · ${result.error}` : ''}`
}

function apiError(err: any, fallback: string): string {
    const detail = err?.response?.data?.detail
    return typeof detail === 'string' ? detail : fallback
}

function fillDrafts(list: SystemTimer[]) {
    for (const timer of list) drafts[timer.name] = timer.effective_seconds
}

function fillPolicy(value: SystemOverview['vacuum_policy']) {
    policy.enabled = value.enabled
    policy.intervalHours = value.interval_hours
    policy.minFreePercent = Math.round(value.min_free_ratio * 100)
    policy.maxSizeMb = value.max_size_mb
}

async function run(action: () => Promise<void>, fallback: string) {
    if (busy.value) return
    busy.value = true
    error.value = ''
    message.value = ''
    try {
        await action()
    } catch (err: any) {
        error.value = apiError(err, fallback)
    } finally {
        busy.value = false
    }
}

async function load() {
    data.value = await getSystemOverview()
    fillDrafts(data.value.timers)
    fillPolicy(data.value.vacuum_policy)
}

async function applyInterval(timer: SystemTimer, seconds: number | null) {
    const saved = await setTimerInterval(timer.name, seconds)
    if (data.value) {
        data.value.timers = data.value.timers.map((row) => (row.name === saved.name ? saved : row))
    }
    drafts[timer.name] = saved.effective_seconds
    message.value = t('settings.system.saved')
}

async function savePolicy() {
    const saved = await saveVacuumPolicy({
        enabled: policy.enabled,
        interval_hours: Number(policy.intervalHours),
        min_free_ratio: Number(policy.minFreePercent) / 100,
        max_size_mb: Number(policy.maxSizeMb),
    })
    if (data.value) data.value.vacuum_policy = saved
    fillPolicy(saved)
    message.value = t('settings.system.saved')
}

async function vacuum(database: ManagedDatabaseStats) {
    const result = await vacuumDatabase(database.key)
    message.value = `${database.label} · ${rebuildLabel(result)}`
    await load()
}

onMounted(() => run(load, t('settings.system.failed')))
</script>

<template>
    <section class="space-y-6 rounded-lg border border-gray-700 bg-gray-800 p-6">
        <header class="flex flex-wrap items-center justify-between gap-2">
            <h2 class="text-lg font-semibold">{{ t('settings.system.title') }}</h2>
            <button type="button" class="rounded border border-gray-600 px-3 py-2"
                :disabled="busy" @click="run(load, t('settings.system.failed'))">
                {{ t('common.refresh') }}
            </button>
        </header>
        <p v-if="error" role="alert" class="text-red-300">{{ error }}</p>
        <p v-if="message" role="status">{{ message }}</p>
        <p v-if="busy" role="status">{{ t('common.loading') }}</p>
        <p v-if="data?.access_mode === 'open'" role="alert" data-testid="system-open-access"
            class="rounded border border-amber-400/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-100">{{ t('access.openMode') }}</p>

        <section v-if="data" class="space-y-2" data-testid="system-process">
            <h3 class="font-semibold">{{ t('settings.system.process') }}</h3>
            <dl class="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
                <dt>{{ t('settings.system.version') }}</dt><dd>{{ data.process.version }}</dd>
                <dt>{{ t('settings.system.python') }}</dt><dd>{{ data.process.python }}</dd>
                <dt>{{ t('settings.system.pid') }}</dt><dd>{{ data.process.pid }}</dd>
                <dt>{{ t('settings.system.started') }}</dt><dd>{{ formatTime(data.process.started_at) }}</dd>
                <dt>{{ t('settings.system.uptime') }}</dt><dd>{{ formatSeconds(data.process.uptime_seconds) }}</dd>
            </dl>
        </section>

        <section v-if="timers.length" class="space-y-2" data-testid="system-timers">
            <h3 class="font-semibold">{{ t('settings.system.timers') }}</h3>
            <p class="text-sm text-gray-400">{{ t('settings.system.timersHelp') }}</p>
            <div class="overflow-x-auto">
                <table class="min-w-full text-left text-sm">
                    <thead>
                        <tr class="border-b border-gray-700">
                            <th class="py-2 pr-3">{{ t('settings.system.timer') }}</th>
                            <th class="py-2 pr-3">{{ t('settings.system.interval') }}</th>
                            <th class="py-2 pr-3">{{ t('settings.system.lastRun') }}</th>
                            <th class="py-2 pr-3">{{ t('settings.system.nextRun') }}</th>
                            <th class="py-2 pr-3">{{ t('settings.system.runs') }}</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr v-for="timer in timers" :key="timer.name" class="border-b border-gray-700/60 align-top"
                            :data-testid="`timer-${timer.name}`">
                            <td class="py-2 pr-3">
                                <div class="font-medium">{{ timer.label }}</div>
                                <div class="text-gray-400">{{ timer.description }}</div>
                            </td>
                            <td class="py-2 pr-3 whitespace-nowrap">
                                <p class="text-xs text-gray-400">
                                    {{ t('settings.system.range', { min: formatSeconds(timer.minimum_seconds), max: formatSeconds(timer.maximum_seconds) }) }}
                                </p>
                                <p>{{ formatSeconds(timer.effective_seconds) }}
                                    <span v-if="timer.override_seconds !== null" class="text-xs text-amber-300">
                                        ({{ t('settings.system.changed') }})
                                    </span>
                                </p>
                                <form v-if="timer.configurable" class="mt-1 flex items-center gap-2"
                                    @submit.prevent="run(() => applyInterval(timer, Number(drafts[timer.name])), t('settings.system.failed'))">
                                    <label class="sr-only" :for="`interval-${timer.name}`">{{ t('settings.system.seconds') }}</label>
                                    <input :id="`interval-${timer.name}`" v-model.number="drafts[timer.name]" type="number"
                                        :min="timer.minimum_seconds" :max="timer.maximum_seconds" step="1"
                                        class="w-28 rounded border border-gray-600 bg-gray-900 p-1" />
                                    <button type="submit" class="rounded border border-gray-600 px-2 py-1" :disabled="busy">
                                        {{ t('settings.system.save') }}
                                    </button>
                                    <button v-if="timer.override_seconds !== null" type="button"
                                        class="rounded border border-gray-600 px-2 py-1" :disabled="busy"
                                        @click="run(() => applyInterval(timer, null), t('settings.system.failed'))">
                                        {{ t('settings.system.useDefault') }}
                                    </button>
                                </form>
                                <p v-else class="mt-1 text-xs text-gray-400">{{ t('settings.system.notConfigurable') }}</p>
                            </td>
                            <td class="py-2 pr-3 whitespace-nowrap">
                                <p>{{ statusLabel(timer.last_status) }}</p>
                                <p class="text-xs text-gray-400">{{ formatTime(timer.last_finished_at) }}</p>
                                <p v-if="timer.last_error" class="text-xs text-red-300">{{ timer.last_error }}</p>
                            </td>
                            <td class="py-2 pr-3 whitespace-nowrap">{{ timer.next_due_at ? formatTime(timer.next_due_at) : t('settings.system.off') }}</td>
                            <td class="py-2 pr-3">{{ timer.runs }}<span v-if="timer.failures" class="text-red-300"> / {{ timer.failures }} {{ t('settings.system.failures') }}</span></td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </section>

        <section v-if="databases.length" class="space-y-2" data-testid="system-databases">
            <h3 class="font-semibold">{{ t('settings.system.databases') }}</h3>
            <p class="text-sm text-gray-400">{{ t('settings.system.databasesHelp') }}</p>
            <div class="overflow-x-auto">
                <table class="min-w-full text-left text-sm">
                    <thead>
                        <tr class="border-b border-gray-700">
                            <th class="py-2 pr-3">{{ t('settings.system.database') }}</th>
                            <th class="py-2 pr-3">{{ t('settings.system.size') }}</th>
                            <th class="py-2 pr-3">{{ t('settings.system.free') }}</th>
                            <th class="py-2 pr-3">{{ t('settings.system.entries') }}</th>
                            <th class="py-2 pr-3">{{ t('settings.system.lastVacuum') }}</th>
                            <th class="py-2 pr-3"></th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr v-for="database in databases" :key="database.key" class="border-b border-gray-700/60 align-top"
                            :data-testid="`database-${database.key}`">
                            <td class="py-2 pr-3">
                                <div class="font-medium">{{ database.label }}</div>
                                <div class="text-xs text-gray-400">{{ database.file }}
                                    <span v-if="database.journal_mode"> · {{ database.journal_mode }}</span>
                                </div>
                                <p v-if="database.error" class="text-xs text-red-300">{{ database.error }}</p>
                                <p v-if="!database.exists" class="text-xs text-gray-400">{{ t('settings.system.notCreated') }}</p>
                            </td>
                            <td class="py-2 pr-3 whitespace-nowrap">
                                {{ formatBytes(database.size_bytes) }}
                                <div v-if="database.wal_bytes" class="text-xs text-gray-400">
                                    {{ t('settings.system.wal') }} {{ formatBytes(database.wal_bytes) }}
                                </div>
                            </td>
                            <td class="py-2 pr-3 whitespace-nowrap">
                                <template v-if="database.exists && database.page_count !== undefined">
                                    {{ Math.round((database.free_ratio ?? 0) * 100) }}%
                                    <div class="text-xs text-gray-400">{{ formatBytes(database.reclaimable_bytes ?? 0) }}</div>
                                </template>
                                <template v-else>—</template>
                            </td>
                            <td class="py-2 pr-3">
                                <template v-if="database.exists">
                                    <div>{{ database.entries ?? 0 }}</div>
                                    <details class="text-xs text-gray-400">
                                        <summary class="cursor-pointer">{{ t('settings.system.tables', { n: database.tables.length }) }}</summary>
                                        <ul class="mt-1 space-y-0.5">
                                            <li v-for="table in database.tables" :key="table.name">{{ table.name }} · {{ table.rows }}</li>
                                        </ul>
                                    </details>
                                </template>
                                <template v-else>—</template>
                            </td>
                            <td class="py-2 pr-3 text-xs">{{ rebuildLabel(database.state) }}</td>
                            <td class="py-2 pr-3">
                                <button type="button" class="rounded border border-gray-600 px-2 py-1 whitespace-nowrap"
                                    :disabled="busy || !database.exists" @click="run(() => vacuum(database), t('settings.system.failed'))">
                                    {{ t('settings.system.vacuumNow') }}
                                </button>
                            </td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </section>

        <form v-if="data" class="space-y-3" data-testid="system-vacuum-policy"
            @submit.prevent="run(savePolicy, t('settings.system.failed'))">
            <h3 class="font-semibold">{{ t('settings.system.policy') }}</h3>
            <p class="text-sm text-gray-400">{{ t('settings.system.policyHelp') }}</p>
            <fieldset :disabled="busy" class="grid gap-3 sm:grid-cols-2">
                <label class="flex items-center gap-2 text-sm sm:col-span-2">
                    <input v-model="policy.enabled" type="checkbox" class="rounded border-gray-600 bg-gray-900" />
                    {{ t('settings.system.policyEnabled') }}
                </label>
                <label class="block text-sm">{{ t('settings.system.intervalHours') }}
                    <input v-model.number="policy.intervalHours" type="number" min="1" max="8760" step="1"
                        class="mt-1 block w-full rounded border border-gray-600 bg-gray-900 p-2" />
                </label>
                <label class="block text-sm">{{ t('settings.system.minFree') }}
                    <input v-model.number="policy.minFreePercent" type="number" min="0" max="95" step="1"
                        class="mt-1 block w-full rounded border border-gray-600 bg-gray-900 p-2" />
                </label>
                <label class="block text-sm">{{ t('settings.system.maxSizeMb') }}
                    <input v-model.number="policy.maxSizeMb" type="number" min="1" max="1000000" step="1"
                        class="mt-1 block w-full rounded border border-gray-600 bg-gray-900 p-2" />
                </label>
            </fieldset>
            <button type="submit" class="rounded border border-gray-600 px-3 py-2" :disabled="busy">
                {{ t('settings.system.save') }}
            </button>
        </form>

        <section v-if="data?.unmanaged_files.length" class="space-y-2" data-testid="system-unmanaged">
            <h3 class="font-semibold">{{ t('settings.system.unmanaged') }}</h3>
            <p class="text-sm text-gray-400">{{ t('settings.system.unmanagedHelp') }}</p>
            <ul class="space-y-1 text-sm">
                <li v-for="file in data.unmanaged_files" :key="file.path" class="break-all">
                    {{ file.path }} · {{ formatBytes(file.size_bytes) }} · {{ formatTime(file.modified_at) }}
                </li>
            </ul>
        </section>
    </section>
</template>
