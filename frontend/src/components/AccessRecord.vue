<script setup lang="ts">
// The record of who changed access to mosa, and when (ADR 0042). Loaded
// when opened: it is for review, not for every visit of the Users tab.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { getAccessAudit, type AccessAuditEntry } from '../lib/api'

const { t, te, locale } = useI18n()
const entries = ref<AccessAuditEntry[] | null>(null)
const error = ref('')
const loading = ref(false)
const format = computed(() => new Intl.DateTimeFormat(locale.value, { dateStyle: 'medium', timeStyle: 'short' }))

async function load() {
    loading.value = true
    error.value = ''
    try {
        entries.value = await getAccessAudit()
    } catch (err: any) {
        error.value = err?.response?.data?.detail || t('access.failed')
    } finally {
        loading.value = false
    }
}

function onToggle(event: Event) {
    if ((event.target as HTMLDetailsElement).open) void load()
}

function action(entry: AccessAuditEntry): string {
    const key = `access.actions.${entry.action}`
    return te(key) ? t(key) : entry.action
}

function detail(entry: AccessAuditEntry): string {
    const value = entry.detail
    if (entry.action === 'blocked' && typeof value.reason === 'string') return value.reason
    if (entry.action === 'access_mode') return String(value.mode ?? '')
    if (entry.action === 'upgrade_grant' && Array.isArray(value.granted)) return String(value.granted.length)
    // A group's entries name the role itself (ADR 0042 step 2).
    if (entry.action.startsWith('group_')) {
        const role = value.after ?? value.before
        return typeof role === 'string' ? role : ''
    }
    const after = value.after as { role?: string } | undefined
    return after?.role ?? ''
}
</script>

<template>
    <details class="my-4 rounded-lg border border-gray-700 p-3" data-testid="access-record" @toggle="onToggle">
        <summary class="cursor-pointer text-sm">{{ t('access.record') }}</summary>
        <p v-if="loading" role="status" class="mt-2 text-sm text-gray-400">{{ t('common.loading') }}</p>
        <p v-else-if="error" role="alert" class="mt-2 text-sm text-red-300">{{ error }}</p>
        <p v-else-if="entries && !entries.length" class="mt-2 text-sm text-gray-400">{{ t('access.recordEmpty') }}</p>
        <ul v-else-if="entries" class="mt-2 space-y-1 text-sm">
            <li v-for="entry in entries" :key="entry.id" class="flex flex-wrap gap-x-2">
                <time class="text-gray-400" :datetime="entry.occurred_at">{{ format.format(new Date(entry.occurred_at)) }}</time>
                <span class="font-medium">{{ entry.actor }}</span>
                <span>{{ action(entry) }}</span>
                <span v-if="entry.subject" class="font-medium">{{ entry.subject }}</span>
                <span v-if="detail(entry)" class="text-gray-400">· {{ detail(entry) }}</span>
            </li>
        </ul>
    </details>
</template>
