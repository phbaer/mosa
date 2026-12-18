<script setup lang="ts">
import { useAssessmentIdentity } from '../lib/assessmentIdentity'

import { computed, ref, watch } from 'vue'
import { History, RefreshCw } from '@lucide/vue'
import { getAssessmentHistory } from '../lib/api'
import type { AssessmentRevision } from '../lib/api'
import type { Instance } from '../types'
import { readTeamChangesRequests, stripTeamChangesRequests } from '../lib/assessmentChanges'
import { usePageExternalSystem } from '../lib/projectExternalSystem'

const displayIdentity = useAssessmentIdentity()

const props = defineProps<{
    standalone?: boolean
    instances: Instance[]
    /** Bumped by the parent after a save, a clear, or conflict resolution. */
    refreshKey?: number
}>()

/** Loading every finding of a very large vulnerability would be slow. */
const MAX_FINDINGS = 30

const ORIGIN_LABELS: Record<string, string> = {
    'individual-assessment': 'Saved',
    'assessment-approval': 'Approved',
    'mcp-assessment': 'Saved by an agent',
    'bulk-workflow': 'Bulk change',
    'assessment-deletion': 'Cleared',
    'assessment-changes-requested': 'Changes requested',
    'assessment-changes-resubmitted': 'Resubmitted for review',
    'assessment-changes-withdrawn': 'Request withdrawn',
    'export-discarded': 'Export discarded, previous value restored',
    'conflict-resolution': 'Conflict resolved',
    'before-history': 'Before history was kept',
    'user': 'Saved',
}

// A change that came in from the project's external system. A project mosa
// holds itself has none, so no such revision is expected; one is not put down
// to a system.
const externalSystem = usePageExternalSystem()
const originLabel = (origin: string): string => {
    if (origin === 'import') return externalSystem.value ? `Changed in ${externalSystem.value}` : 'Changed outside mosa'
    return ORIGIN_LABELS[origin] || origin
}

interface HistoryEntry {
    key: string
    created_at: string
    author: string | null
    origin: string
    analysisState: string
    analysisDetails: string
    isSuppressed: boolean
    approvals: NonNullable<AssessmentRevision['approvals']>
    withdrawn_approvals: NonNullable<AssessmentRevision['withdrawn_approvals']>
    pendingEvidenceRevision?: number
    findings: string[]
}

const open = ref(!!props.standalone)
let request = 0
const loading = ref(false)
const error = ref('')
const entries = ref<HistoryEntry[]>([])
const loadedFindings = ref(0)
const expanded = ref<Set<string>>(new Set())

const eligible = computed(() => props.instances.filter(instance =>
    instance.project_uuid && instance.component_uuid && instance.vulnerability_uuid))
const remainingFindings = computed(() => Math.max(0, eligible.value.length - loadedFindings.value))

const findingLabel = (instance: Instance): string =>
    [instance.project_version, [instance.component_name, instance.component_version].filter(Boolean).join('@')]
        .filter(Boolean)
        .join(' · ')

const formatDate = (value: string): string => new Date(value).toLocaleString()

const load = async (append = false) => {
    const sequence = ++request
    loading.value = true
    error.value = ''
    try {
        const offset = append ? loadedFindings.value : 0
        const targets = eligible.value.slice(offset, offset + MAX_FINDINGS)
        const histories = await Promise.all(targets.map(async instance => ({
            label: findingLabel(instance),
            revisions: await getAssessmentHistory({
                project_uuid: instance.project_uuid,
                component_uuid: instance.component_uuid,
                vulnerability_uuid: instance.vulnerability_uuid as string,
            }),
        })))
        // One save usually writes the same value to every finding at the
        // same instant; show that as one entry.
        if (sequence !== request) return
        const merged = new Map(append ? entries.value.map(entry => [entry.key, entry] as const) : [])
        for (const history of histories) {
            for (const [index, revision] of history.revisions.entries()) {
                // The server can compare the oldest row with its hidden predecessor.
                // Older servers only supply snapshots inside the visible window.
                const prior = history.revisions[index + 1]?.approvals || []
                const approvals = revision.new_approvals ?? (revision.approvals || []).filter(approval => !prior.some(previous =>
                    previous.team.toLowerCase() === approval.team.toLowerCase()
                    && previous.reviewer === approval.reviewer && previous.reviewed_at_ms === approval.reviewed_at_ms))
                const pendingEvidenceRevision = revision.evidence_provenance_incomplete ? revision.revision : undefined
                const key = [
                    pendingEvidenceRevision,
                    revision.created_at,
                    revision.author || '',
                    revision.origin,
                    revision.analysisState,
                    revision.isSuppressed,
                    revision.analysisDetails,
                    JSON.stringify(approvals),
                    JSON.stringify(revision.withdrawn_approvals || []),
                ].join('\u0000')
                const existing = merged.get(key)
                if (existing) {
                    existing.findings.push(history.label)
                } else {
                    merged.set(key, {
                        key,
                        created_at: revision.created_at,
                        author: revision.author,
                        origin: revision.origin,
                        analysisState: revision.analysisState,
                        analysisDetails: revision.analysisDetails,
                        isSuppressed: revision.isSuppressed,
                        pendingEvidenceRevision,
                        approvals,
                        withdrawn_approvals: revision.withdrawn_approvals || [],
                        findings: [history.label],
                    })
                }
            }
        }
        entries.value = Array.from(merged.values())
            .sort((left, right) => right.created_at.localeCompare(left.created_at))
        loadedFindings.value = offset + targets.length
    } catch (err: any) {
        if (sequence !== request) return
        error.value = err?.response?.data?.detail || err?.message || 'Failed to load the history'
    } finally {
        if (sequence === request) loading.value = false
    }
}

const toggleOpen = () => {
    open.value = !open.value
    if (open.value) load()
}

const toggleEntry = (key: string) => {
    const next = new Set(expanded.value)
    if (next.has(key)) next.delete(key)
    else next.add(key)
    expanded.value = next
}

watch([() => props.refreshKey, () => eligible.value.map(i => [i.project_uuid, i.component_uuid, i.vulnerability_uuid].join('/')).join('|')], () => {
    entries.value = []
    loadedFindings.value = 0
    expanded.value = new Set()
    if (open.value) load()
}, { immediate: true })
</script>

<template>
    <div data-testid="assessment-history">
        <div class="flex flex-wrap items-center gap-2">
            <button
                type="button"
                class="inline-flex items-center gap-2 rounded border border-gray-600 bg-gray-800 px-3 py-1.5 text-xs font-semibold text-gray-200 hover:bg-gray-700"
                :aria-expanded="open"
                v-if="!standalone"
                data-testid="assessment-history-toggle"
                @click="toggleOpen"
            >
                <History :size="14" aria-hidden="true" />
                {{ open ? 'Hide history' : 'Show history' }}
            </button>
            <button
                v-if="open"
                type="button"
                class="inline-flex items-center gap-1 rounded border border-gray-700 px-2 py-1.5 text-xs text-gray-400 hover:bg-gray-800 disabled:opacity-50"
                :disabled="loading"
                aria-label="Reload history"
                @click="load()"
            >
                <RefreshCw :size="12" :class="{ 'animate-spin': loading }" aria-hidden="true" />
            </button>
            <span v-if="open && loadedFindings && remainingFindings" class="text-xs text-amber-300" data-testid="assessment-history-truncated">
                Showing the first {{ loadedFindings }} of {{ eligible.length }} findings.
                <button type="button" class="ml-1 text-cyan-300 underline" :disabled="loading" @click="load(true)">
                    Load {{ Math.min(remainingFindings, MAX_FINDINGS) }} more
                </button>
            </span>
        </div>

        <div v-if="open" class="mt-3">
            <p class="mb-2 text-xs text-gray-500">Latest 50 revisions per finding. Withdrawal causes come from recorded changes.</p>
            <p v-if="error" role="alert" class="rounded border border-red-800 bg-red-900/30 p-2 text-xs text-red-300">{{ error }}</p>
            <p v-if="loading && entries.length === 0" class="text-xs text-gray-500">Loading history…</p>
            <p v-else-if="!eligible.length" class="text-sm text-gray-400">No finding with a history identifier in this scope.</p>
            <p v-else-if="!error && entries.length === 0" class="text-xs text-gray-500" data-testid="assessment-history-empty">
                No recorded revisions for the {{ remainingFindings || loadedFindings !== instances.length ? 'loaded findings' : 'findings in this scope' }}.
            </p>
            <ol v-else-if="entries.length" class="divide-y divide-gray-700/60">
                <li
                    v-for="entry in entries"
                    :key="entry.key"
                    class="py-3"
                    data-testid="assessment-history-entry"
                >
                    <div class="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                        <span class="font-semibold text-gray-100">
                            {{ originLabel(entry.origin) }}
                            <span class="font-normal text-gray-400">
                                {{ entry.author ? `by ${displayIdentity(entry.author)}` : '' }}
                            </span>
                        </span>
                        <time class="text-gray-500" :datetime="entry.created_at">{{ formatDate(entry.created_at) }}</time>
                    </div>
                    <div class="mt-1 flex flex-wrap items-center gap-2 text-xs text-gray-400">
                        <span class="rounded bg-gray-800 px-1.5 py-0.5 font-mono text-gray-200">{{ entry.analysisState }}</span>
                        <span v-if="entry.isSuppressed" class="rounded bg-gray-800 px-1.5 py-0.5">suppressed</span>
                        <span :title="entry.findings.join('\n')">
                            {{ entry.findings.length === eligible.length && eligible.length > 1
                                ? `all ${loadedFindings} findings`
                                : entry.findings.length === 1 ? entry.findings[0] : `${entry.findings.length} findings` }}
                        </span>
                        <button
                            type="button"
                            class="ml-auto rounded border border-gray-700 px-2 py-0.5 text-gray-300 hover:bg-gray-800"
                            :aria-expanded="expanded.has(entry.key)"
                            data-testid="assessment-history-entry-toggle"
                            @click="toggleEntry(entry.key)"
                        >
                            {{ expanded.has(entry.key) ? 'Hide text' : 'Show text' }}
                        </button>
                    </div>
                    <p v-if="entry.pendingEvidenceRevision !== undefined" role="status"
                       class="mt-2 text-xs text-amber-200" data-testid="history-evidence-pending">
                        Evidence links pending for revision {{ entry.pendingEvidenceRevision }}.
                        mosa retries automatically. Reload history before handoff.
                    </p>
                    <ul v-if="entry.approvals.length || entry.withdrawn_approvals.length" class="mt-2 space-y-1 text-xs" aria-label="Approval history">
                        <li v-for="(approval, index) in entry.approvals" :key="`approved-${index}`" class="text-gray-300" data-testid="history-approval">
                            {{ approval.team === 'General' ? 'Global' : approval.team }} · Approved by {{ displayIdentity(approval.reviewer) }}
                            <time v-if="approval.reviewed_at_ms" :datetime="new Date(approval.reviewed_at_ms).toISOString()"> · {{ formatDate(new Date(approval.reviewed_at_ms).toISOString()) }}</time>
                            <span v-else> · Approval time not recorded</span>
                        </li>
                        <li v-for="(approval, index) in entry.withdrawn_approvals" :key="`withdrawn-${index}`" class="text-amber-200" data-testid="history-withdrawn-approval">
                            {{ approval.team === 'General' ? 'Global' : approval.team }} · Approval by {{ displayIdentity(approval.reviewer) }} withdrawn
                            <span v-if="approval.reviewed_at_ms"> (approved {{ formatDate(new Date(approval.reviewed_at_ms).toISOString()) }})</span>
                            · {{ approval.reason }}
                        </li>
                    </ul>
                    <div v-if="expanded.has(entry.key)" class="mt-2 space-y-2">
                        <p
                            v-for="request in readTeamChangesRequests(entry.analysisDetails)"
                            :key="request.team"
                            class="whitespace-pre-wrap break-words text-xs text-amber-200"
                        ><strong>{{ request.team }}</strong> · {{ displayIdentity(request.reviewer) }} · {{ request.rationale }}</p>
                        <pre
                            class="max-h-64 overflow-auto whitespace-pre-wrap border-l-2 border-gray-700 pl-3 text-xs text-gray-300"
                        >{{ stripTeamChangesRequests(entry.analysisDetails) || '(No assessment text)' }}</pre>
                    </div>
                </li>
            </ol>
        </div>
    </div>
</template>
