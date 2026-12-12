<script setup lang="ts">
import { ref, computed, watch, inject, type Ref } from 'vue'
import { listCodeEvidence, withdrawCodeEvidence } from '../lib/api'
import type { CodeEvidence, CodeEvidenceTarget } from '../lib/api'
import { groupEvidence } from '../lib/codeEvidence'
import type { EvidenceRow } from '../lib/codeEvidence'
import CodeEvidenceList from './CodeEvidenceList.vue'
import CodeEvidenceReader from './CodeEvidenceReader.vue'

const props = defineProps<{
    active: boolean
    vulnId: string
    vulnAliases?: string[]
    projectName?: string
    componentNames: string[]
    evidenceTargets?: Pick<CodeEvidenceTarget, 'component' | 'finding_uuid'>[]
    currentTeam?: string
    isReviewer?: boolean
    /** Finding UUIDs Dependency-Track currently reports for this vulnerability. */
    reportedFindingUuids?: string[]
    /** Bumped by the card after every save, so the list marks what it used. */
    refreshKey?: number
    focusEvidenceId?: string
}>()
const emit = defineEmits<{
    (e: 'evidence-loaded', records: CodeEvidence[]): void
    (e: 'apply-evidence', payload: { evidenceId: string; title: string; summary: string; state?: string; justification?: string }): void
}>()

const sessionUser = inject<Ref<{ username?: string } | null> | null>('user', null)
const currentUsername = computed(() => String(sessionUser?.value?.username || ''))
const agentEvidence = ref<CodeEvidence[]>([])
const evidenceLoading = ref(false)
const showWithdrawn = ref(false)
const selectedAgentId = ref<string | null>(null)
watch([() => props.focusEvidenceId, agentEvidence], ([id]) => {
    if (id && agentEvidence.value.some(item => item.evidence_id === id)) selectedAgentId.value = id
})
const evidenceBusy = ref(false)
let evidenceLoadCounter = 0
const error = ref<string | null>(null)
const targetLabel = computed(() => String(props.currentTeam || '').trim() || 'General')

const scopedAgentEvidence = computed(() => {
    if (props.evidenceTargets === undefined) return agentEvidence.value
    const findings = new Set(props.evidenceTargets.map(target => target.finding_uuid).filter(Boolean))
    return agentEvidence.value.filter(item => item.scope === 'vulnerability'
        || item.targets.some(target => Boolean(target.finding_uuid) && findings.has(target.finding_uuid)))
})
const visibleAgentEvidence = computed(() => scopedAgentEvidence.value.filter(item => showWithdrawn.value || !item.withdrawn))
const withdrawnCount = computed(() => scopedAgentEvidence.value.filter(item => item.withdrawn).length)

const evidenceGroups = computed(() => groupEvidence(visibleAgentEvidence.value,
    props.evidenceTargets?.map(target => target.component || '').filter(Boolean) ?? props.componentNames))
const loadAgentEvidence = async () => {
    const loadId = ++evidenceLoadCounter
    const projectName = String(props.projectName || '').trim()
    if (!projectName || (props.evidenceTargets === undefined && props.componentNames.length === 0)) {
        agentEvidence.value = []
        return
    }
    error.value = null
    evidenceLoading.value = true
    try {
        const listed = await listCodeEvidence(projectName, props.vulnId, {
            vuln_alias: [...(props.vulnAliases || [])],
            ...(props.evidenceTargets === undefined ? { component_name: [...props.componentNames] } : {}),
            include_withdrawn: true,
        })
        if (loadId !== evidenceLoadCounter) return
        agentEvidence.value = Array.isArray(listed?.items) ? listed.items : []
        emit('evidence-loaded', agentEvidence.value)
    } catch (err: any) {
        if (loadId !== evidenceLoadCounter) return
        error.value = err?.response?.data?.detail || err?.message || 'Unable to load code evidence.'
    } finally {
        if (loadId === evidenceLoadCounter) evidenceLoading.value = false
    }
}

watch(() => [props.projectName, props.vulnId, props.vulnAliases, props.refreshKey], () => {
    agentEvidence.value = []
    selectedAgentId.value = null
    void loadAgentEvidence()
}, { immediate: true })
watch(() => props.active, active => {
    if (active) void loadAgentEvidence()
})

const applyEvidenceRow = async (row: EvidenceRow, options: { useSuggestion: boolean; summary?: string }) => {
    const evidence = row.evidence
    if (!evidence || evidence.withdrawn) return
    emit('apply-evidence', {
        evidenceId: evidence.evidence_id,
        title: evidence.title,
        summary: options.summary || '',
        ...(options.useSuggestion && evidence.suggested_state
            ? {
                state: evidence.suggested_state,
                ...(evidence.suggested_justification ? { justification: evidence.suggested_justification } : {}),
            }
            : {}),
    })
}

const withdrawEvidenceRow = async (row: EvidenceRow, reason: string) => {
    if (!row.evidence) return
    evidenceBusy.value = true
    error.value = null
    try {
        const updated = await withdrawCodeEvidence(row.evidence.evidence_id, reason)
        agentEvidence.value = agentEvidence.value.map(item => (
            item.evidence_id === updated.evidence_id ? { ...item, ...updated, applications: item.applications } : item
        ))
    } catch (err: any) {
        error.value = err?.response?.data?.detail || err?.message || 'Unable to withdraw the evidence.'
    } finally {
        evidenceBusy.value = false
    }
}

</script>

<template>
    <p v-if="error" role="alert">{{ error }}</p>
    <CodeEvidenceList :groups="evidenceGroups" :show-withdrawn="showWithdrawn" :withdrawn-count="withdrawnCount"
        :selected-key="selectedAgentId ? 'agent:' + selectedAgentId : null" :loading="evidenceLoading"
        @update:show-withdrawn="showWithdrawn = $event" @select="selectedAgentId = $event.id">
        <template #actions><button type="button" class="mosa-header-button" @click="loadAgentEvidence">Refresh</button></template>
        <template #reader="{ row }">
            <CodeEvidenceReader :row="row" :target-label="targetLabel" :current-user="currentUsername"
                :is-reviewer="isReviewer" :reported-finding-uuids="reportedFindingUuids" :busy="evidenceBusy"
                @apply="applyEvidenceRow(row, $event)" @withdraw="withdrawEvidenceRow(row, $event)"
                @attachments-change="loadAgentEvidence" @close="selectedAgentId = null" />
        </template>
    </CodeEvidenceList>
</template>
