<script setup lang="ts">
import { computed } from 'vue'
import type { GroupedVuln } from '../types'
import { scoreSeverity, type VulnListItem } from '../lib/vulnListIndex'
import { savedRescoredScore } from '../lib/vulnCardSeverity'
import VulnGroupCardHeader from './VulnGroupCardHeader.vue'
import { lifecycleLabel, lifecycleClass } from '../lib/vulnCardPresentation'
import VulnSeverityRail from './VulnSeverityRail.vue'
import { CheckCircle, RefreshCw } from '@lucide/vue'
import { analysisQueueStore } from '../lib/analysisQueueStore'

const props = defineProps<{
    item: VulnListItem
    selected?: boolean
    backlog?: boolean
    compacted?: boolean
    reloading?: boolean
    reloadError?: string
}>()

const emit = defineEmits<{
    (e: 'update', group?: GroupedVuln): void
    (e: 'update:assessment', data: any): void
    (e: 'select', group: GroupedVuln): void
    (e: 'reload', group: GroupedVuln): void
}>()

const listItem = computed(() => props.item)
const group = computed(() => props.item.group)

const normalizedTags = computed(() => listItem.value.normalizedTags)
const assessedTeams = computed(() => listItem.value.assessedTeams)
const dependencyRelationship = computed(() => listItem.value.dependencyRelationship)
const displayState = computed(() => listItem.value.lifecycle)
const technicalState = computed(() => listItem.value.technicalState)
const isPendingReview = computed(() => listItem.value.isPending)
const isAssessed = computed(() => listItem.value.isAssessed)
const rescore = computed(() => savedRescoredScore(group.value))
const rescoredSeverity = computed(() => rescore.value == null ? null : scoreSeverity(rescore.value))
const suppressedCount = computed(() => (group.value.affected_versions || []).reduce((count, version) =>
    count + (version.components || []).filter(component => component.is_suppressed).length, 0))
const syncFailed = computed(() => (group.value.affected_versions || []).some(version =>
    (version.components || []).some(component =>
        ['error', 'failed'].includes(component.mosa_sync_status || component.sync_status || '')),
))

const handleClick = () => emit('select', group.value)
const handleReload = () => emit('reload', group.value)

const activeAnalyses = computed(() => {
    const vulnerabilityIds = new Set(
        [group.value.id, ...(group.value.aliases || [])]
            .map(value => String(value || '').trim().toLocaleLowerCase())
            .filter(Boolean),
    )
    return analysisQueueStore.items.value.filter(item =>
        (item.status === 'queued' || item.status === 'running')
        && vulnerabilityIds.has(String(item.vuln_id || '').trim().toLocaleLowerCase()),
    ).map(item => ({
        ...item,
        percent: item.status === 'running' && Number.isFinite(item.progress?.percent)
            ? Math.round(Math.max(0, Math.min(100, item.progress!.percent))) : null,
        activity: item.status === 'queued'
            ? `Queued${item.position > 0 ? ` · position ${item.position}` : ''}`
            : item.progress?.current_activity || item.progress?.current_title || 'Waiting for analyser progress',
    }))
})
const workflowState = computed<{ label: string; isFlag: boolean }>(() => {
    if (displayState.value === 'INCONSISTENT') return { label: 'Conflicting', isFlag: false }
    if (listItem.value.changesRequestedTeams?.length) return { label: 'Changes requested', isFlag: true }
    if (listItem.value.isApprovalReady) return { label: 'Ready for approval', isFlag: false }
    if (isAssessed.value && !isPendingReview.value) return { label: 'Assessed', isFlag: false }
    if (activeAnalyses.value.length) return {
        label: activeAnalyses.value.some(item => item.status === 'running') ? 'Analysis running' : 'Analysis queued',
        isFlag: true,
    }
    if (isPendingReview.value || technicalState.value !== 'NOT_SET') return { label: 'Review needed', isFlag: true }
    if (normalizedTags.value.filter(team => team.toLocaleLowerCase() !== 'automation').length === 0) {
        return { label: 'Needs mapping', isFlag: true }
    }
    if (listItem.value.hasAutomaticAssessment) return { label: 'Result ready', isFlag: true }
    if (technicalState.value === 'NOT_SET') return { label: 'Needs analysis', isFlag: true }
    return { label: 'Review needed', isFlag: true }
})

const showAssessedCorner = computed(() => workflowState.value.label === 'Assessed')
const workflowFlags = computed(() => workflowState.value.isFlag ? [workflowState.value.label] : [])
</script>

<template>
    <div
        class="vuln-card relative min-w-0 cursor-pointer rounded-lg border border-gray-700 bg-gray-800 transition-colors hover:border-gray-500"
        :class="{ 'vuln-row-selected': selected }"
        :data-group-id="group.id"
        :aria-selected="selected ? 'true' : 'false'"
        @click="handleClick"
    >
        <button v-if="backlog" type="button" data-testid="open-finding" :aria-current="selected ? 'true' : undefined"
            class="block w-full px-3 py-2 text-left" @click.stop="handleClick">
            <strong class="block break-words text-sm" :class="{ 'pr-6': showAssessedCorner }">{{ group.id }}</strong>
            <span v-if="listItem.componentSummary" class="block truncate text-xs text-gray-400" :title="listItem.componentSummary">{{ listItem.componentSummary }}</span>
            <span class="mt-1 flex flex-wrap items-baseline gap-x-2 text-xs">
                <span :class="lifecycleClass(displayState)">{{ lifecycleLabel(displayState) }}</span>
                <span class="text-gray-400">{{ rescoredSeverity || listItem.originalSeverity }}</span>
            </span>
        </button>
        <template v-else>
        <VulnSeverityRail :severity="rescoredSeverity || listItem.originalSeverity" :rescored="rescore != null" />
        <div class="min-w-0 pl-8 pr-2.5 py-2" data-testid="compact-vulnerability-header">
            <VulnGroupCardHeader
                :group="group"
                :displayState="displayState"
                :technicalState="technicalState"
                :originalSeverity="listItem.originalSeverity"
                :rescoredSeverity="rescoredSeverity"
                :rescoredScore="rescore"
                :normalizedTags="normalizedTags"
                :assessedTeams="assessedTeams"
                :changesRequestedTeams="listItem.changesRequestedTeams"
                :expanded="false"
                :compacted="compacted"
                :canApprove="false"
                :isPendingReview="isPendingReview"
                :dependencyRelationship="dependencyRelationship"
                :instanceCountOverride="listItem.instanceCount"
                :versionCount="listItem.versions.length"
                :oldestAttributedOnMsOverride="listItem.oldestAttributedOnMs"
                :componentSummaryOverride="listItem.componentSummary"
                :hasAutomaticAssessment="listItem.hasAutomaticAssessment"
                :automaticAssessmentStatus="listItem.automaticAssessmentStatus"
                :syncFailed="syncFailed"
                :suppressedCount="suppressedCount"
                :reserveCornerSpace="showAssessedCorner"
                :workflowFlags="workflowFlags"
                compact
                @open="handleClick"
            >
                <template #actions>
                    <button
                        type="button"
                        data-testid="reload-vulnerability"
                        class="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded text-gray-300 hover:bg-gray-700/60 disabled:cursor-wait disabled:opacity-70"
                        :class="{ 'text-red-300': reloadError }"
                        :disabled="reloading"
                        :title="reloadError || 'Reload vulnerability assessments from Dependency-Track'"
                        :aria-label="reloading ? `Reloading ${group.id}` : `Reload ${group.id}`"
                        @click.stop="handleReload"
                    >
                        <RefreshCw :size="14" :class="{ 'animate-spin': reloading }" />
                    </button>
                </template>
            </VulnGroupCardHeader>
            <div v-if="activeAnalyses.length" class="mt-2 space-y-2 text-xs text-cyan-200" :class="{ 'pr-4': showAssessedCorner }" data-testid="analysis-progress">
                <div v-for="analysis in activeAnalyses" :key="analysis.queue_id" :title="analysis.job_id ? `Analyser job ${analysis.job_id}` : undefined">
                    <div class="flex min-w-0 gap-2">
                        <span class="min-w-0 flex-1 truncate" :title="`${analysis.component_name}: ${analysis.activity}`">{{ analysis.component_name }}: {{ analysis.activity }}</span>
                        <span v-if="analysis.percent !== null" class="shrink-0 font-mono">{{ analysis.percent }}%</span>
                    </div>
                    <div v-if="analysis.percent !== null" class="mt-1 h-1 rounded bg-gray-700" role="progressbar" :aria-label="`${analysis.component_name} analysis steps completed`" :aria-valuenow="analysis.percent" :aria-valuemin="0" :aria-valuemax="100">
                        <div class="h-full rounded bg-cyan-400 transition-all" :style="{ width: `${analysis.percent}%` }"></div>
                    </div>
                </div>
            </div>
            <span v-if="reloadError" class="sr-only" role="status">{{ reloadError }}</span>
        </div>
        </template>
        <span
            v-if="showAssessedCorner"
            data-testid="assessed-corner"
            aria-hidden="true"
            class="pointer-events-none absolute right-0 top-0 flex size-7 items-start justify-end rounded-tr-[calc(var(--mosa-surface-radius)_-_1px)] bg-emerald-700 p-[3px] text-emerald-50 [clip-path:polygon(0_0,100%_0,100%_100%)]"
        ><CheckCircle :size="11" /></span>
    </div>
</template>

<style scoped>
.vuln-row-selected {
    --mosa-card-tint: color-mix(in srgb, var(--mosa-action) 12%, var(--mosa-glass-background));
    outline: none;
}
.vuln-row-selected::after {
    content: '';
    position: absolute;
    inset: -1px;
    z-index: 2;
    border: 2px solid var(--mosa-action);
    border-radius: inherit;
    pointer-events: none;
}
</style>
