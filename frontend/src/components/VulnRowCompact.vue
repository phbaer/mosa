<script setup lang="ts">
import { workflowFlag, cardFlagLabel } from '../lib/cardFlags'
import { computed } from 'vue'
import type { GroupedVuln } from '../types'
import { scoreSeverity, type VulnListItem } from '../lib/vulnListIndex'
import { savedRescoredScore } from '../lib/vulnCardSeverity'
import { formatEpss, formatEpssRank } from '../lib/evidence'
import { usePageExternalSystem } from '../lib/projectExternalSystem'
import VulnGroupCardHeader from './VulnGroupCardHeader.vue'
import { lifecycleLabel, lifecycleClass } from '../lib/vulnCardPresentation'
import VulnSeverityRail from './VulnSeverityRail.vue'
import { Boxes, CheckCircle, Flag, Package, RefreshCw } from '@lucide/vue'

const props = defineProps<{
    item: VulnListItem
    selected?: boolean
    backlog?: boolean
    compacted?: boolean
    reloading?: boolean
    reloadError?: string
}>()

const emit = defineEmits<{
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
const rescore = computed(() => savedRescoredScore(group.value))
const rescoredSeverity = computed(() => rescore.value == null ? null : scoreSeverity(rescore.value))
const epssText = computed(() => formatEpssRank(group.value.epss_percentile))
const epssProbability = computed(() => formatEpss(group.value.epss))
const suppressedCount = computed(() => (group.value.affected_versions || []).reduce((count, version) =>
    count + (version.components || []).filter(component => component.is_suppressed).length, 0))
const syncFailed = computed(() => (group.value.affected_versions || []).some(version =>
    (version.components || []).some(component =>
        ['error', 'failed'].includes(component.mosa_sync_status || component.sync_status || '')),
))

const productComponents = computed(() => group.value.list_metadata?.product_components
    ?? [...new Set((group.value.affected_versions || []).flatMap(v => (v.components || []).flatMap(c => c.product_components || [])))])

const handleClick = () => emit('select', group.value)
const handleReload = () => emit('reload', group.value)
// The reload reads the assessments again from the project's external system;
// a project mosa holds itself has none to name.
const externalSystem = usePageExternalSystem()
const reloadTitle = computed(() => externalSystem.value
    ? `Reload vulnerability assessments from ${externalSystem.value}`
    : 'Reload vulnerability assessments')

const nonCompliant = computed(() => Boolean(group.value.non_compliant_assessment_teams?.length))
const showStatusCorner = computed(() => listItem.value.assessmentComplete && !isPendingReview.value)
const workflowFlags = computed(() => {
    const flag = workflowFlag(listItem.value)
    return flag ? [cardFlagLabel(flag)] : []
})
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
            <strong class="block break-words text-sm" :class="{ 'pr-6': showStatusCorner }">{{ group.id }}</strong>
            <span class="mt-0.5 flex min-w-0 flex-col items-start gap-0.5 text-xs">
                <span v-if="listItem.componentSummary" class="inline-flex min-w-0 max-w-full items-start gap-1 text-gray-300" data-testid="component-summary" :title="listItem.componentSummary">
                    <Package :size="12" class="mt-px shrink-0 text-gray-400" role="img" aria-label="Affected components" /><span class="min-w-0 [overflow-wrap:anywhere]">{{ listItem.componentSummary }}</span>
                </span>
                <span v-if="productComponents.length" class="inline-flex min-w-0 max-w-full items-start gap-1 text-gray-400" data-testid="product-components" :title="`Product components: ${productComponents.join(', ')}`">
                    <Boxes :size="12" class="mt-px shrink-0" role="img" aria-label="Product components" /><span class="min-w-0 [overflow-wrap:anywhere]">{{ productComponents.join(', ') }}</span>
                </span>
            </span>
            <span class="mt-1 flex flex-wrap items-baseline gap-x-2 text-xs">
                <span :class="lifecycleClass(displayState)">{{ lifecycleLabel(displayState) }}</span>
                <span v-if="nonCompliant" class="text-amber-300">Non-compliant</span>
                <span class="text-gray-400">{{ rescoredSeverity || listItem.originalSeverity }}</span>
                <span v-if="epssText" class="text-sky-300 tabular-nums" data-testid="row-epss" title="EPSS (FIRST): top N% ranks this vulnerability among all scored CVEs; the percentage is the estimated probability of exploitation in the next 30 days">EPSS {{ epssText }}<template v-if="epssProbability"> · {{ epssProbability }}</template></span>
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
                :isPendingReview="isPendingReview"
                :dependencyRelationship="dependencyRelationship"
                :instanceCountOverride="listItem.instanceCount"
                :versionCount="listItem.versions.length"
                :oldestAttributedOnMsOverride="listItem.oldestAttributedOnMs"
                :componentSummaryOverride="listItem.componentSummary"
                :syncFailed="syncFailed"
                :suppressedCount="suppressedCount"
                :reserveCornerSpace="showStatusCorner"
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
                        :title="reloadError || reloadTitle"
                        :aria-label="reloading ? `Reloading ${group.id}` : `Reload ${group.id}`"
                        @click.stop="handleReload"
                    >
                        <RefreshCw :size="14" :class="{ 'animate-spin': reloading }" />
                    </button>
                </template>
            </VulnGroupCardHeader>
            <span v-if="reloadError" class="sr-only" role="status">{{ reloadError }}</span>
        </div>
        </template>
        <span
            v-if="showStatusCorner"
            :data-testid="nonCompliant ? 'non-compliant-corner' : 'assessed-corner'"
            :class="nonCompliant ? 'bg-amber-400 text-gray-950' : 'bg-emerald-700 text-emerald-50'"
            aria-hidden="true"
            class="pointer-events-none absolute right-0 top-0 flex size-7 items-start justify-end rounded-tr-[calc(var(--mosa-surface-radius)_-_1px)] p-[3px] [clip-path:polygon(0_0,100%_0,100%_100%)]"
        ><Flag v-if="nonCompliant" :size="11" /><CheckCircle v-else :size="11" /></span>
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
