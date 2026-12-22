<script setup lang="ts">
import { parseAttributionTimestamp } from '../lib/vulnListIndex'
import { normalizeFoundBy } from '../lib/foundBy'
import { computed, nextTick, onBeforeUnmount, onMounted, ref, toRefs, watch } from 'vue'
import { ArrowDown, ArrowRight, ArrowUp, Boxes, Bug, Check, CheckCircle, ChevronDown, ChevronUp, CircleHelp, CircleSlash2, Clock3, Flag, Gauge, Info, Layers, Package, PencilLine, RotateCcw, ShieldCheck, Siren, Tag, Database } from '@lucide/vue'
import type { GroupedVuln } from '../types'
import { getGroupGlobalDecision, getGroupMcpAssessmentTeams, getGroupInconsistencyReasons } from '../lib/assessment-helpers'
import { inconsistencyReasonLabel } from '../lib/inconsistency'
import { getGroupAssessmentSyncIssues } from '../lib/assessmentSyncIssues'
import { evidenceLabel, evidenceSources, formatEpss, formatEpssRank } from '../lib/evidence'
import { epssRankTextColour, severityTextColour } from '../lib/vulnCardSeverity'
import { analysisStateColour, workflowFlagClass, lifecycleLabel as cardLifecycleLabel, lifecycleClass as cardLifecycleClass } from '../lib/vulnCardPresentation'
import VulnCardDates from './VulnCardDates.vue'
import MosaDialogHeading from './MosaDialogHeading.vue'
import { originalSeverityOf } from '../lib/vulnListIndex'

const props = withDefaults(defineProps<{
  group: GroupedVuln
  displayState: string
  technicalState: string
  rescoredScore?: number | null
  rescoredSeverity?: string | null
  originalSeverity?: string
  normalizedTags: string[]
  assessedTeams: Set<string>
  expanded: boolean
  isPendingReview: boolean
  dependencyRelationship: 'DIRECT' | 'TRANSITIVE' | 'UNKNOWN'
  compact?: boolean
  compacted?: boolean
  workflowFlags?: string[]
  reserveCornerSpace?: boolean
  dialogHeading?: boolean
  showComponentInfo?: boolean
  showExpandToggle?: boolean
  scoreTitle?: string
  hasUnsavedDraft?: boolean
  instanceCountOverride?: number
  versionCount?: number
  suppressedCount?: number
  changesRequestedTeams?: string[]
  syncFailed?: boolean
  oldestAttributedOnMsOverride?: number | null
  componentSummaryOverride?: string
  /** Why a pending vulnerability cannot be approved yet, for reviewers. */
  approvalUnavailableReason?: string
}>(), { showComponentInfo: true })

const {
  group,
  displayState,
  technicalState,
  normalizedTags,
  assessedTeams,
  dependencyRelationship,
} = toRefs(props)

const emit = defineEmits<{
  (e: 'copy-id'): void
  (e: 'open'): void
}>()

const baseScore = computed(() => group.value.cvss ?? group.value.cvss_score)
const formatScore = (score: number | null | undefined) =>
  typeof score === 'number' && Number.isFinite(score) ? score.toFixed(1) : '—'
const original = computed(() => props.originalSeverity || originalSeverityOf(group.value))
const hasRescore = computed(() => props.rescoredSeverity != null && props.rescoredScore != null)
const currentSeverity = computed(() => hasRescore.value ? props.rescoredSeverity! : original.value)
const currentScore = computed(() => hasRescore.value ? props.rescoredScore : baseScore.value)
const currentScoreTitle = computed(() => hasRescore.value
  ? props.hasUnsavedDraft ? 'Current severity: unsaved rescore' : 'Current severity: saved rescore'
  : 'Current severity: original, not rescored')
const severityLabel = (severity: string) => severity === 'INFO' ? 'Info'
  : severity.charAt(0) + severity.slice(1).toLowerCase()
const severityIcon = (severity: string) => {
  switch (severity.toUpperCase()) {
    case 'CRITICAL': return Siren
    case 'HIGH': return ArrowUp
    case 'MEDIUM': return ArrowRight
    case 'LOW': return ArrowDown
    case 'INFO': return Info
    default: return Info
  }
}
const verdictIcon = (state: string) => {
  switch (state.toUpperCase()) {
    case 'EXPLOITABLE': return Bug
    case 'IN_TRIAGE': return Clock3
    case 'FALSE_POSITIVE': return CircleSlash2
    case 'RESOLVED': return Check
    case 'NOT_AFFECTED': return ShieldCheck
    default: return CircleHelp
  }
}
const advisoryTitle = computed(() => {
  const title = group.value.title?.trim()
  return title && title !== group.value.id ? title : ''
})
const kev = computed(() => evidenceSources(group.value).includes('KEV'))
const epssLabel = computed(() => formatEpssRank(group.value.epss_percentile))
const epssProbability = computed(() => formatEpss(group.value.epss))
// The bar runs from the bottom of the ranking to its top, on one scale for every card.
const epssFill = computed(() => `${Math.round((group.value.epss_percentile ?? 0) * 100)}%`)
const epssValueClass = computed(() => epssRankTextColour(group.value.epss_percentile))
const epssTooltip = 'EPSS: FIRST estimate. "top N%" ranks this vulnerability among all scored CVEs (N = share at or above it). The percentage after it is the estimated probability of exploitation in the next 30 days. It orders the list and is not an assessment.'
const showReviewFlag = computed(() => !props.compact && props.displayState !== 'NEEDS_APPROVAL' && (props.isPendingReview || (props.displayState === 'INCOMPLETE' && props.technicalState !== 'NOT_SET')))
const showAnalysisFlag = computed(() => !props.compact
  && !['ASSESSED', 'ASSESSED_LEGACY', 'NEEDS_APPROVAL'].includes(props.displayState)
  && props.technicalState === 'NOT_SET'
  && !showReviewFlag.value
  && !(props.workflowFlags || []).some(flag => flag === 'Needs mapping'))
const flags = computed(() => {
  const values = [...(props.workflowFlags || [])]
  if (group.value.non_compliant_assessment_teams?.length) values.push('Non-compliant')
  if (!props.workflowFlags && showReviewFlag.value && !values.includes('Review needed')) values.push('Review needed')
  if (!props.workflowFlags && showAnalysisFlag.value && !values.includes('Needs analysis')) values.push('Needs analysis')
  if (mcpTeams.value.size) values.push('MCP assessments')
  if (kev.value) values.push('KEV')
  return values.filter(Boolean)
})
const teamKey = (team: string) => team.trim().toLowerCase()
const assessed = computed(() => new Set([...assessedTeams.value].map(teamKey)))
const returned = computed(() => new Set((props.changesRequestedTeams || []).map(teamKey)))
const mcpTeams = computed(() => new Set((group.value.list_metadata?.mcp_assessment_teams ?? getGroupMcpAssessmentTeams(group.value)).map(teamKey)))
const flaggedTeams = computed(() => new Set((group.value.non_compliant_assessment_teams || []).map(teamKey)))
const teamStatus = (team: string) => returned.value.has(teamKey(team)) ? 'Changes requested'
  : flaggedTeams.value.has(teamKey(team)) ? 'Non-compliant'
  : assessed.value.has(teamKey(team)) ? 'Assessment recorded' : 'Missing assessment'

const lifecycleClass = computed(() => cardLifecycleClass(displayState.value))
const lifecycleLabel = computed(() => cardLifecycleLabel(displayState.value))

const analysisStateClass = computed(() => analysisStateColour(technicalState.value))

const analysisStateLabel = computed(() => {
  switch (technicalState.value) {
    case 'EXPLOITABLE': return 'Exploitable'
    case 'IN_TRIAGE': return 'In Triage'
    case 'FALSE_POSITIVE': return 'False Positive'
    case 'RESOLVED': return 'Resolved'
    case 'NOT_AFFECTED': return 'Not Affected'
    default: return 'Not Set'
  }
})

const lifecycleTooltip = computed(() => {
  switch (displayState.value) {
    case 'OPEN':
    case 'NOT_SET': return 'Lifecycle: Open — no assessment has been started'
    case 'INCOMPLETE': return `Lifecycle: Incomplete — ${getGroupAssessmentSyncIssues(group.value, {
      lifecycle: 'INCOMPLETE', requiredTeamsOrTags: normalizedTags.value,
    }).map(issue => issue.detail).join(' ')}`
    case 'INCONSISTENT': {
      const labels = getGroupInconsistencyReasons(group.value).map(inconsistencyReasonLabel)
      return labels.length > 0
        ? `Lifecycle: Conflicting — ${labels.join('; ')}`
        : 'Lifecycle: Conflicting — assessments disagree across findings'
    }
    case 'ASSESSED': return 'Lifecycle: Assessed — approved globally or all required teams have completed their assessment'
    case 'ASSESSED_LEGACY': return 'Lifecycle: Assessed (Legacy) — assessed before the multi-team workflow was introduced'
    case 'NEEDS_APPROVAL': {
      const approval = getGroupAssessmentSyncIssues(group.value, {
        lifecycle: 'NEEDS_APPROVAL', requiredTeamsOrTags: normalizedTags.value,
      })
      return approval.length > 0
        ? `Lifecycle: Ready for approval — ${approval.map(issue => issue.detail).join(' ')}`
        : 'Lifecycle: Ready for approval — all required assessments complete; reviewer sign-off pending'
    }
    default: return `Lifecycle: ${displayState.value}`
  }
})

/** The effective Global decision; a derived one is marked on the state chip. */
const globalDecision = computed(() => getGroupGlobalDecision(group.value))
const derivedDecision = computed(() => globalDecision.value.source === 'derived'
  && globalDecision.value.state === technicalState.value)
const analysisStateTooltip = computed(() => {
  const base = analysisStateBaseTooltip.value
  return base && derivedDecision.value
    ? `${base}. Derived: no reviewer has set the Global decision; it is the worst of the team assessments (${globalDecision.value.teams.join(', ')}).`
    : base
})
const analysisStateBaseTooltip = computed(() => {
  switch (technicalState.value) {
    case 'EXPLOITABLE': return 'Analysis: Exploitable — the vulnerability is exploitable in this context'
    case 'IN_TRIAGE': return 'Analysis: In Triage — currently being investigated'
    case 'FALSE_POSITIVE': return 'Analysis: False Positive — this finding does not apply'
    case 'RESOLVED': return 'Analysis: Resolved — the vulnerability has been mitigated'
    case 'NOT_AFFECTED': return 'Analysis: Not Affected — the component is not impacted'
    default: return 'Analysis: Not Set — no technical decision has been recorded'
  }
})

const instanceCount = computed(() =>
  props.instanceCountOverride !== undefined
    ? props.instanceCountOverride
    : group.value.affected_versions?.reduce((sum, v) => sum + (v.components?.length || 0), 0) || 0
)

const teamTagsEl = ref<HTMLElement | null>(null)
const teamMeasureEl = ref<HTMLElement | null>(null)
const teamSummaryMeasureEl = ref<HTMLElement | null>(null)
const visibleTeamCount = ref(normalizedTags.value.length)
const visibleTeams = computed(() => props.compact
  ? normalizedTags.value.slice(0, visibleTeamCount.value)
  : normalizedTags.value)
const hiddenTeams = computed(() => normalizedTags.value.slice(visibleTeams.value.length))
let teamResizeObserver: ResizeObserver | null = null

const teamTagsFitInRows = (widths: number[], availableWidth: number, maxRows: number) => {
  let rows = 1
  let rowWidth = 0
  for (const width of widths) {
    const neededWidth = rowWidth === 0 ? width : rowWidth + 3 + width
    if (neededWidth <= availableWidth) {
      rowWidth = neededWidth
      continue
    }
    rows += 1
    if (rows > maxRows || width > availableWidth) return false
    rowWidth = width
  }
  return true
}

const updateVisibleTeams = () => {
  if (!props.compact) {
    visibleTeamCount.value = normalizedTags.value.length
    return
  }
  const width = teamTagsEl.value?.clientWidth || 0
  const measurements = teamMeasureEl.value?.children
  if (!width || !measurements || measurements.length !== normalizedTags.value.length + 1) {
    visibleTeamCount.value = normalizedTags.value.length
    return
  }
  const widths = Array.from(measurements).slice(0, normalizedTags.value.length)
    .map(element => element.getBoundingClientRect().width)
  const summaryWidth = teamSummaryMeasureEl.value?.getBoundingClientRect().width || 52
  let count = normalizedTags.value.length
  for (; count >= 0; count -= 1) {
    const rows = widths.slice(0, count)
    if (count < widths.length) rows.push(summaryWidth)
    if (teamTagsFitInRows(rows, width, 2)) break
  }
  visibleTeamCount.value = Math.max(0, count)
}

const scheduleVisibleTeamUpdate = () => {
  void nextTick(updateVisibleTeams)
}

watch(() => [props.compact, ...normalizedTags.value], scheduleVisibleTeamUpdate)
onMounted(() => {
  scheduleVisibleTeamUpdate()
  if (typeof ResizeObserver !== 'undefined' && teamTagsEl.value) {
    teamResizeObserver = new ResizeObserver(scheduleVisibleTeamUpdate)
    teamResizeObserver.observe(teamTagsEl.value)
  }
})
onBeforeUnmount(() => teamResizeObserver?.disconnect())

// Where the findings come from (ADR 0038, decision 15): Dependency-Track, the
// vulnerability feeds, or both. No marker when the group carries no mark.
const foundBy = computed(() => {
  const sources = normalizeFoundBy(group.value.mosaFoundBy || [])
  if (!sources.length) return null
  if (sources.includes('dependency-track') && sources.includes('feeds')) {
    return { label: 'Both', expandedLabel: 'Dependency-Track + feeds', title: 'Found by Dependency-Track and by the vulnerability feeds', class: 'border-violet-400/60 text-violet-200' }
  }
  if (sources.includes('feeds')) {
    return { label: 'Feeds', title: 'Found by the vulnerability feeds, not by Dependency-Track', class: 'border-amber-400/60 text-amber-200' }
  }
  return { label: 'Dependency-Track', title: 'Found by Dependency-Track', class: 'border-sky-400/60 text-sky-200' }
})

// Findings added after the vulnerability was assessed and still unassessed.
const suppressedCount = computed(() => props.suppressedCount ?? 0)
const suppressedTitle = computed(() => (
  `${suppressedCount.value} finding${suppressedCount.value === 1 ? ' is' : 's are'} suppressed`
))
const newFindings = computed(() =>
  (group.value.affected_versions || []).flatMap(version =>
    (version.components || [])
      .filter(component => component.is_new_finding)
      .map(component => ({
        version: String(version.project_version || component.project_version || ''),
        reported: parseAttributionTimestamp(component.attributed_on),
      })),
  ),
)

const newCount = computed(() => Math.max(newFindings.value.length, group.value.list_metadata?.new_finding_count || 0))

const newFindingsTitle = computed(() => {
  const versions = [...new Set(newFindings.value.map(finding => finding.version).filter(Boolean))]
  const dates = newFindings.value
    .map(finding => finding.reported)
    .filter((value): value is number => value != null)
  const since = dates.length ? `, first reported ${new Date(Math.min(...dates)).toISOString().slice(0, 10)}` : ''
  const count = newCount.value
  return `${count} finding${count !== 1 ? 's were' : ' was'} added after this vulnerability was assessed`
    + `${versions.length ? ` (version ${versions.join(', ')})` : ''}${since}. Not assessed yet.`
})

const scopeTitle = computed(() => {
  const relationship = dependencyRelationship.value
  const oldest = props.oldestAttributedOnMsOverride
  return [
    relationship === 'UNKNOWN' ? '' : relationship === 'DIRECT' ? 'Direct dependency' : 'Transitive dependency',
    oldest == null ? '' : `Oldest attribution: ${new Date(oldest).toISOString().slice(0, 10)}`,
  ].filter(Boolean).join(' · ')
})

const publishedOnMs = computed(() => {
  const publication = group.value.list_metadata?.cutoff_dates?.published
  const dates = [
    ...Object.values(publication?.by_version || {}).map(([earliest]) => earliest),
    ...(group.value.affected_versions || []).flatMap(version =>
      (version.components || []).map(component => component.published_ms)),
  ]
  const known = dates.filter((date): date is number => typeof date === 'number' && Number.isFinite(date) && date > 0)
  return known.length ? Math.min(...known) : null
})

const versionTotal = computed(() => props.versionCount ?? group.value.affected_versions?.length ?? 0)
const workflowTooltip = (label: string) => {
  switch (label) {
    case 'MCP assessments': return 'Active team assessments submitted through MCP.'
    case 'Non-compliant': return 'The final reviewer approved their own assessment.'
    case 'Review needed': return 'A recorded assessment still needs review. Team badges show which teams have assessed the findings.'
    case 'Changes requested': return `A reviewer requested changes${props.changesRequestedTeams?.length ? ` from ${props.changesRequestedTeams.join(', ')}` : ''}. Update and resubmit the affected team assessment.`
    case 'Ready for approval': return 'Required team assessments are complete. A reviewer can check and approve the Global assessment.'
    case 'Needs assessment': return 'Record an assessment for the findings. Team badges show which teams still need to assess them.'
    case 'Needs analysis': return 'No technical decision has been recorded. Review the evidence and assess the findings.'
    case 'Needs mapping': return 'No responsible team is mapped to these findings. Assign a team before requesting its assessment.'
    case 'Assessed': return 'The assessment is complete and no reviewer approval is pending.'
    case 'Conflicting': return 'Findings carry inconsistent assessments. Open the vulnerability to compare and resolve the differences.'
    default: return lifecycleTooltip.value
  }
}
const productComponents = computed(() => props.group.list_metadata?.product_components
  ?? [...new Set((props.group.affected_versions || []).flatMap(v => (v.components || []).flatMap(c => c.product_components || [])))])

const componentSummary = computed(() => {
  if (props.componentSummaryOverride !== undefined) return props.componentSummaryOverride
  const names = new Set<string>()
  for (const v of group.value.affected_versions || []) {
    for (const c of v.components || []) {
      if (c.component_name) names.add(c.component_name)
    }
  }
  const arr = Array.from(names)
  if (arr.length === 0) return ''
  if (arr.length === 1) return arr[0]
  if (arr.length === 2) return arr.join(', ')
  return `${arr[0]}, ${arr[1]} +${arr.length - 2}`
})
</script>

<template>
  <div class="vuln-header @container min-w-0 flex-1" :class="{ 'vuln-header--compact': compact, 'vuln-header--compacted': compacted, 'vuln-header--expanded': expanded && !compact, 'vuln-header--corner': reserveCornerSpace }">
    <div class="vuln-header-layout">
      <div class="vuln-header-identity min-w-0">
        <MosaDialogHeading v-if="dialogHeading" :title="group.id" :subtitle="advisoryTitle" step="Vulnerability assessment" :icon="ShieldCheck">
          <button type="button" data-testid="vuln-primary-id" title="Copy vulnerability ID"
            class="max-w-full text-left [overflow-wrap:anywhere] hover:underline" @click.stop="emit('copy-id')">{{ group.id }}</button>
        </MosaDialogHeading>
        <div v-else class="vuln-header-titleline flex min-w-0 flex-wrap items-start gap-x-3 gap-y-1" :class="{ 'pr-6': reserveCornerSpace }">
          <button
            v-if="!compact"
            type="button"
            data-testid="vuln-primary-id"
            class="text-left font-mono text-sm font-bold text-blue-200 [overflow-wrap:anywhere] hover:underline"
            title="Copy vulnerability ID"
            @click.stop="emit('copy-id')"
          >{{ group.id }}</button>
          <button v-else type="button" data-testid="open-finding" :aria-label="`Open ${group.id}`"
            class="vuln-header-primary-id min-w-0 max-w-full justify-self-start text-left font-mono text-sm font-bold text-blue-200 [overflow-wrap:anywhere] hover:underline focus-visible:outline-2 focus-visible:outline-current"
            @click.stop="emit('open')"><span data-testid="vuln-primary-id">{{ group.id }}</span></button>
          <div v-if="!compact" class="ml-auto flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
            <slot name="actions"></slot>
            <component v-if="showExpandToggle !== false" :is="expanded ? ChevronUp : ChevronDown" :size="14" class="text-gray-400" />
          </div>
        </div>
        <div v-if="showComponentInfo !== false && (componentSummary || productComponents.length)" class="vuln-header-component flex min-w-0 flex-col items-start gap-0.5 text-xs" :class="{ 'vuln-header-component--dialog': dialogHeading }">
          <div v-if="componentSummary" class="inline-flex min-w-0 max-w-full items-center gap-1 text-xs" data-testid="component-summary" :title="componentSummary">
            <Package :size="12" class="shrink-0 text-gray-400" aria-hidden="true" />
            <span class="truncate">{{ componentSummary }}</span>
          </div>
          <div v-if="productComponents.length" class="inline-flex min-w-0 max-w-full items-start gap-1 text-gray-400" data-testid="product-components" :title="`Product components: ${productComponents.join(', ')}`">
            <Boxes :size="12" class="mt-px shrink-0 text-gray-400" role="img" aria-label="Product components" /><span class="min-w-0 [overflow-wrap:anywhere]">{{ productComponents.join(', ') }}</span>
          </div>
        </div>
        <h2 v-if="advisoryTitle && !compact && !dialogHeading" class="text-sm font-semibold text-gray-100 [overflow-wrap:anywhere]">{{ advisoryTitle }}</h2>
        <div v-if="compact || (!dialogHeading && foundBy) || suppressedCount || syncFailed"
          :class="{ 'vuln-header-component--dialog': dialogHeading }"
          class="vuln-header-summary mt-0.5 flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5 text-xs text-gray-300">
          <span v-if="compact && advisoryTitle" class="min-w-0 max-w-full truncate text-gray-400" :title="advisoryTitle">{{ advisoryTitle }}</span>
          <span v-if="foundBy && !dialogHeading" data-testid="found-by-marker" :title="foundBy.title"
            class="inline-flex items-center rounded border border-current/25 px-1.5 py-0.5 text-xs font-semibold" :class="foundBy.class">{{ foundBy.label }}</span>
          <span v-if="suppressedCount" data-testid="suppressed-chip" :title="suppressedTitle">{{ suppressedCount }} suppressed</span>
          <span v-if="syncFailed" data-testid="header-sync-failed" class="font-semibold text-red-300">Export failed</span>
        </div>
      </div>

      <dl class="vuln-header-metrics" data-testid="header-cvss-block" :title="scoreTitle">
        <div class="vuln-header-status">
          <dt>Status</dt>
          <dd class="vuln-header-status-values" :class="{ 'space-y-0.5': !compact }">
            <span :class="compact ? 'inline-flex' : 'block'"><span
              data-testid="lifecycle-badge"
              :class="['whitespace-nowrap text-xs font-semibold', lifecycleClass, compact ? 'rounded border border-current/25 px-1.5 py-0.5' : 'block']"
              :title="lifecycleTooltip"
            >{{ lifecycleLabel }}</span></span>
            <span v-if="displayState === 'ASSESSED_LEGACY'" class="inline-flex rounded border border-current/25 bg-sky-500/5 px-1.5 py-0.5 text-xs font-semibold text-sky-300" data-testid="legacy-assessment-badge" title="This assessment was recorded using the legacy assessment format.">Legacy</span>
          </dd>
        </div>
        <div class="vuln-header-verdict">
          <dt>Effective verdict</dt>
          <dd data-testid="analysis-state-badge" :title="analysisStateTooltip" :class="['inline-flex min-w-0 items-center gap-1 whitespace-nowrap text-xs font-semibold', analysisStateClass || 'text-gray-300']">
            <component :is="verdictIcon(technicalState)" :size="14" aria-hidden="true" :data-verdict-icon="technicalState.toLowerCase()" data-testid="effective-verdict-icon" />
            <span data-testid="effective-verdict-label">{{ analysisStateLabel }}</span>
            <span v-if="derivedDecision" data-testid="analysis-state-derived" class="text-micro font-normal text-gray-300">· Derived</span>
          </dd>
        </div>
        <div class="vuln-header-flags">
          <dt>Flags</dt>
          <dd class="flex min-w-0 flex-wrap items-center gap-1">
            <span v-for="flag in flags" :key="flag" :data-testid="flag === 'KEV' ? 'evidence-badge' : 'workflow-state-badge'"
              class="inline-flex items-center gap-1 whitespace-nowrap text-xs font-semibold"
              :class="workflowFlagClass(flag)"
              :title="flag === 'KEV' ? `Listed in CISA KEV. ${evidenceSources(group).map(evidenceLabel).join('; ')}` : flag === 'Review needed' ? (approvalUnavailableReason || 'A reviewer decision is still needed; team coverage is shown separately.') : workflowTooltip(flag)">
              <Flag :size="10" aria-hidden="true" />
              {{ flag }}
            </span>
            <span v-if="!flags.length" class="text-xs text-gray-500">—</span>
          </dd>
        </div>
        <div class="vuln-header-original-severity">
            <dt>Original severity</dt>
            <dd class="vuln-original-comparison inline-flex items-center gap-1 whitespace-nowrap text-xs font-semibold tabular-nums" :class="severityTextColour(original)" title="Original severity reported by the vulnerability source">
              <component :is="severityIcon(original)" :size="14" aria-hidden="true" :data-severity-icon="original.toLowerCase()" data-testid="original-severity-icon" />
              <span data-testid="base-score-value">{{ formatScore(baseScore) }}</span>
              <span data-testid="severity-badge" :class="severityTextColour(original)">{{ severityLabel(original) }}</span>
            </dd>
          </div>
          <div class="vuln-header-current-severity">
            <dt>Current severity</dt>
            <dd class="vuln-current-comparison inline-flex items-center gap-1 whitespace-nowrap text-xs font-semibold tabular-nums" :class="severityTextColour(currentSeverity)" :title="currentScoreTitle">
              <component :is="severityIcon(currentSeverity)" :size="14" aria-hidden="true" :data-severity-icon="currentSeverity.toLowerCase()" data-testid="current-severity-icon" />
              <span :data-testid="hasRescore ? 'rescored-value-badge' : 'current-score-value'">{{ formatScore(currentScore) }}</span>
              <span :data-testid="hasRescore ? 'rescored-severity-badge' : 'current-severity-badge'" :class="severityTextColour(currentSeverity)">{{ severityLabel(currentSeverity) }}</span>
              <span v-if="hasRescore" data-testid="rescore-indicator" role="img" :aria-label="currentScoreTitle" :title="currentScoreTitle"><PencilLine :size="12" aria-hidden="true" /></span>
            </dd>
        </div>
      </dl>
      <div v-if="dialogHeading" class="vuln-header-controls"><slot name="actions" /></div>
    </div>

    <div class="vuln-header-footer flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-1 text-card-meta text-gray-300">
      <div v-if="normalizedTags.length" ref="teamTagsEl" class="vuln-header-teams flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-1">
        <span
          v-for="team in visibleTeams"
          :key="team"
          data-testid="team-tag"
          class="inline-flex min-w-16 max-w-full items-center justify-start gap-1 rounded px-1.5 py-0.5 [overflow-wrap:anywhere]"
          :class="returned.has(teamKey(team)) ? 'bg-red-500/10 text-red-300' : !flaggedTeams.has(teamKey(team)) && assessed.has(teamKey(team)) ? 'bg-emerald-500/10 text-emerald-300' : 'bg-amber-500/10 text-amber-300'"
          :title="`${team}: ${teamStatus(team)}`"
          role="img"
          :aria-label="`${team}: ${teamStatus(team)}${mcpTeams.has(teamKey(team)) ? ', submitted via MCP' : ''}`"
        >
          <RotateCcw v-if="returned.has(teamKey(team))" :size="12" class="shrink-0" aria-hidden="true" />
          <Flag v-else-if="flaggedTeams.has(teamKey(team))" :size="12" class="shrink-0" aria-hidden="true" />
          <CheckCircle v-else-if="assessed.has(teamKey(team))" :size="12" class="shrink-0" aria-hidden="true" />
          <span v-else class="size-2.5 shrink-0 rounded-full border border-current" aria-hidden="true"></span>
          <span>{{ team }}</span>
          <span v-if="mcpTeams.has(teamKey(team))" data-testid="team-mcp" class="shrink-0 font-semibold text-violet-300" title="Current team assessment submitted via MCP">MCP</span>
        </span>
        <span v-if="hiddenTeams.length" data-testid="team-tag-summary" class="whitespace-nowrap rounded bg-gray-700/70 px-1.5 py-0.5 text-gray-300"
          role="img" :title="`Additional teams: ${hiddenTeams.join(', ')}`" :aria-label="`Plus ${hiddenTeams.length} teams: ${hiddenTeams.join(', ')}`">+{{ hiddenTeams.length }} teams</span>
      </div>
      <div ref="teamMeasureEl" class="vuln-team-measure" aria-hidden="true">
        <span
          v-for="team in normalizedTags"
          :key="team"
          class="inline-flex min-w-16 items-center justify-start gap-1 rounded px-1.5 py-0.5 whitespace-nowrap"
          :class="returned.has(teamKey(team)) ? 'bg-red-500/10 text-red-300' : !flaggedTeams.has(teamKey(team)) && assessed.has(teamKey(team)) ? 'bg-emerald-500/10 text-emerald-300' : 'bg-amber-500/10 text-amber-300'"
        >
          <RotateCcw v-if="returned.has(teamKey(team))" :size="10" aria-hidden="true" />
          <Flag v-else-if="flaggedTeams.has(teamKey(team))" :size="10" class="shrink-0" aria-hidden="true" />
          <CheckCircle v-else-if="assessed.has(teamKey(team))" :size="10" aria-hidden="true" />
          <span v-else class="size-2 border border-current" aria-hidden="true"></span>
          <span>{{ team }}</span>
          <span v-if="mcpTeams.has(teamKey(team))" class="font-semibold text-violet-300">MCP</span>
        </span>
        <span ref="teamSummaryMeasureEl" class="whitespace-nowrap rounded bg-gray-700/70 px-1.5 py-0.5 text-gray-300">+{{ normalizedTags.length }} teams</span>
      </div>
      <div class="vuln-header-finding-meta ml-auto">
        <div class="vuln-header-epss" data-testid="epss-slot">
          <template v-if="epssLabel">
            <span data-testid="epss-badge" class="inline-flex min-w-0 items-center gap-1 whitespace-nowrap tabular-nums" :class="epssValueClass" :title="epssTooltip">
              <Gauge :size="14" class="shrink-0" aria-hidden="true" />
              <span>EPSS {{ epssLabel }}<template v-if="epssProbability"> · {{ epssProbability }}</template></span>
            </span>
            <span class="vuln-header-epss-bar" :class="epssValueClass" aria-hidden="true"><span class="vuln-header-epss-fill" :style="{ width: epssFill }"></span></span>
          </template>
          <span v-else data-testid="epss-empty" class="whitespace-nowrap tabular-nums text-gray-500" :title="epssTooltip">EPSS —</span>
        </div>
        <div class="vuln-header-finding-totals">
          <span v-if="dialogHeading && foundBy" data-testid="found-by-marker" :title="foundBy.title"
            class="inline-flex items-center gap-1 text-gray-300">
            <Database :size="14" class="shrink-0 text-gray-400" aria-hidden="true" />
            <span class="sr-only">Found by </span>{{ foundBy.expandedLabel ?? foundBy.label }}
          </span>
          <span data-testid="instance-count" class="inline-flex shrink-0 items-center gap-1 whitespace-nowrap tabular-nums" :title="scopeTitle || undefined">
          <Layers :size="14" class="shrink-0 text-gray-400" aria-hidden="true" />
            <span>{{ instanceCount }} {{ instanceCount === 1 ? 'finding' : 'findings' }}<span v-if="newCount" data-testid="new-findings-chip" class="ml-1 text-emerald-300" :title="newFindingsTitle" :aria-label="`${newCount} finding${newCount === 1 ? '' : 's'} added since assessment`">+{{ newCount }}</span></span>
          </span>
          <span v-if="versionTotal" data-testid="version-count" class="inline-flex shrink-0 items-center gap-1 whitespace-nowrap tabular-nums" :title="`${versionTotal} affected project ${versionTotal === 1 ? 'version' : 'versions'}`">
            <Tag :size="14" class="shrink-0 text-gray-400" aria-hidden="true" />
            <span>{{ versionTotal }} {{ versionTotal === 1 ? 'version' : 'versions' }}</span>
          </span>
        </div>
        <div class="vuln-header-finding-context">
          <VulnCardDates
            :publishedOnMs="publishedOnMs"
            :attributedOnMs="oldestAttributedOnMsOverride"
            :compact="compact"
          />
        </div>
      </div>
    </div>
    <div v-if="compact" class="vuln-header-actions"><slot name="actions" /></div>
  </div>
</template>

<style scoped>
.vuln-header-layout { position: relative; display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; min-width: 0; }
.vuln-header-metrics { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); grid-template-areas: 'status verdict original' 'flags flags current'; gap: 5px 0; margin: 0; min-width: 0; text-align: left; }
.vuln-header-status { grid-area: status; }
.vuln-header-verdict { grid-area: verdict; }
.vuln-header-flags { grid-area: flags; }
.vuln-header-original-severity { grid-area: original; }
.vuln-header-current-severity { grid-area: current; }
.vuln-header-metrics > div { min-width: 0; padding: 0 8px; border-left: 1px solid var(--color-gray-700); }
/* Dividers sit between the columns of the grid, not by DOM position. */
.vuln-header-metrics > .vuln-header-status, .vuln-header-metrics > .vuln-header-flags { border-left: 0; padding-left: 0; }
.vuln-header-metrics > .vuln-header-verdict, .vuln-header-metrics > .vuln-header-original-severity, .vuln-header-metrics > .vuln-header-current-severity { border-left: 1px solid var(--color-gray-700); }
.vuln-header-metrics dt { margin-bottom: 2px; color: var(--color-gray-300); font-size: var(--text-xs); }
.vuln-header-metrics dd { margin: 0; min-width: 0; }
.vuln-header-metrics dd, .vuln-header-metrics dd span { font-size: var(--text-sm); line-height: 1.25; }
.vuln-header-status-values { display: flex; flex-wrap: wrap; align-items: center; gap: 2px 6px; }
.vuln-header-footer { display: grid; grid-template-columns: minmax(0, 1fr) 32rem; align-items: center; gap: 4px 8px; margin-top: 7px; }
.vuln-header-finding-totals, .vuln-header-finding-context { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 4px 8px; }
/* Fixed columns keep each block at the same x on every card: published and discovered | findings and versions | EPSS. */
.vuln-header-finding-meta { --vuln-epss-width: 12rem; --vuln-dates-width: 8.5rem; --vuln-totals-width: 7rem; display: grid; grid-template-columns: var(--vuln-dates-width) var(--vuln-totals-width) var(--vuln-epss-width); align-items: start; row-gap: 4px; column-gap: 2.25rem; width: 32rem; max-width: 100%; margin-left: auto; }
.vuln-header-epss { grid-column: 3; grid-row: 1; align-self: start; display: flex; flex-direction: column; gap: 3px; min-width: 0; width: 100%; }
.vuln-header-epss-bar { display: block; height: 4px; overflow: hidden; border-radius: 2px; background: rgb(255 255 255 / .08); }
.vuln-header-epss-fill { display: block; height: 100%; background: currentColor; }
.vuln-header-finding-context { order: 1; grid-column: 1; grid-row: 1; justify-self: start; flex-direction: column; align-items: flex-start; gap: 2px; min-width: 0; }
.vuln-header-finding-totals { order: 2; grid-column: 2; grid-row: 1; justify-self: start; min-width: 0; flex-direction: column; align-items: flex-start; gap: 2px; }
.vuln-header-footer :deep([data-testid="vulnerability-dates"]) { display: inline-flex; flex-wrap: wrap; column-gap: 8px; }
.vuln-team-measure { position: absolute; top: 0; left: -10000px; display: flex; width: max-content; gap: 3px; font-size: var(--text-card-meta); line-height: 1.25; visibility: hidden; pointer-events: none; }
.vuln-header--compact { position: relative; }
.vuln-header-actions { position: absolute; top: 0; right: 0; display: flex; align-items: center; }
.vuln-header--corner .vuln-header-actions { right: 24px; }
.vuln-header--compact .vuln-header-layout { grid-template-columns: minmax(0, 1fr); gap: 8px; }
.vuln-header--compact .vuln-header-titleline { display: grid; grid-template-columns: minmax(0, 1fr); align-items: center; gap: 5px 8px; padding-right: 28px; }
.vuln-header--compact.vuln-header--corner .vuln-header-titleline { padding-right: 52px; }
.vuln-header--compact .vuln-header-primary-id { min-width: 0; }
.vuln-header-identity > .vuln-header-titleline > button { line-height: 1.05; }
.vuln-header-identity :deep(.mosa-dialog-heading) { align-items: flex-start; }
.vuln-header-identity :deep(.mosa-dialog-heading__subtitle) { overflow-wrap: anywhere; }
.vuln-header-component { margin-top: 2px; font-weight: 500; line-height: 1.25; color: var(--color-gray-200); }
/* Align with the dialog title after its 2.5rem icon and 0.75rem gap. */
.vuln-header-component--dialog { margin-left: 3.25rem; }
.vuln-header--compact .vuln-header-summary { margin-top: 2px; }
.vuln-header--compact .vuln-header-footer { grid-template-columns: minmax(0, 1fr) minmax(0, 32rem); gap: 5px 10px; margin-top: 9px; }
.vuln-header--compact .vuln-header-teams { width: auto; min-width: 0; gap: 3px; }
.vuln-header--compact .vuln-header-teams > span { padding-block: 1px; }
.vuln-header--compact .vuln-header-finding-meta { width: 32rem; margin-left: 0; justify-content: flex-end; flex-wrap: wrap; gap: 3px 10px; white-space: normal; }
.vuln-header--compact .vuln-header-finding-context,
.vuln-header--compact .vuln-header-finding-totals { justify-content: flex-start; }
.vuln-header--compact .vuln-header-finding-context { order: 0; }
.vuln-header--compact .vuln-header-finding-totals { order: 1; }
.vuln-header--compact .vuln-header-metrics { width: 100%; }
.vuln-header--compact .vuln-header-metrics > div { border-left: 0; padding-inline: 0; }
.vuln-header--compacted .vuln-header-footer { grid-template-columns: minmax(0, 1fr); gap: 5px; }
.vuln-header--compacted .vuln-header-finding-meta { width: 100%; }
/* Only the title shares its row with the controls on narrow cards. */
.vuln-header--expanded .vuln-header-layout {
  grid-template-columns: minmax(0, 1fr) auto;
  grid-template-areas: 'identity controls' 'metrics metrics';
  align-items: start;
}
.vuln-header--expanded .vuln-header-identity { grid-area: identity; }
.vuln-header-controls { grid-area: controls; }
.vuln-header--expanded .vuln-header-footer { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); align-items: center; gap: 5px 10px; }
.vuln-header--expanded .vuln-header-teams { grid-column: 1; }
.vuln-header--expanded .vuln-header-finding-meta { grid-column: 2; justify-content: flex-end; margin-left: 0; padding-top: 0; border-top: 0; }
.vuln-header--expanded .vuln-header-finding-context { order: 0; }
.vuln-header--expanded .vuln-header-finding-totals { order: 1; }
.vuln-header--expanded .vuln-header-metrics { grid-area: metrics; grid-template-columns: repeat(5, minmax(0, 1fr)); grid-template-areas: none; column-gap: 12px; }
.vuln-header--expanded .vuln-header-metrics > div { grid-area: auto; border-left: 0; padding-inline: 0; }
/* Side by side from a laptop-sized card on: the title keeps 16rem, the metrics
   30rem, and the metrics grow to 40rem only once the title has its share. */
@container (min-width: 47rem) {
  .vuln-header-layout { grid-template-columns: minmax(16rem, 1fr) minmax(30rem, 40rem); align-items: center; column-gap: 16px; }
  .vuln-header-metrics > div { padding: 0 10px; }
  .vuln-header-metrics > .vuln-header-status, .vuln-header-metrics > .vuln-header-flags { padding-left: 0; }
  .vuln-header-footer { margin-top: 7px; }
  .vuln-header--compact .vuln-header-footer { margin-top: 9px; }
  .vuln-header--compact:not(.vuln-header--compacted) .vuln-header-layout { grid-template-columns: minmax(16rem, 1fr) minmax(30rem, 40rem); align-items: center; column-gap: 16px; }
  .vuln-header--compact:not(.vuln-header--compacted) .vuln-header-metrics { justify-self: end; }
}
@container (min-width: 74rem) {
  /* Reserve the same space for reload and the assessed corner on every row. */
  .vuln-header--compact:not(.vuln-header--compacted) .vuln-header-layout {
    grid-template-columns: minmax(0, 1fr) 54rem;
    padding-right: 3.25rem;
  }
  .vuln-header--compact:not(.vuln-header--compacted) .vuln-header-metrics {
    grid-template-columns: 1fr 1.25fr 1fr 1fr 1fr;
    grid-template-areas: 'status verdict flags original current';
  }
  .vuln-header--compact:not(.vuln-header--compacted) .vuln-header-metrics > div + div {
    border-left: 1px solid var(--color-gray-700);
    padding-inline: 10px;
  }
  .vuln-header--expanded .vuln-header-layout {
    grid-template-columns: minmax(14rem, .75fr) minmax(0, 2fr) auto;
    grid-template-areas: 'identity metrics controls';
    column-gap: 20px;
  }
  .vuln-header--expanded .vuln-header-metrics { grid-template-columns: 1fr 1.2fr 1fr 1fr 1fr; column-gap: 16px; }
  .vuln-header--expanded .vuln-header-footer { grid-template-columns: minmax(0, 1fr) max-content; align-items: center; }
  .vuln-header--expanded .vuln-header-finding-meta { grid-column: auto; justify-content: flex-end; margin-left: auto; padding-top: 0; border-top: 0; }
}
@container (max-width: 42rem) {
  .vuln-header--expanded .vuln-header-metrics {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    row-gap: 8px;
  }
  .vuln-header--expanded .vuln-header-metrics > .vuln-header-flags { grid-column: 1 / -1; }
  .vuln-header--expanded .vuln-header-metrics dd[data-testid="analysis-state-badge"] { white-space: normal; }
}
@container (max-width: 30rem) {
  .vuln-header .vuln-header-footer { grid-template-columns: minmax(0, 1fr); }
  .vuln-header .vuln-header-finding-meta { grid-template-columns: minmax(0, 1fr); margin-left: 0; width: 100%; }
  .vuln-header .vuln-header-epss, .vuln-header .vuln-header-finding-context, .vuln-header .vuln-header-finding-totals { grid-column: 1; grid-row: auto; }
  .vuln-header:not(.vuln-header--compact) .vuln-header-footer { grid-template-columns: minmax(0, 1fr); }
  .vuln-header:not(.vuln-header--compact) .vuln-header-finding-meta { grid-column: 1; justify-content: flex-end; margin-left: 0; }
}
@container (max-width: 22rem) {
  /* Two columns on a phone; the severities stay together. */
  .vuln-header-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); grid-template-areas: 'status verdict' 'original current' 'flags flags'; }
  .vuln-header-metrics > .vuln-header-verdict, .vuln-header-metrics > .vuln-header-original-severity, .vuln-header-metrics > .vuln-header-current-severity { border-left: 0; padding-inline: 0; }
  .vuln-header--compact .vuln-header-titleline { grid-template-columns: minmax(0, 1fr); }
  .vuln-header--compact .vuln-header-titleline { padding-right: 24px; }
}
@container (max-width: 22rem) {
  .vuln-header--compact .vuln-header-teams { grid-column: 1; }
}
</style>
