<script setup lang="ts">
import { useAssessmentIdentity } from '../lib/assessmentIdentity'

// Expandable team evidence inside the single review summary. Row actions
// fill the Global draft or open a team; nothing is saved here.
import { computed, ref, useId } from 'vue'
import {
    stateLabel,
    statusLabel,
    visibleTeamOverviewRows,
    type TeamOverview,
    type TeamOverviewRow,
} from '../lib/teamOverview'
import { ChevronRight } from '@lucide/vue'
import type { GlobalDecision } from '../lib/assessment-helpers'

const displayIdentity = useAssessmentIdentity()
const overviewId = useId()

const props = defineProps<{
    inline?: boolean
    overview: TeamOverview
    /** The saved effective Global decision: set by a reviewer, or derived. */
    globalDecision?: GlobalDecision | null
}>()

const emit = defineEmits<{
    (e: 'open', team: string): void
    (e: 'use-as-global', row: TeamOverviewRow): void
    (e: 'show-former'): void
}>()

const showAll = ref(false)
const expanded = ref(new Set<string>())

const shownRows = computed(() => props.inline ? props.overview.rows.filter(row => row.state !== 'NOT_SET') : visibleTeamOverviewRows(props.overview.rows, showAll.value))
const hiddenCount = computed(() => props.overview.rows.length - shownRows.value.length)
const collapsible = computed(() => visibleTeamOverviewRows(props.overview.rows, false).length < props.overview.rows.length)

const toggleRationale = (team: string) => {
    const next = new Set(expanded.value)
    if (next.has(team)) next.delete(team)
    else next.add(team)
    expanded.value = next
}
const canExpand = (row: TeamOverviewRow) => row.rationale.length > row.rationaleFirstLine.length || row.rationaleFirstLine.length > 90

const stateClass = (state: string) => ({
    EXPLOITABLE: 'text-red-300',
    IN_TRIAGE: 'text-amber-300',
    NOT_AFFECTED: 'text-green-300',
    FALSE_POSITIVE: 'text-teal-300',
    RESOLVED: 'text-green-300',
} as Record<string, string>)[state] || 'text-gray-400'

const statusClass = (row: TeamOverviewRow) => ({
    approved: 'border-green-700/50 text-green-300',
    pending: 'border-amber-700/50 text-amber-200',
    'changes-requested': 'border-amber-500/60 bg-amber-950/50 text-amber-200',
    submitted: 'border-blue-700/50 text-blue-200',
    missing: 'border-gray-700 text-gray-500',
})[row.status]

const hasManualDecision = computed(() => props.globalDecision?.source === 'manual')
const day = (timestamp?: number) => (timestamp ? new Date(timestamp).toLocaleDateString() : '')
const rowTitle = (row: TeamOverviewRow) => [
    row.disagreesWithGlobal ? 'Differs from the Global decision.' : row.disagrees ? 'Differs from the other teams.' : '',
    row.source === 'draft' ? 'Shows an unsaved edit of this team.' : '',
    row.required ? '' : 'Not required for this vulnerability any more.',
].filter(Boolean).join(' ')
</script>

<template>
    <component :is="inline ? 'section' : 'details'" data-testid="team-assessment-overview" :class="inline ? 'text-sm' : 'mt-3 border-t border-gray-700/60 pt-2 text-xs'">
        <div v-if="inline" class="mt-4 flex flex-wrap items-baseline justify-between gap-x-2">
            <h4 class="text-base font-semibold">Team decisions</h4>
            <span data-testid="team-overview-summary" class="text-xs text-gray-400" :title="overview.summary">
                {{ overview.rows.length - overview.missingTeams.length }} of {{ overview.rows.length }} assessed
            </span>
        </div>
        <summary v-if="!inline" class="cursor-pointer text-gray-300" data-testid="team-overview-toggle">
            Team assessments <span class="ml-1 text-gray-400" data-testid="team-overview-summary">{{ overview.summary }}</span>
        </summary>
        <p v-if="overview.missingTeams.length" data-testid="team-overview-missing" class="my-2 text-xs text-gray-400 [overflow-wrap:anywhere]">
            <template v-if="hasManualDecision">Using Global: {{ overview.missingTeams.join(', ') }}.</template>
            <template v-else>Not assessed: {{ overview.missingTeams.join(', ') }}.</template>
        </p>
        <ul class="divide-y divide-gray-800">
            <li
                v-for="(row, index) in shownRows"
                :key="row.team"
                data-testid="team-overview-row"
                :data-team="row.team"
                :data-status="row.status"
                :data-disagrees="row.disagrees ? 'true' : 'false'"
                :title="rowTitle(row) || undefined"
                class="min-w-0 py-3 [overflow-wrap:anywhere]"
            >
                <component
                    :is="row.required ? 'button' : 'div'"
                    :type="row.required ? 'button' : undefined"
                    :data-testid="row.required ? 'team-overview-open' : undefined"
                    :aria-label="row.required ? `Open ${row.team} assessment` : undefined"
                    :aria-describedby="row.required ? `${overviewId}-decision-${index}` : undefined"
                    class="block w-full min-w-0 rounded-sm text-left"
                    :class="row.required && 'group cursor-pointer hover:bg-gray-700/25 focus-visible:outline-2 focus-visible:outline-cyan-400'"
                    @click="row.required && emit('open', row.team)"
                >
                    <span class="flex items-center gap-2 font-semibold text-gray-200">
                        <span class="min-w-0 group-hover:underline">{{ row.team }}</span>
                        <span v-if="row.source === 'draft'" class="text-xs text-amber-300">Unsaved</span>
                        <span v-if="!row.required" class="text-xs font-normal text-gray-400">Not required</span>
                        <ChevronRight v-else :size="15" class="ml-auto shrink-0 text-gray-400" aria-hidden="true" />
                    </span>
                    <span :id="`${overviewId}-decision-${index}`" class="block">
                        <span v-if="row.state !== 'NOT_SET'" data-testid="team-overview-state" class="mt-0.5 block text-xs">
                            <span :class="['font-semibold', stateClass(row.state)]">{{ stateLabel(row.state) }}</span>
                            <span v-if="row.justification !== 'NOT_SET'" class="text-gray-400"> · {{ stateLabel(row.justification) }}</span>
                        </span>
                        <span
                            v-if="row.rationale && (inline || expanded.has(row.team))"
                            data-testid="team-overview-rationale-full"
                            class="mt-1.5 block whitespace-pre-wrap leading-relaxed text-gray-300"
                        >{{ row.rationale }}</span>
                        <span v-else-if="row.rationaleFirstLine" class="block truncate text-gray-400" data-testid="team-overview-rationale">{{ row.rationaleFirstLine }}</span>
                    </span>
                </component>
                <div class="mt-2 flex flex-wrap items-baseline gap-x-3 gap-y-1 text-xs">
                    <span data-testid="team-overview-status" :class="['rounded border px-1 text-micro', statusClass(row)]">
                        {{ row.status === 'missing' && hasManualDecision ? 'uses Global' : statusLabel(row.status) }}
                    </span>
                    <span v-if="row.disagrees" class="text-amber-300">{{ row.disagreesWithGlobal ? 'Differs from Global' : 'Teams differ' }}</span>
                    <button
                        v-if="!inline && canExpand(row)"
                        type="button"
                        data-testid="team-overview-expand"
                        class="text-cyan-300 hover:underline"
                        :aria-expanded="expanded.has(row.team)"
                        @click="toggleRationale(row.team)"
                    >{{ expanded.has(row.team) ? 'Less' : 'More' }}</button>
                </div>
                <div class="mt-1.5 flow-root text-xs">
                    <button
                        type="button"
                        data-testid="team-overview-use"
                        class="float-right ml-2 cursor-pointer font-medium text-cyan-300 hover:underline disabled:cursor-not-allowed disabled:opacity-40"
                        :disabled="row.state === 'NOT_SET'"
                        title="Copy the decision and justification while keeping the Global rationale."
                        @click="emit('use-as-global', row)"
                    >Copy to Global draft</button>
                    <details class="text-gray-400">
                        <summary class="w-fit cursor-pointer hover:underline">Details</summary>
                        <p v-if="row.user || row.timestamp" class="mt-1">{{ [displayIdentity(row.user), day(row.timestamp)].filter(Boolean).join(', ') }}</p>
                        <p v-if="row.reviewer" data-testid="team-overview-reviewer">
                            Reviewed by {{ displayIdentity(row.reviewer) }}{{ row.reviewedAt ? `, ${new Date(row.reviewedAt).toLocaleString()}` : ' (approval time not recorded)' }}
                        </p>
                        <p data-testid="team-overview-components">{{ row.components.join(', ') || 'No mapped component' }}</p>
                    </details>
                </div>
            </li>
        </ul>

        <div
            v-if="(!inline && collapsible) || overview.formerCount"
            class="flex flex-wrap items-center gap-3 border-t border-gray-700/60 px-2 py-1"
        >
            <button
                v-if="!inline && collapsible"
                type="button"
                data-testid="team-overview-show-all"
                class="text-cyan-300 hover:text-cyan-200"
                @click="showAll = !showAll"
            >{{ showAll ? 'Show fewer' : `Show all ${overview.rows.length} teams (${hiddenCount} agreeing hidden)` }}</button>
            <button
                v-if="overview.formerCount"
                type="button"
                data-testid="team-overview-former"
                class="text-gray-500 underline decoration-dotted hover:text-gray-300"
                title="Inspect stored assessments for former teams."
                @click="emit('show-former')"
            >{{ overview.formerCount }} former team {{ overview.formerCount === 1 ? 'assessment' : 'assessments' }}</button>
        </div>
    </component>
</template>
