<script setup lang="ts">
import { EVIDENCE_UPDATED_EVENT, evidenceSources, groupCves, type EvidenceUpdate } from '../lib/evidence'
import { captureListAnchor, resolveListAnchor, type ListAnchor } from '../lib/listSelectionAnchor'
import { ref, watch, computed, inject, provide, onMounted, onUnmounted, nextTick, type ComponentPublicInstance } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
    getGroupedVulns,
    getAssessmentDetails,
    getProjects,
    getProjectArchiveTaskDownloadUrl,
    getRescoreRules,
    getStatistics,
    getTaskStatistics,
    getTeamMapping,
    getTeamMappingTeams,
    listSavedViews,
    startProjectArchiveExport,
    waitForProjectArchiveTask,
} from '../lib/api'
import type { BulkWorkflowApplyResponse, TaskResponse, TaskVulnGroupListCounts, TaskVulnGroupListQuery } from '../lib/api'
import { calculateScoreFromVector } from '../lib/cvss'
import { versionsInRanges } from '../lib/projectVersionRanges'
import { projectSupports } from '../lib/projectCapabilities'
import { externalSystemOf, sharedExternalSystem } from '../lib/projectExternalSystem'
import { directProjectPagePath, localProjectName, projectLabelOfId } from '../lib/projectNames'
import ProjectNameConflictNotice from '../components/ProjectNameConflictNotice.vue'
import VulnerabilityCheckNotice from '../components/VulnerabilityCheckNotice.vue'
import { useCacheStatus } from '../lib/useCacheStatus'
import type { GroupedVuln, Project, ProjectArchiveTask, Statistics } from '../types'
import { projectHeaderState } from '../lib/projectHeaderStore'
import { filterQueryString, parseFilterQueryString, useProjectVulnFilters } from '../lib/useProjectVulnFilters'
import {
    SEARCH_TOKEN_SHORTCUTS,
    useProjectVulnSearchControls,
} from '../lib/useProjectVulnSearchControls'
import { useProjectViewLayout } from '../lib/useProjectViewLayout'
import { useProjectAssessmentUpdates } from '../lib/useProjectAssessmentUpdates'
import { useProjectActivityHistory, type ProjectActivity } from '../lib/useProjectActivityHistory'
import { useProjectVulnSelection } from '../lib/useProjectVulnSelection'
import { useTaskGroupDetails } from '../lib/useTaskGroupDetails'
import { useTaskGroupWindows } from '../lib/useTaskGroupWindows'
import { useTaskLease } from '../lib/useTaskLease'
import { useVisibleGroupWindow } from '../lib/useVisibleGroupWindow'
import {
    type DependencyRelationship,
} from '../lib/vulnListIndex'
import {
    buildTaskVulnGroupListQuery,
} from '../lib/projectVulnTaskQuery'
import {
    buildActiveFilterChips,
    hasCustomProjectVulnFilterState,
    optionLabel,
    type ActiveFilterChipKey,
} from '../lib/projectVulnFilterChips'
import { activeFilterPreset, FILTER_PRESETS } from '../lib/projectVulnFilterPresets'
import { createVulnListItemCache } from '../lib/vulnListItemCache'
import {
    deriveVulnListBaseIndex,
    deriveVulnListGroupLookup,
    deriveVulnListFilterModel,
    deriveVulnListResultCounts,
    deriveVulnListFacetCounts,
    sortVulnListItems,
} from '../lib/vulnListViewModel'
import { deriveVulnListFacetsFromTaskCounts } from '../lib/vulnListFacets'
import { INCONSISTENCY_REASON_OPTIONS } from '../lib/inconsistency'
import { resolveTeamTerm } from '../lib/teamSelection'
import { buildTeamAliasGroups, resolveCanonicalTeamName, type TeamRosterEntry } from '../lib/team-mapping'
import { teamRosterFromDocument } from '../lib/team-config'

import VulnRowCompact from '../components/VulnRowCompact.vue'
import VulnDetailInspector from '../components/VulnDetailInspector.vue'
import BulkWorkflowModal from '../components/BulkWorkflowModal.vue'
import ProjectStatistics from '../components/ProjectStatistics.vue'
import ProjectSidebarFrame from '../components/ProjectSidebarFrame.vue'
import StatsSidebar from '../components/StatsSidebar.vue'
import SavedViewsMenu from '../components/SavedViewsMenu.vue'
import ProjectActivityMenu from '../components/ProjectActivityMenu.vue'
import { Archive, BarChart3, ChevronDown, Download, Loader2, Plus, Search, SlidersHorizontal, Waves, X } from '@lucide/vue'
import CycloneDxExportMenu from '../components/CycloneDxExportMenu.vue'
import SourceSyncMenu from '../components/SourceSyncMenu.vue'
import GoneFindingsPanel from '../components/GoneFindingsPanel.vue'
import { SORT_OPTIONS, loadDefaultSort } from '../lib/projectVulnSort'
import GoneFindingsStatistics from '../components/GoneFindingsStatistics.vue'

const TASK_LIST_WINDOW_LIMIT = 250

const route = useRoute()
const router = useRouter()
const searchTokenTrigger = ref<HTMLButtonElement | null>(null)
const searchTokenMenuStyle = ref<Record<string, string>>({})
const searchTokenMenuExtends = ref(false)
const toggleSearchTokenMenu = () => {
    showSearchTokenMenu.value = !showSearchTokenMenu.value
    if (showSearchTokenMenu.value) {
        const width = searchTokenTrigger.value?.getBoundingClientRect().width || 0
        searchTokenMenuExtends.value = 208 > width
        searchTokenMenuStyle.value = { '--mosa-dropdown-trigger-width': `${width}px` }
    }
}
const projectToolbarElement = ref<HTMLElement | null>(null)
const projectToolbarHeight = ref(52)
const projectToolbarOffset = computed(() => projectToolbarHeight.value + 12)
// Toolbar height sets the observed list's padding. Apply changes outside
// ResizeObserver delivery so the list can finish its current layout pass.
let toolbarFrame: number | undefined
const projectToolbarResizeObserver = typeof ResizeObserver === 'undefined'
    ? null
    : new ResizeObserver(() => {
        if (toolbarFrame !== undefined) return
        toolbarFrame = requestAnimationFrame(() => {
            toolbarFrame = undefined
            const toolbar = projectToolbarElement.value
            if (toolbar) projectToolbarHeight.value = Math.ceil(toolbar.getBoundingClientRect().height)
        })
    })
const setProjectToolbarElement = (element: Element | ComponentPublicInstance | null) => {
    const toolbar = element instanceof HTMLElement ? element : null
    if (toolbar === projectToolbarElement.value) return
    if (projectToolbarElement.value) projectToolbarResizeObserver?.unobserve(projectToolbarElement.value)
    projectToolbarElement.value = toolbar
    if (toolbar) {
        projectToolbarHeight.value = Math.ceil(toolbar.getBoundingClientRect().height)
        projectToolbarResizeObserver?.observe(toolbar)
    }
}

const routeProjectName = () => {
    const value = route.params.name
    if (Array.isArray(value)) return value[0] || ''
    return typeof value === 'string' ? value : ''
}

// Every project keeps a page of its own while the app is open. A page in the
// background must not follow the route to another project.
const pageProjectName = routeProjectName()

const isProjectReviewRouteActive = () => {
    const name = routeProjectName()
    if (!name || name !== pageProjectName) return false

    const path = route.path || ''
    if (!path) return true
    return /^\/project\/[^/]+\/?$/.test(path) || /^\/projects\/[^/]+\/[^/]+\/?$/.test(path)
}

const {
    selectedGroupId,
    selectGroup,
    closeSelectedGroup,
    syncSelectedGroupFromRoute,
} = useProjectVulnSelection({
    route,
    router,
    isRouteActive: isProjectReviewRouteActive,
})
const detailInspectorRef = ref<{ confirmApplyDraftBeforeLeave?: () => Promise<boolean> } | null>(null)

let confirmingDeparture = false
const confirmSelectedDraftBeforeLeave = async () => {
    if (confirmingDeparture) return false
    confirmingDeparture = true
    try {
        return await (detailInspectorRef.value?.confirmApplyDraftBeforeLeave?.() ?? true)
    } finally {
        confirmingDeparture = false
    }
}

const openedFromList = ref<string | null>(null)
let openingRowOffset: number | null = null
const selectGroupWithDraftGuard = async (group: GroupedVuln) => {
    if (selectedGroupId.value && selectedGroupId.value !== group.id) {
        const canLeave = await confirmSelectedDraftBeforeLeave()
        if (!canLeave) return
    }
    if (!selectedGroupId.value) {
        openedFromList.value = group.id
        openingRowOffset = rowOffset(group.id)
    }
    selectGroup(group)
}

const closeSelectedGroupWithDraftGuard = async () => {
    if (!await confirmSelectedDraftBeforeLeave()) return
    const id = showReviewBacklog.value ? selectedGroupId.value : openedFromList.value || selectedGroupId.value
    const offset = id && id !== openedFromList.value ? rowOffset(id) : openingRowOffset
    const restoreRow = showReviewBacklog.value
    openedFromList.value = null
    closeSelectedGroup()
    await nextTick()
    const opener = () => id ? listRow(id)?.querySelector<HTMLElement>('[data-testid="open-finding"]') : null
    if (restoreRow && id && sortedGroupLookup.value.groupById.has(id)) {
        // Restore the opener now, then refine its position as wrapped rows are measured.
        const desiredOffset = Math.max(projectToolbarOffset.value + 8, offset ?? 0)
        await placeRowAt(id, desiredOffset)
        opener()?.focus({ preventScroll: true })
        const placed = await placeRowAfterLayout(id, desiredOffset, null)
        if (!placed || document.activeElement !== document.body) return
    }
    const target = opener() ?? projectToolbarElement.value?.querySelector<HTMLElement>('button')
    target?.focus({ preventScroll: true })
}
const user = inject<any>('user', { role: 'ANALYST' })
// The sort a user opens projects with: their own default, else the built-in one.
const defaultSort = computed(() => loadDefaultSort((user?.value ?? user)?.username ?? ''))
const activity = useProjectActivityHistory(
    computed(routeProjectName), computed(() => (user?.value ?? user)?.username || ''),
)
const activityError = ref('')
const activityBusy = ref(false)
const currentUserRole = computed(() => (user?.value ?? user)?.role || 'ANALYST')
const groups = ref<GroupedVuln[]>([])
const currentVulnTaskId = ref<string | null>(null)
const loadedProjectName = ref<string | null>(null)
const loadingProjectName = ref<string | null>(null)
const loading = ref(true)
const error = ref('')
const loadingMessage = ref('Initializing...')
const loadingProgress = ref(0)
const loadingLog = ref<string[]>([])
const archiveExporting = ref(false)
const archiveExportMessage = ref('')
const archiveExportError = ref('')
const archiveExportTask = ref<ProjectArchiveTask | null>(null)
const viewMode = projectHeaderState.viewMode
const stats = ref<Statistics | null>(null)
const statsLoading = ref(false)
const statsError = ref('')
const statsDirty = ref(false)
const {
    cacheStatus,
    cacheStatusText,
    cacheStatusState,
    cacheStatusLabel,
    cacheStatusAge,
    refreshCacheStatus: fetchCacheStatus,
} = useCacheStatus()

const teamMapping = ref<Record<string, string | string[]>>({})
// Every team with its aliases from the team document, also teams without
// entries, which the selector mapping does not list.
const teamRoster = ref<TeamRosterEntry[]>([])
const teamAliasGroups = computed(() => buildTeamAliasGroups(teamMapping.value, teamRoster.value))
provide('teamMapping', teamMapping)
// The card's Repair… runs the bulk Repair Assessments on this task, scoped to its group.
provide('vulnTaskId', currentVulnTaskId)
provide('teamRoster', teamRoster)

const rescoreRules = ref<any>(null)
provide('rescoreRules', rescoreRules)

const listItemCache = createVulnListItemCache()

const showBulkWorkflowModal = ref(false)

const appendLoadingLog = (message: string) => {
    if (!message) return
    if (loadingLog.value[loadingLog.value.length - 1] === message) return
    loadingLog.value.push(message)
}

const setLoadingStep = (message: string, progress?: number) => {
    loadingMessage.value = message
    if (typeof progress === 'number') {
        loadingProgress.value = Math.max(
            loadingProgress.value || 0,
            Math.max(0, Math.min(100, Math.round(progress))),
        )
    }
    appendLoadingLog(message)
}

const archiveExportProgress = computed(() => {
    const progress = archiveExportTask.value?.progress ?? 0
    return Math.max(0, Math.min(100, progress))
})

const archiveExportDownloadUrl = computed(() => {
    if (archiveExportTask.value?.status !== 'completed') return ''
    return getProjectArchiveTaskDownloadUrl(archiveExportTask.value.id)
})


const fetchTeamMapping = async () => {
    try {
        teamMapping.value = await getTeamMapping()
    } catch (err) {
        console.error('Failed to fetch team mapping:', err)
    }
    try {
        teamRoster.value = teamRosterFromDocument((await getTeamMappingTeams()).teams)
    } catch (err) {
        console.error('Failed to fetch the teams of the team mapping:', err)
    }
}

const fetchRescoreRules = async () => {
    try {
        rescoreRules.value = await getRescoreRules()
    } catch (err) {
        console.error('Failed to fetch rescore rules:', err)
    }
}


onMounted(() => {
    fetchTeamMapping()
    fetchRescoreRules()
    globalThis.addEventListener(EVIDENCE_UPDATED_EVENT, refreshEvidenceFilters)
})


const processFetchedGroups = async (data: GroupedVuln[]): Promise<GroupedVuln[]> => {
    if (!data || data.length === 0) return data

    setLoadingStep('Finalizing vulnerability data...', 90)
    const total = data.length
    const batchSize = Math.max(1, Math.ceil(total / 12))
    const result: GroupedVuln[] = []

    for (let start = 0; start < total; start += batchSize) {
        const batch = data.slice(start, start + batchSize).map(g => {
            if (g.cvss_vector && g.cvss_score == null && g.cvss == null) {
                const computed = calculateScoreFromVector(g.cvss_vector)
                if (computed !== null) {
                    g.cvss_score = computed
                    if (g.cvss == null) g.cvss = computed
                }
            }
            if (g.rescored_vector && g.rescored_cvss == null) {
                const computed = calculateScoreFromVector(g.rescored_vector)
                if (computed !== null) g.rescored_cvss = computed
            }
            return g
        })

        result.push(...batch)
        const completed = Math.min(total, start + batch.length)
        setLoadingStep(
            `Finalized ${completed}/${total} vulnerabilities...`,
            90 + Math.round((completed / total) * 10),
        )
        await nextTick()
    }

    return result
}

let fetchVulnsRequestId = 0

const fetchVulns = async () => {
    const name = routeProjectName()
    if (!name || !isProjectReviewRouteActive()) return
    
    const isAllProjects = name === '_all_'
    const apiName = isAllProjects ? '' : name
    const requestId = ++fetchVulnsRequestId
    const isCurrentRequest = () => requestId === fetchVulnsRequestId

    loadingProjectName.value = name
    loadedProjectName.value = null
    loading.value = true
    error.value = ''
    loadingMessage.value = isAllProjects ? 'Starting global search...' : 'Starting search...'
    loadingProgress.value = 0
    loadingLog.value = []
    resetTaskGroupWindowState()
    resetTaskGroupDetails()
    showBulkWorkflowModal.value = false
    let releasedPartialList = false
    let reloadedCompletedList = false
    let lastPartialWindowVersionCount: number | null = null
    let partialWindowRefreshInFlight = false
    let queuedPartialWindow: { taskId: string; status: TaskResponse } | null = null
    const loadInitialTaskWindow = async (message: string, progress: number) => {
        setLoadingStep(message, progress)
        // The first window uses the filters of the URL or the default view.
        await filtersSettled()
        await loadTaskGroupWindow({ reset: true })
    }
    const reloadCompletedTaskWindow = async (taskId: string | null) => {
        if (!taskId || currentVulnTaskId.value !== taskId) return
        reloadedCompletedList = true
        await loadInitialTaskWindow('Loading final vulnerability list window...', 96)
    }
    const runQueuedPartialWindowRefresh = () => {
        if (partialWindowRefreshInFlight) return
        partialWindowRefreshInFlight = true
        void (async () => {
            try {
                while (queuedPartialWindow && !reloadedCompletedList) {
                    const request = queuedPartialWindow
                    queuedPartialWindow = null
                    if (!currentVulnTaskId.value || currentVulnTaskId.value !== request.taskId) {
                        continue
                    }
                    await loadInitialTaskWindow(
                        'Loading partial vulnerability list window...',
                        Math.max(1, request.status.progress ?? loadingProgress.value),
                    )
                    if (!currentVulnTaskId.value || currentVulnTaskId.value !== request.taskId || reloadedCompletedList) {
                        continue
                    }
                    lastPartialWindowVersionCount = taskListPartialVersionsCompleted.value
                        ?? request.status.partial_versions_completed
                        ?? null
                    releasedPartialList = true
                    loading.value = false
                }
            } finally {
                partialWindowRefreshInFlight = false
            }
        })()
    }
    const schedulePartialWindowRefresh = (taskId: string, status: TaskResponse) => {
        if (!currentVulnTaskId.value || currentVulnTaskId.value !== taskId) return
        const completed = status.partial_versions_completed ?? null
        if (releasedPartialList && completed !== null && completed === lastPartialWindowVersionCount) {
            return
        }
        queuedPartialWindow = { taskId, status }
        runQueuedPartialWindowRefresh()
    }

    try {
        const rawData = await getGroupedVulns(apiName, undefined, (msg, progress, log) => {
            if (!isCurrentRequest()) return
            loadingMessage.value = msg
            loadingProgress.value = progress
            if (log && log.length > 0) {
                loadingLog.value = log
            } else if (msg && (loadingLog.value.length === 0 || loadingLog.value[loadingLog.value.length - 1] !== msg)) {
                loadingLog.value.push(msg)
            }
        }, {
            responseMode: 'summary',
            deferResult: true,
            skipResultDownload: true,
            useEventStream: true,
            taskWindowLimit: TASK_LIST_WINDOW_LIMIT,
            onTaskId: (taskId) => {
                if (!isCurrentRequest()) return
                setCurrentVulnTaskId(taskId)
            },
            onPartialResultAvailable: (taskId, status) => {
                if (!isCurrentRequest()) return
                if (!currentVulnTaskId.value || currentVulnTaskId.value !== taskId) return
                updateTaskGroupWindowStatus(status)
                schedulePartialWindowRefresh(taskId, status)
            },
            onTaskCompleted: async (taskId, status) => {
                if (!isCurrentRequest()) return
                updateTaskGroupWindowStatus(status)
                queuedPartialWindow = null
                await reloadCompletedTaskWindow(taskId)
            },
        })

        if (!isCurrentRequest()) return
        if (currentVulnTaskId.value) {
            if (!reloadedCompletedList) {
                await reloadCompletedTaskWindow(currentVulnTaskId.value)
            }
        } else {
            groups.value = await processFetchedGroups(rawData)
        }
        if (!isCurrentRequest()) return
        loadedProjectName.value = name
        if (selectedGroupId.value) {
            void refreshTaskGroupDetail(selectedGroupId.value)
        }
        void fetchCacheStatus()
    } catch (err: any) {
        if (!isCurrentRequest()) return
        error.value = 'Failed to load vulnerabilities: ' + (err.message || err)
        console.error(err)
    } finally {
        if (isCurrentRequest()) {
            loading.value = false
            loadingProjectName.value = null
        }
    }
}

const { renew: renewTaskLease } = useTaskLease({
    taskId: currentVulnTaskId,
    isActive: () => isProjectReviewRouteActive() && document.visibilityState === 'visible',
    onExpired: async (taskId) => {
        if (currentVulnTaskId.value !== taskId) return
        await fetchVulns()
    },
})

let statsRequest = 0
const fetchStats = async () => {
    const name = pageProjectName
    if (!name || name === '_all_') return

    // Only the latest request counts, whichever answers last.
    const request = ++statsRequest
    statsDirty.value = false
    statsLoading.value = true
    statsError.value = ''
    try {
        const loaded = currentVulnTaskId.value
            ? await getTaskStatistics(currentVulnTaskId.value)
            : await getStatistics(name, route.query.cve as string)
        if (request === statsRequest) stats.value = loaded
    } catch (err: any) {
        if (request !== statsRequest) return
        statsDirty.value = true
        statsError.value = 'Failed to load statistics: ' + (err.message || err)
    } finally {
        if (request === statsRequest) statsLoading.value = false
    }
}

watch(() => viewMode.value, (newMode) => {
    if (newMode === 'statistics' && (!stats.value || statsDirty.value)) {
        void fetchStats()
    }
})

onUnmounted(() => {
    projectToolbarResizeObserver?.disconnect()
    if (toolbarFrame !== undefined) cancelAnimationFrame(toolbarFrame)
    globalThis.removeEventListener(EVIDENCE_UPDATED_EVENT, refreshEvidenceFilters)
    listItemCache.clear()
    projectHeaderState.bulkWorkflowHandler.value = null
})

// Expansion tracking removed: a VulnRowCompact click selects the vulnerability
// into the detail inspector (side panel or overlay, by viewport width).

const DEPENDENCY_OPTIONS = [
    { value: 'DIRECT', label: 'Direct' },
    { value: 'TRANSITIVE', label: 'Transitive' },
    { value: 'UNKNOWN', label: 'Unknown' },
] as const

const {
    smartSearchInput,
    flushSmartSearchFilter,
    parsedSmartSearch,
    liveParsedSmartSearch,
    tagFilter,
    teamFilters,
    idFilter,
    productComponentFilter,
    componentFilter,
    assigneeFilter,
    dependencyFilter,
    cvssVersionMismatchOnly,
    notRescoredOnly,
    newFindingsOnly,
    reopenReasonFilter,
    reopenedOnly,
    awaitingReviewOnly,
    changesRequestedOnly,
    mcpAssessmentsOnly,
    nonCompliantOnly,
    cutoff,
    cutoffMode,
    cutoffBasis,
    cutoffStart,
    cutoffEnd,
    lifecycleFilters,
    teamAssessmentFilter,
    inconsistencyReasonFilters,
    foundByFilters,
    originalSeverityFilters,
    ssvcFilters,
    evidenceFilters,
    flagFilters,
    analysisFilters,
    filtersReady,
    sortBy,
    sortOrder,
    versionFilterInput,
    versionFilterList,
    versionRanges,
    selectedDependencyFilters,
    copiedUrl,
    filterUrl,
    resetFilters,
    clearFilters,
    savedViewQuery,
    applyFilterQuery,
    loadDefaultView,
    defaultViewQuery,
    filterState,
    handleFilterUpdate,
    defaultTeamAssessmentFilter,
    defaultLifecycleFilters,
    defaultAnalysisFilters,
    defaultAwaitingReviewOnly,
} = useProjectVulnFilters({
    route,
    router,
    currentUserRole,
    defaultSort,
    // ADR 0015: a project opened without filters shows the effective default view.
    resolveDefaultQuery: async () => {
        const name = routeProjectName()
        if (!name) return null
        const listing = await listSavedViews(name).catch(() => null)
        const saved = listing?.defaults?.effective?.query
        if (saved != null) return saved
        const account = user?.value ?? user
        const teams: string[] = account?.backlog_teams ?? account?.teams ?? []
        if (!teams.length) return null
        const query = new URLSearchParams()
        for (const team of teams) query.append('teams', team)
        return query.toString()
    },
})
const currentViewQuery = computed(() => savedViewQuery())
const filtersSettled = () => filtersReady.value
    ? Promise.resolve()
    : new Promise<void>(resolve => {
        const stop = watch(filtersReady, ready => {
            if (!ready) return
            stop()
            resolve()
        })
    })
provide('filterCutoff', computed(() => ({ cutoff: cutoff.value, mode: cutoffMode.value, basis: cutoffBasis.value, startDate: cutoffStart.value, endDate: cutoffEnd.value })))


const listItems = computed(() => {
    return listItemCache.build(
        groups.value,
        teamMapping.value,
    )
})

const listBaseIndex = computed(() => deriveVulnListBaseIndex(listItems.value))

const listFacets = computed(() => listBaseIndex.value.facets)

const listStaticStats = computed(() => listBaseIndex.value.staticStats)

const listGroupLookup = computed(() => listBaseIndex.value.groupLookup)

const showFilterDrawer = ref(false)
const drawerTab = ref<'scope-search' | 'statistics'>('scope-search')
const openStatisticsDrawer = () => {
    drawerTab.value = 'statistics'
    showFilterDrawer.value = true
}
watch(showFilterDrawer, open => {
    if (!open) drawerTab.value = 'scope-search'
})

const LIFECYCLE_OPTIONS = [
    { value: 'OPEN', label: 'Open', color: 'bg-red-500', description: 'No assessment has been recorded yet' },
    { value: 'INCOMPLETE', label: 'Incomplete', color: 'bg-amber-500', description: 'Missing assessment coverage or conflicting data that needs repair' },
    { value: 'READY_FOR_APPROVAL', label: 'Ready for approval', color: 'bg-violet-500', description: 'All required assessments are documented and only reviewer approval remains' },
    { value: 'ASSESSED', label: 'Assessed', color: 'bg-green-600', description: 'Complete assessments with no pending approval, including legacy assessments' },
]

const ANALYSIS_OPTIONS = [
    { value: 'NOT_SET', label: 'Not Set', color: 'bg-gray-500' },
    { value: 'EXPLOITABLE', label: 'Exploitable', color: 'bg-red-600' },
    { value: 'IN_TRIAGE', label: 'In Triage', color: 'bg-amber-500' },
    { value: 'RESOLVED', label: 'Resolved', color: 'bg-purple-500' },
    { value: 'NOT_AFFECTED', label: 'Not Affected', color: 'bg-green-500' },
    { value: 'FALSE_POSITIVE', label: 'False Positive', color: 'bg-teal-500' }
]

const allLifecycleFilterValues = computed(() => LIFECYCLE_OPTIONS.map(option => option.value))
const allAnalysisFilterValues = computed(() => ANALYSIS_OPTIONS.map(option => option.value))
const allDependencyFilterValues = computed(() => DEPENDENCY_OPTIONS.map(option => option.value as DependencyRelationship))

const taskGroupListQuery = computed<TaskVulnGroupListQuery>(() => buildTaskVulnGroupListQuery({
    parsedSearch: parsedSmartSearch.value,
    filtersReady: filtersReady.value,
    lifecycleFilters: lifecycleFilters.value,
    teamAssessmentFilter: teamAssessmentFilter.value,
    inconsistencyReasonFilters: inconsistencyReasonFilters.value,
    foundByFilters: foundByFilters.value,
    originalSeverityFilters: originalSeverityFilters.value,
    ssvcFilters: ssvcFilters.value,
    evidenceFilters: evidenceFilters.value,
    flagFilters: flagFilters.value,
    defaultLifecycleFilters: defaultLifecycleFilters.value,
    analysisFilters: analysisFilters.value,
    defaultAnalysisFilters,
    tagFilter: tagFilter.value,
    teamFilters: teamFilters.value,
    idFilter: idFilter.value,
    productComponentFilter: productComponentFilter.value,
    componentFilter: componentFilter.value,
    assigneeFilter: assigneeFilter.value,
    dependencyFilters: selectedDependencyFilters.value,
    versionFilters: versionFilterList.value,
    versionRanges: versionRanges.value,
    cvssVersionMismatchOnly: cvssVersionMismatchOnly.value,
    notRescoredOnly: notRescoredOnly.value,
    newFindingsOnly: newFindingsOnly.value,
    reopenReasonFilter: reopenReasonFilter.value,
    reopenedOnly: reopenedOnly.value,
    awaitingReviewOnly: awaitingReviewOnly.value,
    changesRequestedOnly: changesRequestedOnly.value,
    mcpAssessmentsOnly: mcpAssessmentsOnly.value,
    nonCompliantOnly: nonCompliantOnly.value,
    cutoff: cutoff.value,
    cutoffMode: cutoffMode.value,
    cutoffBasis: cutoffBasis.value,
    cutoffStart: cutoffStart.value,
    cutoffEnd: cutoffEnd.value,
    sortBy: sortBy.value,
    sortOrder: sortOrder.value,
}))

const pendingCutoffPositionPreservation = ref(false)
const handleSidebarFilterUpdate = (nextFilters: typeof filterState.value) => {
    const previousFilters = filterState.value
    const withoutCutoff = ({ cutoff: _cutoff, cutoffMode: _mode, cutoffBasis: _basis, cutoffStart: _start, cutoffEnd: _end, ...rest }: typeof filterState.value) => rest
    const changedOnlyCutoff = JSON.stringify(withoutCutoff(previousFilters)) === JSON.stringify(withoutCutoff(nextFilters))
        && (previousFilters.cutoff !== nextFilters.cutoff
            || previousFilters.cutoffMode !== nextFilters.cutoffMode
            || previousFilters.cutoffBasis !== nextFilters.cutoffBasis
            || previousFilters.cutoffStart !== nextFilters.cutoffStart
            || previousFilters.cutoffEnd !== nextFilters.cutoffEnd)
    const previousQueryKey = taskGroupListQueryKey.value
    handleFilterUpdate(nextFilters)
    pendingCutoffPositionPreservation.value = changedOnlyCutoff
        && previousQueryKey !== taskGroupListQueryKey.value
}

const taskGroupListQueryKey = computed(() => JSON.stringify(taskGroupListQuery.value))

const {
    total: taskListTotal,
    filtered: taskListFiltered,
    counts: taskListCounts,
    partial: taskListPartial,
    partialVersionsCompleted: taskListPartialVersionsCompleted,
    partialVersionsTotal: taskListPartialVersionsTotal,
    partialPublishInProgress: taskListPartialPublishInProgress,
    versionsCompleted: taskListVersionsCompleted,
    versionsTotal: taskListVersionsTotal,
    windowLoading: taskListWindowLoading,
    countsLoading: taskListCountsLoading,
    appendLoading: taskListAppendLoading,
    windowError: taskListWindowError,
    requestedQueryKey: requestedTaskGroupListQueryKey,
    hasMoreGroups: hasMoreTaskListGroups,
    reset: resetTaskGroupWindowState,
    setTaskId: setCurrentVulnTaskId,
    updateFromTaskStatus: updateTaskGroupWindowStatus,
    loadWindow: loadTaskGroupWindow,
} = useTaskGroupWindows({
    currentTaskId: currentVulnTaskId,
    groups,
    query: taskGroupListQuery,
    limit: TASK_LIST_WINDOW_LIMIT,
    processGroups: processFetchedGroups,
    onResetVisibleItems: () => resetVisibleItems(),
    deferCountsOnReset: query => Boolean(query.team),
})

const taskWideFacets = computed(() => {
    if (!currentVulnTaskId.value || !taskListCounts.value) {
        return listFacets.value
    }

    const counts = taskListCounts.value.all
    const facets = deriveVulnListFacetsFromTaskCounts(counts)
    return {
        ...facets,
        ids: counts.ids ? facets.ids : listFacets.value.ids,
    }
})

const trackedProjectVersions = ref<string[]>([])
const availableVersions = computed(() => {
    return [...new Set([...trackedProjectVersions.value, ...taskWideFacets.value.availableVersions])]
        .sort((a, b) => b.localeCompare(a, undefined, { numeric: true }))
})
const resolvedVersionFilters = computed(() => [
    ...versionFilterList.value,
    ...versionsInRanges(availableVersions.value, versionRanges.value),
])

const {
    showSearchTokenMenu,
    setSearchInput,
    activeCompletionIndex,
    smartSearchChips,
    currentSearchCompletions,
    showSearchCompletions,
    updateSearchCursorPosition,
    handleSearchFocus,
    handleSearchBlur,
    handleSearchKeydown,
    selectSearchCompletion,
    appendSearchToken,
    removeSmartSearchChip,
    clearSmartSearch,
} = useProjectVulnSearchControls({
    smartSearchInput,
    liveParsedSmartSearch,
    flushSmartSearchFilter,
    facets: taskWideFacets,
    lifecycleOptions: LIFECYCLE_OPTIONS,
    analysisOptions: ANALYSIS_OPTIONS,
    dependencyOptions: DEPENDENCY_OPTIONS,
})

// Tokens become visible exact selections; free text never changes team scope.
const pendingTeamSelections = computed(() => parsedSmartSearch.value.chips
    .filter(chip => chip.field === 'team')
    .map(chip => ({ chip, ...resolveTeamTerm(chip.value, taskWideFacets.value.teams, teamAliasGroups.value) })))
const selectTeamToken = (raw: string, team?: string) => {
    if (team) handleFilterUpdate({ ...filterState.value, teamFilters: [...new Set([...teamFilters.value, team])] })
    smartSearchInput.value = smartSearchInput.value.replace(raw, '').trim()
    flushSmartSearchFilter()
}
watch([pendingTeamSelections, loading], ([selections, isLoading]) => {
    if (isLoading) return
    // Do not resolve an older debounced query while the user is still editing it.
    if (liveParsedSmartSearch.value.teamTerms.join('\0') !== parsedSmartSearch.value.teamTerms.join('\0')) return
    const selection = selections.find(selection => selection.resolved)
    if (selection?.resolved) selectTeamToken(selection.chip.raw, selection.resolved)
})
const isTaskWindowListActive = computed(() => !!currentVulnTaskId.value)

const listFilterOptions = computed(() => ({
    smartSearch: parsedSmartSearch.value,
    tagFilter: tagFilter.value,
    teamFilters: teamFilters.value,
    idFilter: idFilter.value,
    productComponentFilter: productComponentFilter.value,
    componentFilter: componentFilter.value,
    assigneeFilter: assigneeFilter.value,
    dependencyFilter: selectedDependencyFilters.value,
    teamAssessmentFilter: teamAssessmentFilter.value,
    inconsistencyReasonFilter: inconsistencyReasonFilters.value,
    foundByFilter: foundByFilters.value,
    originalSeverityFilters: originalSeverityFilters.value,
    ssvcFilters: ssvcFilters.value,
    evidenceFilters: evidenceFilters.value,
    flagFilters: flagFilters.value,
    versionFilterList: resolvedVersionFilters.value,
    versionFilterActive: versionRanges.value.length > 0,
    cvssVersionMismatchOnly: cvssVersionMismatchOnly.value,
    notRescoredOnly: notRescoredOnly.value,
    newFindingsOnly: newFindingsOnly.value,
    reopenReasonFilter: reopenReasonFilter.value,
    reopenedOnly: reopenedOnly.value,
    awaitingReviewOnly: awaitingReviewOnly.value,
    changesRequestedOnly: changesRequestedOnly.value,
    mcpAssessmentsOnly: mcpAssessmentsOnly.value,
    nonCompliantOnly: nonCompliantOnly.value,
    cutoff: cutoffMode.value === 'between' ? '' : cutoff.value,
    cutoffMode: cutoffMode.value === 'between' && !(cutoffStart.value && cutoffEnd.value) ? 'before' : cutoffMode.value,
    cutoffBasis: cutoffBasis.value,
    cutoffStart: cutoffMode.value === 'between' && cutoffStart.value && cutoffEnd.value ? cutoffStart.value : '',
    cutoffEnd: cutoffMode.value === 'between' && cutoffStart.value && cutoffEnd.value ? cutoffEnd.value : '',
    lifecycleFilters: lifecycleFilters.value,
    analysisFilters: analysisFilters.value,
}))
const listView = computed(() => deriveVulnListFilterModel(listItems.value, listFilterOptions.value, listStaticStats.value))

const sortedItems = computed(() =>
    isTaskWindowListActive.value
        ? listItems.value
        : sortVulnListItems(listView.value.matchingItems, sortBy.value, sortOrder.value)
)

const sortedGroupLookup = computed(() => deriveVulnListGroupLookup(sortedItems.value))

const filteredGroups = computed(() => sortedGroupLookup.value.groups)

const filteredGroupCount = computed(() =>
    currentVulnTaskId.value && taskListFiltered.value != null
        ? taskListFiltered.value
        : sortedItems.value.length
)

const loadedGroupCount = computed(() => sortedItems.value.length)

const totalGroupCount = computed(() =>
    currentVulnTaskId.value && taskListTotal.value != null
        ? taskListTotal.value
        : listItems.value.length
)

const taskListPartialProgress = computed(() => {
    const completed = taskListVersionsCompleted.value ?? taskListPartialVersionsCompleted.value
    const total = taskListVersionsTotal.value ?? taskListPartialVersionsTotal.value
    if (completed == null || total == null || total <= 0) return null
    return Math.min(100, Math.round((completed / total) * 100))
})

const loadingProgressPercent = computed(() =>
    Math.max(0, Math.min(100, Math.round(loadingProgress.value || 0)))
)

const loadingProgressTitle = computed(() =>
    loadingLog.value.length > 0
        ? loadingLog.value.slice(-5).join('\n')
        : loadingMessage.value
)

const preparingListDetailMessage = computed(() => {
    if (taskListWindowLoading.value) {
        return loadingMessage.value || 'Loading vulnerability list window...'
    }
    return loadingMessage.value || 'Preparing vulnerability list...'
})

const preparingListLog = computed(() =>
    loadingLog.value
        .filter(entry => entry && entry !== preparingListDetailMessage.value)
        .slice(-3)
)

const preparingListProgressLabel = computed(() => {
    if (taskListPartialProgress.value !== null) {
        return `${taskListPartialProgress.value}%`
    }
    if (loadingProgressPercent.value > 1 && loadingProgressPercent.value < 100) {
        return `${loadingProgressPercent.value}%`
    }
    return ''
})

const preparingListProgressWidth = computed(() => {
    if (taskListPartialProgress.value !== null) {
        return taskListPartialProgress.value
    }
    if (loadingProgressPercent.value > 1 && loadingProgressPercent.value < 100) {
        return loadingProgressPercent.value
    }
    return null
})

const showPreparingListStatus = computed(() =>
    viewMode.value === 'analysis'
    && filteredGroupCount.value === 0
    && loading.value
    && !error.value
)

const showLoadingStatus = computed(() =>
    viewMode.value === 'analysis'
    && loading.value
    && !error.value
    && !showPreparingListStatus.value
)

const showTaskListStatus = computed(() =>
    isTaskWindowListActive.value
    && !loading.value
    && taskListPartial.value
)

const taskListStatusMessage = computed(() => {
    if (taskListWindowLoading.value) {
        const fetched = taskListVersionsCompleted.value
        const fetchedTotal = taskListVersionsTotal.value ?? taskListPartialVersionsTotal.value
        const completed = taskListPartialVersionsCompleted.value
        const total = taskListPartialVersionsTotal.value
        if (
            taskListPartial.value
            && completed != null
            && total != null
            && completed >= total
        ) {
            return 'All project-version snapshots are loaded; preparing the final grouped result.'
        }
        if (taskListPartial.value && fetched != null && fetchedTotal != null) {
            return `Preparing the visible partial result window. `
                + `Backend has loaded ${fetched} of ${fetchedTotal} project versions.`
        }
        if (taskListPartial.value && completed != null && total != null) {
            return `Preparing the visible partial result window for ${completed} of ${total} project versions.`
        }
        return 'Preparing the visible vulnerability window...'
    }
    if (taskListPartial.value) {
        const completed = taskListPartialVersionsCompleted.value
        const total = taskListPartialVersionsTotal.value
        if (completed != null && total != null) {
            if (completed >= total) {
                return 'All project-version snapshots are loaded; preparing the final grouped result.'
            }
            const fetched = taskListVersionsCompleted.value
            const fetchedTotal = taskListVersionsTotal.value ?? total
            if (fetched != null && fetchedTotal === total && fetched >= total) {
                return `Visible results cover ${completed} of ${total} project versions. `
                    + 'All version snapshots are loaded; preparing the final grouped result.'
            }
            if (fetched != null && fetchedTotal === total && fetched > completed) {
                return `Visible results cover ${completed} of ${total} project versions. `
                    + `Backend has loaded ${fetched} of ${total}; preparing the next visible window.`
            }
            if (taskListPartialPublishInProgress.value) {
                return `Preparing a visible result window for ${completed} of ${total} project versions.`
            }
            const remaining = Math.max(0, total - completed)
            return `Visible results cover ${completed} of ${total} project versions. `
                + `${remaining} project-version snapshots are still loading.`
        }
        return 'Vulnerability grouping is still loading project-version snapshots.'
    }
    return ''
})

const localVisibleResultCounts = computed(() =>
    deriveVulnListResultCounts(listView.value.matchingItems, {
        versions: resolvedVersionFilters.value,
        terms: parsedSmartSearch.value.versionTerms,
        teams: teamFilters.value.map(team => resolveCanonicalTeamName(teamMapping.value, team, teamRoster.value)),
    })
)

const visibleResultCounts = computed<TaskVulnGroupListCounts>(() =>
    currentVulnTaskId.value && taskListCounts.value
        ? taskListCounts.value.filtered
        : localVisibleResultCounts.value
)

const visibleFacetCounts = computed(() => currentVulnTaskId.value && taskListCounts.value
    ? taskListCounts.value.facets || taskListCounts.value.filtered
    : deriveVulnListFacetCounts(listItems.value, listFilterOptions.value, listStaticStats.value))

const resultCountsUpdating = computed(() =>
    !!currentVulnTaskId.value && (taskListWindowLoading.value || taskListCountsLoading.value)
)

const findListGroup = (groupId: string) =>
    listGroupLookup.value.groupById.get(groupId) || null

// Changing the backlog filter keeps the open editor and its draft intact.
const selectedListGroup = computed(() => selectedGroupId.value ? findListGroup(selectedGroupId.value) : null)

const {
    fullGroupCache,
    selectedGroup,
    selectedGroupLoading,
    reset: resetTaskGroupDetails,
    cacheGroup: cacheFullGroup,
    hydrateGroup: hydrateVisibleGroup,
    refreshGroup: refreshTaskGroupDetail,
} = useTaskGroupDetails({
    currentTaskId: currentVulnTaskId,
    selectedGroupId,
    selectedListGroup,
    findListGroup,
})

watch(() => [selectedGroup.value?.id, loadedProjectName.value, activity.key.value], () => {
    if (isProjectReviewRouteActive() && loadedProjectName.value === routeProjectName() && selectedGroup.value) {
        activity.record(selectedGroup.value, 'opened')
    }
})
watch(activity.key, () => { activityError.value = '' })

const openActivity = async (entry: ProjectActivity) => {
    if (activityBusy.value) return
    const context = activity.key.value
    const taskId = currentVulnTaskId.value
    const sourceId = selectedGroupId.value
    const isCurrent = () => context === activity.key.value && taskId === currentVulnTaskId.value
        && sourceId === selectedGroupId.value
    activityBusy.value = true
    activityError.value = ''
    try {
        if (!await confirmSelectedDraftBeforeLeave() || !isCurrent()) return
        const group = await refreshTaskGroupDetail(entry.id, { showLoading: false, allowStale: false, cacheResult: false })
        if (!isCurrent()) return
        if (!group) {
            activityError.value = `${entry.id} could not be reopened. It may no longer be available; try again after refreshing the project.`
            return
        }
        // A fetch can take long enough for another edit to be made.
        if (!await confirmSelectedDraftBeforeLeave() || !isCurrent()) return
        cacheFullGroup(group)
        selectGroup(group)
    } catch {
        if (context === activity.key.value) activityError.value = `${entry.id} could not be reopened. Please try again.`
    } finally {
        activityBusy.value = false
    }
}

// A refresh after a change (a save, an approval, a reload, new evidence)
// asks for the rows again in place and keeps the selection steady; see
// listSelectionAnchor. Only a new query (filters, sort) starts at the top.
const refreshTaskWindowInPlace = async () => {
    const anchor = captureSelectionAnchor()
    await loadTaskGroupWindow({ reset: true, keepPosition: true })
    await restoreSelectionAnchor(anchor)
}


const refreshActiveTaskWindowAndDetails = async () => {
    const before = selectedGroupId.value
    await refreshTaskWindowInPlace()
    // A newly selected neighbour loads through the selection watcher.
    if (selectedGroupId.value && selectedGroupId.value === before) {
        await refreshTaskGroupDetail(selectedGroupId.value, { showLoading: false })
    }
}

// Opening a vulnerability looks its exploitation evidence up. The list asks
// again only when that changed what it shows: the evidence flags of a listed
// row, or, with an evidence filter, of a vulnerability it may now list.
function refreshEvidenceFilters(event?: Event) {
    if (!isAnalysisViewActive.value || !currentVulnTaskId.value) return
    const update = (event as CustomEvent<EvidenceUpdate> | undefined)?.detail
    if (update?.cves?.length) {
        const key = update.cves.join(',')
        const listed = listItems.value.filter(item => groupCves(item.group).join(',') === key)
        const changed = listed.some(item =>
            [...evidenceSources(item.group)].sort().join(',') !== [...update.sources].sort().join(','))
        if (!changed && (listed.length || !evidenceFilters.value.length && !flagFilters.value.includes('KEV'))) return
    }
    void refreshTaskWindowInPlace()
}


const {
    handleLocalAssessmentUpdate,
    handleBulkUpdates,
    replaceGroup,
} = useProjectAssessmentUpdates({
    groups,
    fullGroupCache,
    cacheFullGroup,
    teamMapping,
    statsDirty,
    viewMode,
    fetchStats,
    isTaskWindowActive: isTaskWindowListActive,
    refreshTaskWindow: refreshActiveTaskWindowAndDetails,
    onAssessmentChanged: group => activity.record(group, 'updated'),
})

const reloadingGroupIds = ref<Set<string>>(new Set())
const groupReloadErrors = ref<Record<string, string>>({})

const setGroupReloading = (groupId: string, reloading: boolean) => {
    const next = new Set(reloadingGroupIds.value)
    if (reloading) next.add(groupId)
    else next.delete(groupId)
    reloadingGroupIds.value = next
}

const assessmentIdentity = (value: any) => [
    value?.project_uuid,
    value?.component_uuid,
    value?.vulnerability_uuid,
].map(part => String(part || '')).join('\u0000')

const applyReloadedAssessmentDetails = (group: GroupedVuln, results: any[]): GroupedVuln => {
    const byFindingId = new Map<string, any>()
    const byIdentity = new Map<string, any>()
    for (const result of results) {
        if (!result?.analysis || result.error) continue
        if (result.finding_uuid) byFindingId.set(String(result.finding_uuid), result.analysis)
        const identity = assessmentIdentity(result)
        if (identity !== '\u0000\u0000') byIdentity.set(identity, result.analysis)
    }

    return {
        ...group,
        affected_versions: (group.affected_versions || []).map(version => ({
            ...version,
            components: (version.components || []).map(component => {
                const analysis = (component.finding_uuid
                    ? byFindingId.get(String(component.finding_uuid))
                    : undefined) || byIdentity.get(assessmentIdentity(component))
                if (!analysis) return component
                return {
                    ...component,
                    analysis_state: analysis.analysisState ?? analysis.analysis_state ?? component.analysis_state,
                    analysis_details: analysis.analysisDetails ?? analysis.analysis_details ?? component.analysis_details,
                    is_suppressed: analysis.isSuppressed ?? analysis.is_suppressed ?? component.is_suppressed,
                    justification: analysis.analysisJustification ?? analysis.justification ?? component.justification,
                }
            }),
        })),
    }
}

const handleReloadGroup = async (group: GroupedVuln) => {
    if (reloadingGroupIds.value.has(group.id)) return
    setGroupReloading(group.id, true)
    const nextErrors = { ...groupReloadErrors.value }
    delete nextErrors[group.id]
    groupReloadErrors.value = nextErrors

    try {
        let sourceGroup = fullGroupCache.value[group.id] || group
        let instances = (sourceGroup.affected_versions || [])
            .flatMap(version => version.components || [])
            .filter(component => component.project_uuid && component.component_uuid && component.vulnerability_uuid)
        if (instances.length === 0 && currentVulnTaskId.value) {
            sourceGroup = await refreshTaskGroupDetail(group.id, { showLoading: false }) || sourceGroup
            instances = (sourceGroup.affected_versions || [])
                .flatMap(version => version.components || [])
                .filter(component => component.project_uuid && component.component_uuid && component.vulnerability_uuid)
        }
        if (instances.length === 0) {
            throw new Error('No vulnerability instances are available to reload')
        }

        const results = await getAssessmentDetails(instances)
        if (!Array.isArray(results)) {
            throw new Error('The reload response was invalid')
        }

        replaceGroup(applyReloadedAssessmentDetails(sourceGroup, results))
        statsDirty.value = true
        if (currentVulnTaskId.value) {
            await refreshTaskWindowInPlace()
            if (selectedGroupId.value === group.id) {
                await refreshTaskGroupDetail(group.id, { showLoading: false })
            }
        }

        const failures = results.filter(result => result?.error)
        if (failures.length > 0) {
            groupReloadErrors.value = {
                ...groupReloadErrors.value,
                [group.id]: `Reloaded with ${failures.length} failed component${failures.length === 1 ? '' : 's'}`,
            }
        }
    } catch (err: any) {
        console.error(`Failed to reload vulnerability ${group.id}:`, err)
        groupReloadErrors.value = {
            ...groupReloadErrors.value,
            [group.id]: err?.message || 'Failed to reload vulnerability',
        }
    } finally {
        setGroupReloading(group.id, false)
    }
}

projectHeaderState.bulkWorkflowHandler.value = () => {
    if (!currentVulnTaskId.value) return
    flushSmartSearchFilter()
    void nextTick(() => { showBulkWorkflowModal.value = true })
}

const handleBulkWorkflowApplied = (_result: BulkWorkflowApplyResponse) => {
    handleBulkUpdates([])
}

const exportCurrentProjectArchive = async () => {
    const name = routeProjectName()
    if (!name || name === '_all_') return
    archiveExporting.value = true
    archiveExportError.value = ''
    archiveExportTask.value = null
    const label = projectLabelOfId(name)
    archiveExportMessage.value = `Queueing archive export for ${label}...`
    try {
        const { task_id } = await startProjectArchiveExport({ project_name: name, refresh: true })
        archiveExportTask.value = {
            id: task_id,
            kind: 'export',
            status: 'pending',
            message: `Queued archive export for ${label}`,
            progress: 0,
        }
        const task = await waitForProjectArchiveTask(task_id, (status) => {
            archiveExportTask.value = status
            archiveExportMessage.value = status.message
        })
        archiveExportTask.value = task
        archiveExportMessage.value = `Archive ready for ${label}`
        window.location.href = getProjectArchiveTaskDownloadUrl(task.id)
    } catch (err: any) {
        archiveExportError.value = err.message || 'Project archive export failed'
    } finally {
        archiveExporting.value = false
    }
}

const detailOpen = computed(() => viewMode.value === 'analysis' && !!selectedGroupId.value && !!(selectedGroup.value || selectedGroupLoading.value))
const { showReviewBacklog, showStatisticsRail, isFilterRailVisible } = useProjectViewLayout(viewMode, detailOpen)
const selectedIndex = computed(() => sortedItems.value.findIndex(item => item.id === selectedGroupId.value))
const backButton = ref<HTMLButtonElement | null>(null)
const navigateFinding = async (direction: -1 | 1) => {
    const id = selectedGroupId.value
    if (selectedIndex.value < 0) return
    if (direction === 1 && selectedIndex.value + 1 === sortedItems.value.length && hasMoreTaskListGroups.value) {
        await loadTaskGroupWindow({ reset: false })
    }
    if (selectedGroupId.value !== id) return
    const target = sortedItems.value[selectedIndex.value + direction]
    if (target) {
        await selectGroupWithDraftGuard(target.group)
        if (showReviewBacklog.value && selectedGroupId.value === target.id) {
            await nextTick()
            const offset = rowOffset(target.id)
            const listHeight = listScrollContainer.value?.clientHeight ?? 0
            if (offset == null || offset < 0 || offset + (listRow(target.id)?.offsetHeight ?? 0) > listHeight) {
                await placeRowAt(target.id, listHeight / 3)
            }
        }
    }
}

const isAnalysisViewActive = computed(() => viewMode.value === 'analysis' && !error.value)
const isAnalysisWorkspaceActive = isAnalysisViewActive
// Statistics scroll inside the page like the analysis list does; the app shell clips the rest.
const isStatisticsViewActive = computed(() => viewMode.value === 'statistics' && !error.value)
const {
    visibleItems: visibleListItems,
    visibleEndIndex,
    virtualPaddingTop,
    virtualPaddingBottom,
    scrollContainer: listScrollContainer,
    resetVisibleItems,
    scrollToTop: scrollListTo,
    setItemElement: setListItemElement,
    getItemOffset: listItemOffset,
} = useVisibleGroupWindow({
    items: sortedItems,
    getItemKey: item => item.id,
    itemGap: 8,
    isActive: isAnalysisViewActive,
    batchSize: 40,
    estimatedItemHeight: 88,
    overscan: 8,
})

// Enable transitions for result changes only. Scrolling the virtual window
// must mount and release its rows immediately.
const animateResultChange = ref(false)
watch(sortedItems, async () => {
    animateResultChange.value = !loading.value && window.matchMedia?.('(prefers-reduced-motion: no-preference)').matches === true
    await nextTick()
    animateResultChange.value = false
})

const prepareLeavingRow = (element: Element) => {
    if (!animateResultChange.value || !(element instanceof HTMLElement)) return
    element.style.top = `${element.offsetTop}px`
    element.inert = true
}

const measureListRow = (item: (typeof sortedItems.value)[number], element: any) => {
    setListItemElement(item, element?.$el || null)
}

const setListScrollContainer = (element: any) => {
    listScrollContainer.value = element as HTMLElement | null
}

const listRow = (id: string): HTMLElement | null => {
    const container = listScrollContainer.value
    if (!container) return null
    return [...container.querySelectorAll<HTMLElement>('.vuln-card[data-group-id]')]
        .find(row => row.dataset.groupId === id) || null
}

const rowOffset = (id: string): number | null => {
    const container = listScrollContainer.value
    const row = listRow(id)
    if (!container || !row) return null
    return row.getBoundingClientRect().top - container.getBoundingClientRect().top
}

const firstVisibleRowId = (): string | null => {
    const container = listScrollContainer.value
    if (!container) return null
    const top = container.getBoundingClientRect().top
    const row = [...container.querySelectorAll<HTMLElement>('.vuln-card[data-group-id]')]
        .find(candidate => candidate.getBoundingClientRect().bottom > top)
    return row?.dataset.groupId || null
}

/** The selected row, else the first visible one, with its neighbours. */
const captureSelectionAnchor = (): ListAnchor | null => {
    const ids = sortedItems.value.map(item => item.id)
    const selected = selectedGroupId.value && ids.includes(selectedGroupId.value)
        ? selectedGroupId.value
        : null
    const anchorId = selected || firstVisibleRowId()
    if (!anchorId) return null
    return captureListAnchor(ids, anchorId, { selected: !!selected, offset: rowOffset(anchorId) })
}

const listAnnouncement = ref('')

const placeRowAt = async (id: string, offset: number) => {
    const index = sortedItems.value.findIndex(item => item.id === id)
    if (index < 0 || !listScrollContainer.value) return
    if (rowOffset(id) == null) {
        scrollListTo(Math.max(0, listItemOffset(index) - offset))
        await nextTick()
    }
    const current = rowOffset(id)
    if (current != null && listScrollContainer.value) {
        scrollListTo(listScrollContainer.value.scrollTop + current - offset)
    }
}

const waitForListLayout = async () => {
    await nextTick()
    if (typeof requestAnimationFrame === 'function') {
        // ResizeObserver measures wrapped cards between these frames; its
        // spacer updates must land before correcting the list position.
        await new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve())))
    }
    await nextTick()
}

let listPlacementVersion = 0
const placeRowAfterLayout = async (id: string, offset: number, expectedSelection: string | null = id) => {
    const version = ++listPlacementVersion
    let interrupted = false
    const interrupt = () => { interrupted = true }
    const interactions = ['pointerdown', 'wheel', 'touchstart', 'keydown'] as const
    for (const event of interactions) document.addEventListener(event, interrupt, { capture: true, passive: true })
    const container = listScrollContainer.value
    try {
        // The first pass can reveal an unmeasured virtual row. Bound the
        // follow-up corrections while its actual height enters the window.
        for (let pass = 0; pass < 3; pass++) {
            await waitForListLayout()
            if (interrupted || version !== listPlacementVersion || selectedGroupId.value !== expectedSelection
                || listScrollContainer.value !== container) return false
            await placeRowAt(id, offset)
        }
        return true
    } finally {
        for (const event of interactions) document.removeEventListener(event, interrupt, true)
    }
}

watch(detailOpen, async (open) => {
    if (open) {
        await nextTick()
        backButton.value?.focus({ preventScroll: true })
        if (showReviewBacklog.value && selectedGroupId.value) {
            await placeRowAfterLayout(selectedGroupId.value, Math.max(0, (openingRowOffset ?? projectToolbarOffset.value) - projectToolbarOffset.value))
        }
    }
}, { immediate: true })

const restoreSelectionAnchor = async (anchor: ListAnchor | null) => {
    if (!anchor) return
    await nextTick()
    const resolution = resolveListAnchor(anchor, sortedItems.value.map(item => item.id))
    if (anchor.selected && selectedGroupId.value === anchor.id && resolution.id !== anchor.id) {
        const target = resolution.id ? sortedGroupLookup.value.groupById.get(resolution.id) : null
        if (target) {
            await selectGroupWithDraftGuard(target)
            if (selectedGroupId.value === target.id) {
                listAnnouncement.value = `${anchor.id} left the list; selected ${target.id}, the ${resolution.reason === 'next' ? 'next' : 'previous'} vulnerability.`
            }
        } else {
            listAnnouncement.value = `${anchor.id} left the list; no other vulnerability is listed.`
        }
    }
    if (resolution.id && anchor.offset != null) {
        if (anchor.selected) {
            if (selectedGroupId.value === resolution.id) {
                await placeRowAfterLayout(resolution.id, anchor.offset)
            }
        } else {
            await nextTick()
            await placeRowAt(resolution.id, anchor.offset)
        }
    }
}

const hasMeasuredListViewport = () => {
    const element = listScrollContainer.value
    if (!element) return false
    return (element.clientHeight || element.getBoundingClientRect().height || 0) > 0
}

watch(selectedGroupId, (groupId) => {
    if (groupId) {
        void hydrateVisibleGroup(groupId)
    }
})

watch(isFilterRailVisible, (visible) => {
    if (visible) showFilterDrawer.value = false
})

watch(() => viewMode.value, () => {
    showFilterDrawer.value = false
})

// Changed rows (a save, a refresh in place, more rows) keep the scroll
// position; a new query starts at the top: the task window resets it when
// the first window of a new query arrives, the local list here.
watch(() => JSON.stringify([listFilterOptions.value, sortBy.value, sortOrder.value]), () => {
    if (!currentVulnTaskId.value) {
        if (pendingCutoffPositionPreservation.value) {
            pendingCutoffPositionPreservation.value = false
            return
        }
        resetVisibleItems()
    }
})

watch([sortedItems, loading], () => {
    // A cold link can name a finding before grouping returns the first list.
    if (!currentVulnTaskId.value && (loading.value || error.value)) return
    if (selectedGroupId.value && !selectedListGroup.value && !currentVulnTaskId.value) {
        closeSelectedGroup()
    } else if (selectedGroupId.value && !selectedGroup.value) {
        void hydrateVisibleGroup(selectedGroupId.value)
    }
})

watch([taskGroupListQueryKey, loading], ([queryKey, isLoading]) => {
    // A filter can change while the initial window is still loading.
    if (!currentVulnTaskId.value || isLoading || error.value || queryKey === requestedTaskGroupListQueryKey.value) return
    const keepPosition = pendingCutoffPositionPreservation.value
    pendingCutoffPositionPreservation.value = false
    void loadTaskGroupWindow({ reset: true, keepPosition })
})

watch([visibleEndIndex, loadedGroupCount, hasMoreTaskListGroups], () => {
    if (!isAnalysisViewActive.value || !hasMoreTaskListGroups.value) return
    if (!hasMeasuredListViewport()) return
    if (taskListWindowLoading.value || taskListAppendLoading.value) return
    if (visibleEndIndex.value >= loadedGroupCount.value - 20) {
        void loadTaskGroupWindow({ reset: false })
    }
})

defineExpose({ filteredGroups })

const activeFilterChips = computed(() => buildActiveFilterChips({
    lifecycleFilters: lifecycleFilters.value,
    lifecycleOptions: LIFECYCLE_OPTIONS,
    teamAssessmentFilter: teamAssessmentFilter.value,
    inconsistencyReasonFilters: inconsistencyReasonFilters.value,
    foundByFilters: foundByFilters.value,
    inconsistencyReasonOptions: INCONSISTENCY_REASON_OPTIONS,
    originalSeverityFilters: originalSeverityFilters.value,
    ssvcFilters: ssvcFilters.value,
    evidenceFilters: evidenceFilters.value,
    flagFilters: flagFilters.value,
    analysisFilters: analysisFilters.value,
    analysisOptions: ANALYSIS_OPTIONS,
    dependencyFilters: selectedDependencyFilters.value,
    dependencyOptions: DEPENDENCY_OPTIONS,
    idFilter: idFilter.value,
    tagFilter: tagFilter.value,
    teamFilters: teamFilters.value,
    productComponentFilter: productComponentFilter.value,
    componentFilter: componentFilter.value,
    assigneeFilter: assigneeFilter.value,
    versionFilters: [...versionFilterList.value, ...versionRanges.value],
    cvssVersionMismatchOnly: cvssVersionMismatchOnly.value,
    notRescoredOnly: notRescoredOnly.value,
    newFindingsOnly: newFindingsOnly.value,
    reopenReasonFilter: reopenReasonFilter.value,
    reopenedOnly: reopenedOnly.value,
    awaitingReviewOnly: awaitingReviewOnly.value,
    changesRequestedOnly: changesRequestedOnly.value,
    mcpAssessmentsOnly: mcpAssessmentsOnly.value,
    nonCompliantOnly: nonCompliantOnly.value,
    cutoff: cutoff.value,
    cutoffMode: cutoffMode.value,
    cutoffBasis: cutoffBasis.value,
    cutoffStart: cutoffStart.value,
    cutoffEnd: cutoffEnd.value,
}))

const removeActiveFilterChip = (key: ActiveFilterChipKey) => {
    if (key === 'originalSeverity') { originalSeverityFilters.value = []; return }
    if (key === 'ssvc') { ssvcFilters.value = []; return }
    if (key === 'evidence') { evidenceFilters.value = []; return }
    if (key === 'flags') { flagFilters.value = []; return }
    switch (key) {
        case 'lifecycle':
            lifecycleFilters.value = allLifecycleFilterValues.value
            break
        case 'teamAssessment':
            teamAssessmentFilter.value = 'ANY'
            break
        case 'inconsistencyReason':
            inconsistencyReasonFilters.value = []
            break
        case 'foundBy':
            foundByFilters.value = []
            break
        case 'analysis':
            analysisFilters.value = allAnalysisFilterValues.value
            break
        case 'dependency':
            dependencyFilter.value = allDependencyFilterValues.value
            break
        case 'id':
            idFilter.value = ''
            break
        case 'tag':
            teamFilters.value = []
            teamAssessmentFilter.value = 'ANY'
            break
        case 'productComponent':
            productComponentFilter.value = ''
            break
        case 'component':
            componentFilter.value = ''
            break
        case 'assignee':
            assigneeFilter.value = ''
            break
        case 'versions':
            versionFilterInput.value = ''
            versionRanges.value = []
            break
        case 'cvss':
            cvssVersionMismatchOnly.value = false
            break
        case 'notRescored':
            notRescoredOnly.value = false
            break
        case 'reopened':
            reopenReasonFilter.value = ''
            reopenedOnly.value = false
            break
        case 'newFindings':
            newFindingsOnly.value = false
            break
        case 'mcpAssessments':
            mcpAssessmentsOnly.value = false
            break
        case 'nonCompliant':
            nonCompliantOnly.value = false
            break
        case 'changesRequested':
            changesRequestedOnly.value = false
            break
        case 'awaitingReview':
            // Through the update, so a reviewer's choice outlives a reload.
            handleFilterUpdate({ ...filterState.value, awaitingReviewOnly: false })
            break
        case 'cutoff':
            cutoff.value = ''
            cutoffMode.value = 'before'
            cutoffBasis.value = 'published'
            cutoffStart.value = ''
            cutoffEnd.value = ''
            break
    }
}

const customFilterArgs = computed(() => ({
    originalSeverityFilters: originalSeverityFilters.value,
    ssvcFilters: ssvcFilters.value,
    evidenceFilters: evidenceFilters.value,
    flagFilters: flagFilters.value,
    smartSearchInput: smartSearchInput.value,
    idFilter: idFilter.value,
    tagFilter: tagFilter.value,
    teamFilters: teamFilters.value,
    productComponentFilter: productComponentFilter.value,
    componentFilter: componentFilter.value,
    assigneeFilter: assigneeFilter.value,
    versionFilters: [...versionFilterList.value, ...versionRanges.value],
    cvssVersionMismatchOnly: cvssVersionMismatchOnly.value,
    notRescoredOnly: notRescoredOnly.value,
    newFindingsOnly: newFindingsOnly.value,
    reopenReasonFilter: reopenReasonFilter.value,
    reopenedOnly: reopenedOnly.value,
    awaitingReviewOnly: awaitingReviewOnly.value,
    changesRequestedOnly: changesRequestedOnly.value,
    mcpAssessmentsOnly: mcpAssessmentsOnly.value,
    nonCompliantOnly: nonCompliantOnly.value,
    cutoff: cutoff.value,
    cutoffStart: cutoffStart.value,
    cutoffEnd: cutoffEnd.value,
    sortBy: sortBy.value,
    sortOrder: sortOrder.value,
    lifecycleFilters: lifecycleFilters.value,
    teamAssessmentFilter: teamAssessmentFilter.value,
    inconsistencyReasonFilters: inconsistencyReasonFilters.value,
    foundByFilters: foundByFilters.value,
    defaultTeamAssessmentFilter: teamFilters.value.length ? defaultTeamAssessmentFilter.value : 'ANY',
    defaultAwaitingReviewOnly: defaultAwaitingReviewOnly.value,
    defaultLifecycleFilters: defaultLifecycleFilters.value,
    analysisFilters: analysisFilters.value,
    defaultAnalysisFilters,
    dependencyFilters: selectedDependencyFilters.value,
    defaultDependencyFilters: allDependencyFilterValues.value,
}))
const activeFactoryViewName = computed(() => {
    const preset = activeFilterPreset(filterState.value, {
        inconsistencyReasons: INCONSISTENCY_REASON_OPTIONS.map(option => option.value),
    })
    if (!preset) return ''
    const scopeWithoutPresetStatus = {
        ...customFilterArgs.value,
        newFindingsOnly: false,
        reopenReasonFilter: '',
        reopenedOnly: false,
        awaitingReviewOnly: defaultAwaitingReviewOnly.value,
        lifecycleFilters: defaultLifecycleFilters.value,
        teamAssessmentFilter: customFilterArgs.value.defaultTeamAssessmentFilter,
        inconsistencyReasonFilters: [],
        foundByFilters: [],
    }
    if (hasCustomProjectVulnFilterState(scopeWithoutPresetStatus)) return ''
    return FILTER_PRESETS.find(option => option.key === preset)?.label || ''
})
const hasCustomFilterState = computed(() => hasCustomProjectVulnFilterState(customFilterArgs.value))
// Bulk Changes: whether the list filters are the user's own (the sort does
// not count), and what they are, for its scope.
const bulkListFiltersCustom = computed(() => hasCustomProjectVulnFilterState({
    ...customFilterArgs.value,
    sortBy: defaultSort.value.sortBy,
    sortOrder: defaultSort.value.sortOrder,
}))
const bulkScopeLabels = computed(() => [...smartSearchChips.value, ...activeFilterChips.value]
    .map(chip => String(chip.label || '')).filter(Boolean))

const filterSidebarProps = computed(() => ({
    filters: filterState.value,
    // Reset also returns from other filters to a default view (ADR 0015).
    hasCustomFilters: hasCustomFilterState.value || (
        defaultViewQuery.value != null
        && filterQueryString(parseFilterQueryString(defaultViewQuery.value)) !== currentViewQuery.value
    ),
    availableVersions: availableVersions.value,
    lifecycleOptions: LIFECYCLE_OPTIONS,
    inconsistencyReasonOptions: INCONSISTENCY_REASON_OPTIONS,
    analysisOptions: ANALYSIS_OPTIONS,
    copiedUrl: copiedUrl.value,
    resultCounts: visibleResultCounts.value,
    facetCounts: visibleFacetCounts.value,
    countsUpdating: resultCountsUpdating.value,
    teamOptions: taskWideFacets.value.teams,
    teamAliases: teamAliasGroups.value,
    cacheStatusState: cacheStatusState.value,
    cacheStatusLabel: cacheStatusLabel.value,
    cacheStatusAge: cacheStatusAge.value,
    cacheStatusTooltip: cacheStatusText.value,
    cacheStatusDetail: cacheStatus.value,
    sortOptions: SORT_OPTIONS,
    dependencyOptions: DEPENDENCY_OPTIONS,
}))

// The project's entry in the project list. It carries the capability flags
// (ADR 0024): what the header and the cards may offer. A project the list does
// not return, or a failed lookup, keeps the defaults, so the header never
// hides a control because of a failed request. The entry also says when two
// projects have this full name.
const projectCapabilities = ref<Project | null>(null)
provide('projectCapabilities', projectCapabilities)
// Every version of the project, as the project list gives them. Each says
// for itself whether it has a report on its vulnerability check.
const projectVersions = ref<Project[]>([])
// The system the texts of this page name as the place assessments go to and
// come from; null for a project mosa holds itself (lib/projectExternalSystem.ts).
// The list of all projects names the system all projects share, or a neutral
// name when it holds projects of several systems.
const allProjects = ref<Project[]>([])
const externalSystem = computed(() => (
    routeProjectName() === '_all_'
        ? sharedExternalSystem(allProjects.value)
        : externalSystemOf(projectCapabilities.value)
))
provide('externalSystem', externalSystem)
// The page that manages the uploaded SBOMs of the project. This page is
// addressed by the full name; that one takes the name inside the namespace.
const manageSbomsPath = computed(() => (
    projectCapabilities.value && projectSupports(projectCapabilities.value, 'sbomUpload')
        ? directProjectPagePath(localProjectName(projectCapabilities.value))
        : null
))
// The project the flags were asked for. The header state is synced on every
// selection in the list; the flags are asked once per project.
let capabilitiesProject: string | null = null
const loadProjectCapabilities = async (name: string) => {
    if (name === capabilitiesProject) return
    capabilitiesProject = name
    projectCapabilities.value = null
    projectVersions.value = []
    allProjects.value = []
    trackedProjectVersions.value = []
    if (!name) return
    try {
        const projects = await getProjects(name === '_all_' ? undefined : name)
        if (capabilitiesProject !== name) return
        if (name === '_all_') {
            allProjects.value = projects
            return
        }
        projectVersions.value = projects.filter((project) => project.name === name)
        projectCapabilities.value = projectVersions.value[0] ?? null
        trackedProjectVersions.value = projectVersions.value
            .map((project) => project.version).filter(Boolean)
    } catch {
        // Forget the project, so the next sync of the header asks again.
        if (capabilitiesProject === name) capabilitiesProject = null
    }
}

const syncProjectHeaderState = () => {
    const name = routeProjectName()
    const isAllProjects = name === '_all_'
    void loadProjectCapabilities(name)
    projectHeaderState.currentProjectName.value = isAllProjects ? null : name
    projectHeaderState.isAllProjects.value = isAllProjects
    if (!isAllProjects && name) {
        projectHeaderState.lastProjectName.value = name
        projectHeaderState.lastProjectPath.value = route.fullPath || `/project/${name}`
    }
    projectHeaderState.isReviewer.value = currentUserRole.value === 'REVIEWER'
}

const hydrateSelectedRouteGroup = () => {
    if (selectedGroupId.value) {
        void hydrateVisibleGroup(selectedGroupId.value)
    }
}

const syncStatsForProjectRoute = () => {
    if (viewMode.value === 'statistics') {
        fetchStats()
    } else {
        stats.value = null // Reset stats to force refresh if they toggle back
    }
}

const loadProjectRouteState = () => {
    if (!isProjectReviewRouteActive()) return

    const name = routeProjectName()
    syncSelectedGroupFromRoute()
    if (route.query.vuln) {
        viewMode.value = 'analysis'
    }
    syncProjectHeaderState()

    if (loadedProjectName.value === name && !error.value) {
        // Nothing renewed the list while another page was open.
        void renewTaskLease()
        hydrateSelectedRouteGroup()
        syncStatsForProjectRoute()
        return
    }

    if (loadingProjectName.value === name) {
        hydrateSelectedRouteGroup()
        return
    }

    void fetchVulns()
    syncStatsForProjectRoute()
}

watch([() => route.path, () => route.params.name], () => {
    loadProjectRouteState()
}, { immediate: true })

watch(() => route.query.vuln, (vulnId) => {
    if (!isProjectReviewRouteActive()) return
    syncSelectedGroupFromRoute()
    if (vulnId) {
        viewMode.value = 'analysis'
    }
    syncProjectHeaderState()
    hydrateSelectedRouteGroup()
})

watch(currentUserRole, (role) => {
    projectHeaderState.isReviewer.value = (role || 'ANALYST') === 'REVIEWER'
}, { immediate: true })
</script>

<template>
  <div
      :class="[
          'project-view relative overflow-x-visible min-h-0',
          showReviewBacklog && 'with-review-backlog',
          showStatisticsRail && 'with-statistics-rail',
          isAnalysisWorkspaceActive || isStatisticsViewActive
              ? 'h-full overflow-visible'
              : ''
      ]"
  >
    <div
        v-if="resultCountsUpdating && !loading"
        role="progressbar"
        aria-label="Updating filtered results"
        class="filter-progress pointer-events-none fixed inset-x-0 top-0 z-[101] h-[3px] overflow-hidden bg-blue-500/20"
    >
        <div class="h-full w-1/3 bg-[var(--mosa-action)]"></div>
    </div>
    <!-- z-40: the toolbar's popups (Filter, Gone findings, CycloneDX,
         Archive) open over the cards below, whose sticky header bars are
         z-30; full-screen dialogs stay above at z-[60] and up. -->
    <div
        v-if="viewMode === 'analysis' && !error"
        :inert="detailOpen || undefined"
        :class="{ invisible: detailOpen }"
        :ref="setProjectToolbarElement"
        data-testid="project-toolbar"
        class="mosa-project-toolbar absolute inset-x-0 top-0 z-40 rounded-2xl p-2"
        @keydown.esc="showSearchTokenMenu = false"
    >
        <div class="mosa-project-toolbar-surface absolute inset-0 z-0 rounded-2xl" aria-hidden="true"></div>
        <div class="relative z-10 flex flex-col gap-2">
            <div v-for="selection in pendingTeamSelections.filter(item => !item.resolved)" :key="selection.chip.raw" class="mb-2 rounded-xl border border-gray-600/50 p-3 text-sm" role="status">
                <p>{{ selection.matches.length ? `Choose a team for ${selection.chip.raw}:` : `No team matches ${selection.chip.value}.` }}</p>
                <button v-for="team in selection.matches" :key="team" type="button" class="m-1 rounded border border-gray-600/60 px-2 py-1 focus-visible:outline focus-visible:outline-blue-400" @click="selectTeamToken(selection.chip.raw, team)">{{ team }}</button>
                <button type="button" class="m-1 underline" @click="selectTeamToken(selection.chip.raw)">Remove team search</button>
            </div>
            <!-- The search keeps at least 22rem; when the actions do not fit
                 beside it, they move to a line of their own and wrap there. -->
            <div class="flex flex-wrap items-center gap-2" data-testid="project-toolbar-row">
              <div class="flex min-w-0 flex-[1_1_22rem] items-center gap-2" data-testid="project-toolbar-search">
                <button
                    v-if="!isFilterRailVisible"
                    type="button"
                    title="Open filters"
                    class="inline-flex h-10 shrink-0 items-center gap-2 rounded-xl border border-gray-600/50 bg-slate-950/35 px-3 text-xs font-semibold uppercase tracking-wider text-slate-200 transition-colors hover:bg-slate-900/55 hover:text-gray-100"
                    @click="showFilterDrawer = true"
                >
                    <SlidersHorizontal :size="15" />
                    <span class="hidden sm:inline">Filters</span>
                </button>
                <div class="relative min-w-0 flex-1">
                    <Search :size="16" class="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
                    <input
                        :ref="setSearchInput"
                        v-model="smartSearchInput"
                        type="search"
                        class="h-10 w-full rounded-xl border border-gray-600/50 bg-slate-950/45 pl-9 pr-9 text-sm font-medium text-gray-100 outline-none transition-colors placeholder:text-gray-600 focus:border-blue-500/50 focus:bg-slate-950/65"
                        :data-connected-dropdown-trigger="showSearchCompletions ? 'below' : undefined"
                        placeholder="Search CVE, component, team, assignee, version..."
                        @focus="handleSearchFocus"
                        @blur="handleSearchBlur"
                        @input="updateSearchCursorPosition"
                        @click="updateSearchCursorPosition"
                        @keyup="updateSearchCursorPosition"
                        @keydown="handleSearchKeydown"
                    />
                    <button
                        v-if="smartSearchInput"
                        type="button"
                        class="absolute right-2 top-1/2 inline-flex h-6 w-6 -translate-y-1/2 items-center justify-center rounded-lg text-gray-400 transition-colors hover:bg-gray-700/60 hover:text-gray-100"
                        title="Clear search"
                        @click="clearSmartSearch"
                    >
                        <X :size="13" />
                        <span class="sr-only">Clear search</span>
                    </button>
                    <div
                        v-if="showSearchCompletions"
                        data-connected-dropdown-panel="below"
                        class="mosa-dropdown-surface absolute left-0 right-0 top-full z-50 max-h-64 overflow-y-auto rounded-xl border border-gray-600/50 bg-gray-950/95 p-1 shadow-2xl"
                    >
                        <button
                            v-for="(completion, index) in currentSearchCompletions"
                            :key="`${completion.detail}-${completion.value}`"
                            type="button"
                            :class="[
                                'flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left transition-colors',
                                activeCompletionIndex === index
                                    ? 'bg-blue-500/15 text-white'
                                    : 'text-gray-300 hover:bg-gray-700/60 hover:text-gray-100'
                            ]"
                            @mouseenter="activeCompletionIndex = index"
                            @mousedown.prevent="selectSearchCompletion(completion)"
                        >
                            <span class="min-w-0 truncate text-sm font-semibold">{{ completion.label }}</span>
                            <span class="shrink-0 rounded bg-gray-700/30 px-1.5 py-0.5 text-micro font-semibold uppercase tracking-wide text-gray-500">
                                {{ completion.detail }}
                            </span>
                        </button>
                    </div>
                </div>
                <div class="relative shrink-0">
                    <button
                        ref="searchTokenTrigger"
                        type="button"
                        title="Insert search filter"
                        aria-haspopup="menu"
                        :aria-expanded="showSearchTokenMenu"
                        :data-connected-dropdown-trigger="showSearchTokenMenu ? 'below' : undefined"
                        class="inline-flex h-10 items-center gap-2 rounded-xl border border-gray-600/50 bg-slate-950/35 px-3 text-xs font-semibold uppercase tracking-wider text-slate-200 transition-colors hover:bg-slate-900/55 hover:text-gray-100"
                        @click="toggleSearchTokenMenu"
                    >
                        <Plus :size="14" />
                        <span class="hidden sm:inline">Filter</span>
                        <ChevronDown :size="12" class="shrink-0 text-gray-400 transition-transform" :class="showSearchTokenMenu && 'rotate-180'" aria-hidden="true" />
                    </button>
                    <div
                        v-if="showSearchTokenMenu"
                        data-connected-dropdown-panel="below"
                        :data-connected-dropdown-extend="searchTokenMenuExtends ? 'left' : undefined"
                        :style="searchTokenMenuStyle"
                        class="mosa-dropdown-surface absolute right-0 top-full z-50 w-52 overflow-hidden rounded-xl border border-gray-600/50 bg-gray-950/95 p-1 shadow-2xl"
                    >
                        <button
                            v-for="shortcut in SEARCH_TOKEN_SHORTCUTS"
                            :key="shortcut.value"
                            type="button"
                            class="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs font-semibold uppercase tracking-wide text-gray-300 transition-colors hover:bg-gray-700/60 hover:text-gray-100"
                            @click="appendSearchToken(shortcut.value)"
                        >
                            <span>{{ shortcut.label }}</span>
                            <span class="text-micro text-gray-500">{{ shortcut.value }}</span>
                        </button>
                    </div>
                </div>
              </div>
              <div class="ml-auto flex min-w-0 flex-wrap items-center justify-end gap-2" data-testid="project-toolbar-actions">
                <ProjectActivityMenu v-if="!detailOpen"
                    :entries="activity.entries.value" :persistent="activity.persistent.value"
                    :busy="activityBusy" :error="activityError"
                    @open="openActivity" @clear="activity.clear"
                />
                <GoneFindingsPanel
                    :project-name="($route.params.name as string)"
                    :can-acknowledge="projectHeaderState.isReviewer.value"
                />
                <CycloneDxExportMenu :project-name="($route.params.name as string)" />
                <router-link
                    :to="`/project/${encodeURIComponent($route.params.name as string)}/sbom?from=${encodeURIComponent($route.fullPath)}`"
                    aria-label="SBOM hierarchy"
                    class="inline-flex h-10 items-center rounded-xl border border-gray-600/50 bg-slate-950/35 px-3 text-xs font-semibold uppercase tracking-wider text-slate-200 transition-colors hover:bg-slate-900/55 hover:text-gray-100"
                >SBOM</router-link>
                <SourceSyncMenu
                    v-if="projectHeaderState.isReviewer.value && projectSupports(projectCapabilities, 'sync')"
                    :project-name="($route.params.name as string)"
                />
                <router-link
                    v-if="manageSbomsPath"
                    :to="manageSbomsPath"
                    class="inline-flex h-10 shrink-0 items-center gap-2 rounded-xl border border-gray-600/50 bg-slate-950/35 px-3 text-xs font-semibold uppercase tracking-wider text-slate-200 transition-colors hover:bg-slate-900/55 hover:text-gray-100"
                    data-testid="manage-sboms"
                >
                    Manage SBOMs
                </router-link>
                <button
                    v-if="currentUserRole === 'REVIEWER' && projectSupports(projectCapabilities, 'archive')"
                    type="button"
                    title="Export project archive"
                    :disabled="archiveExporting"
                    class="inline-flex h-10 shrink-0 items-center gap-2 rounded-xl border border-gray-600/50 bg-slate-950/35 px-3 text-xs font-semibold uppercase tracking-wider text-slate-200 transition-colors hover:bg-slate-900/55 hover:text-gray-100 disabled:cursor-wait disabled:opacity-60"
                    @click="exportCurrentProjectArchive"
                >
                    <Loader2 v-if="archiveExporting" :size="14" class="animate-spin" />
                    <Archive v-else :size="14" />
                    <span class="hidden sm:inline">{{ archiveExporting ? 'Exporting' : 'Archive' }}</span>
                </button>
                <button
                    v-if="hasCustomFilterState"
                    type="button"
                    class="hidden h-10 shrink-0 rounded-xl border border-gray-600/50 bg-slate-950/35 px-3 text-xs font-semibold uppercase tracking-wider text-gray-400 transition-colors hover:bg-gray-700/60 hover:text-gray-100 sm:inline-flex sm:items-center"
                    @click="resetFilters"
                >
                    Reset
                </button>
              </div>
            </div>
            <ProjectNameConflictNotice
                v-if="projectCapabilities?.mosaNameConflict"
                class="rounded-xl border border-amber-400/20 bg-amber-500/10 p-3"
            />
            <VulnerabilityCheckNotice
                :versions="projectVersions"
                :project-name="($route.params.name as string)"
                :can-check-again="projectHeaderState.isReviewer.value && projectSupports(projectCapabilities, 'sync')"
            />
            <div
                v-if="showLoadingStatus"
                class="rounded-xl border border-blue-400/20 bg-blue-500/10 p-3 text-sm text-blue-100"
                role="status"
                data-testid="loading-status"
                :title="loadingProgressTitle"
            >
                <div class="flex flex-wrap items-center justify-between gap-3">
                    <span class="inline-flex min-w-0 flex-1 items-center gap-2">
                        <Loader2 :size="14" class="shrink-0 animate-spin text-blue-200" />
                        <span class="min-w-0 truncate">{{ loadingMessage }}</span>
                    </span>
                    <span
                        v-if="loadingProgressPercent > 1"
                        class="shrink-0 text-xs font-bold tabular-nums text-blue-50"
                    >
                        {{ loadingProgressPercent }}%
                    </span>
                </div>
                <div class="mt-3 h-2 overflow-hidden rounded bg-gray-950/30">
                    <div
                        v-if="loadingProgressPercent <= 1"
                        class="h-full w-1/3 animate-pulse rounded-full bg-blue-300/70"
                    ></div>
                    <div
                        v-else
                        class="h-full rounded-full bg-blue-300 transition-all duration-300"
                        :style="{ width: `${loadingProgressPercent}%` }"
                    ></div>
                </div>
            </div>
            <div
                v-if="archiveExportMessage || archiveExportError"
                class="rounded-xl border p-3 text-sm"
                :class="archiveExportError ? 'border-red-400/20 bg-red-500/10 text-red-200' : 'border-blue-400/20 bg-blue-500/10 text-blue-100'"
                role="status"
            >
                <div class="flex flex-wrap items-center justify-between gap-3">
                    <span class="min-w-0 flex-1 truncate">{{ archiveExportError || archiveExportMessage }}</span>
                    <span v-if="archiveExportTask && !archiveExportError" class="text-xs font-bold text-blue-200">{{ archiveExportProgress }}%</span>
                    <a
                        v-if="archiveExportDownloadUrl"
                        :href="archiveExportDownloadUrl"
                        class="inline-flex items-center gap-1 rounded-lg border border-green-400/30 bg-green-500/15 px-2.5 py-1.5 text-xs font-bold text-green-100 transition-colors hover:bg-green-500/25"
                    >
                        <Download :size="13" />
                        Download
                    </a>
                </div>
                <div v-if="archiveExportTask && !archiveExportError && archiveExportTask.status !== 'completed'" class="mt-3 h-2 overflow-hidden rounded bg-gray-950/30">
                    <div class="h-full bg-blue-400 transition-all" :style="{ width: `${archiveExportProgress}%` }"></div>
                </div>
            </div>
            <div class="flex min-w-0 items-end gap-2">
              <div class="flex min-w-0 max-h-24 flex-1 flex-wrap gap-1.5 overflow-y-auto pr-1 *:leading-4">
                <span class="inline-flex items-center gap-1.5 rounded-full border border-blue-400/20 bg-blue-500/10 px-3 py-1 text-micro font-medium uppercase tracking-tight text-blue-200">
                    {{ optionLabel(sortBy, SORT_OPTIONS) }} · {{ sortOrder.toUpperCase() }}
                </span>
                <span
                    v-for="(chip, index) in smartSearchChips"
                    :key="`${chip.raw}-${index}`"
                    class="inline-flex max-w-full items-center gap-1.5 rounded-full border border-cyan-400/20 bg-cyan-500/10 px-3 py-1 text-micro font-medium uppercase tracking-tight text-cyan-100"
                >
                    <span class="truncate">{{ chip.label }}</span>
                    <button
                        type="button"
                        class="mosa-filter-chip inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-cyan-200/70 transition-colors hover:bg-cyan-300/15 hover:text-gray-100"
                        title="Remove search token"
                        @click="removeSmartSearchChip(index)"
                    >
                        <X :size="10" />
                        <span class="sr-only">Remove {{ chip.label }}</span>
                    </button>
                </span>
                <span
                    v-for="chip in activeFilterChips"
                    :key="chip.key"
                    :title="chip.title"
                    :data-testid="`filter-chip-${chip.key}`"
                    class="inline-flex max-w-full items-center gap-1.5 rounded-full border border-gray-600/50 bg-gray-700/30 px-3 py-1 text-micro font-medium uppercase tracking-tight text-gray-300"
                >
                    <span class="truncate">{{ chip.label }}</span>
                    <button
                        type="button"
                        class="mosa-filter-chip inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-gray-400 transition-colors hover:bg-gray-700/60 hover:text-gray-100"
                        title="Remove filter"
                        @click="removeActiveFilterChip(chip.key)"
                    >
                        <X :size="10" />
                        <span class="sr-only">Remove {{ chip.label }}</span>
                    </button>
                </span>
                <button
                    v-if="hasCustomFilterState"
                    type="button"
                    class="mosa-filter-chip rounded-full border border-gray-600/50 bg-slate-950/30 px-3 py-1 text-micro font-medium uppercase tracking-tight text-gray-400 transition-colors hover:bg-gray-700/60 hover:text-gray-100 sm:hidden"
                    @click="resetFilters"
                >
                    Reset
                </button>
              </div>
              <div
                  class="hidden shrink-0 self-end pb-1 text-right text-xs leading-tight text-gray-400 md:block"
                  role="status"
                  aria-live="polite"
              >
                  <div :aria-busy="resultCountsUpdating">
                      <Waves :size="13" class="mr-1 inline-block align-[-2px] text-[color:var(--mosa-action)]" aria-hidden="true" />
                      <span class="font-semibold text-white">{{ filteredGroupCount }}</span>
                      <span v-if="filteredGroupCount !== totalGroupCount"> of {{ totalGroupCount }}</span>
                      {{ filteredGroupCount === 1 && totalGroupCount === 1 ? 'finding' : 'findings' }}
                      <span v-if="taskListPartial"> · provisional</span>
                  </div>
              </div>
            </div>
        </div>
    </div>

    <div
        :inert="(detailOpen && !showReviewBacklog) || undefined"
        :class="[
            'project-findings grid w-full gap-y-4',
            isAnalysisWorkspaceActive
                ? 'h-full min-h-0 overflow-visible pt-0 pb-0'
                : isStatisticsViewActive
                    ? 'h-full min-h-0 overflow-y-auto overscroll-contain pt-2.5 pb-8'
                    : 'pt-2.5 lg:pt-0 pb-8',
            viewMode === 'analysis' && isFilterRailVisible
                ? 'lg:grid-cols-[var(--project-sidebar-width)_minmax(0,1fr)] lg:items-start lg:gap-x-4'
                : 'lg:grid-cols-[minmax(0,1fr)]',
            detailOpen && !showReviewBacklog && 'invisible',
        ]"
    >
        <ProjectSidebarFrame v-if="viewMode === 'analysis' && isFilterRailVisible" label="Finding filters"
            :top-offset="projectToolbarOffset" class="relative">
                <StatsSidebar
                    v-bind="filterSidebarProps"
                    :panel="showStatisticsRail ? 'filters' : undefined"
                    @update:filters="handleSidebarFilterUpdate"
                    @reset-filters="resetFilters"
                >
                    <template #quick-views-actions>
                        <SavedViewsMenu
                            :project="($route.params.name as string)"
                            :current-query="currentViewQuery"
                            :current-url="filterUrl"
                            :factory-view-name="activeFactoryViewName"
                            @apply="applyFilterQuery"
                            @defaults-changed="loadDefaultView"
                        />
                    </template>
                </StatsSidebar>
        </ProjectSidebarFrame>

        <div
            :class="[
                'min-w-0 max-w-full w-full pl-0 lg:pl-0',
                isAnalysisWorkspaceActive ? 'h-full min-h-0 overflow-visible' : '',
            ]"
        >
            <div class="hidden"></div>
            <div v-if="loading && viewMode !== 'analysis'" class="text-center py-10">
                <div class="mb-2 text-xl font-semibold">{{ loadingMessage }}</div>
                <div class="w-full max-w-md mx-auto bg-gray-700 rounded-full h-4 relative overflow-hidden">
                    <div v-if="loadingProgress <= 1" class="bg-blue-500/60 h-4 w-1/3 rounded-full animate-pulse"></div>
                    <div v-else class="bg-blue-500 h-4 transition-all duration-300" :style="{ width: loadingProgress + '%' }"></div>
                </div>
                <div class="mt-2 text-sm text-gray-400">{{ loadingProgress > 1 ? loadingProgress + '%' : '' }}</div>
            </div>
            <div v-else-if="error" class="text-red-500 text-center py-10">{{ error }}</div>
            <div
                v-else
                :class="viewMode === 'analysis'
                    ? 'h-full min-h-0'
                    : 'mosa-surface-shadow bg-gray-700/20 border border-gray-600/30 rounded-2xl backdrop-blur-sm overflow-hidden'"
            >
                <div :class="viewMode === 'analysis' ? 'flex h-full min-h-0 flex-col' : 'p-3 space-y-3'">
                    <div
                        v-if="showTaskListStatus && viewMode !== 'analysis'"
                        class="mb-2 rounded-xl border border-blue-400/20 bg-blue-500/10 px-3 py-2 text-xs text-blue-100"
                    >
                        <div class="flex items-center justify-between gap-3">
                            <div class="inline-flex min-w-0 items-center gap-2">
                                <Loader2
                                    v-if="taskListWindowLoading"
                                    :size="14"
                                    class="shrink-0 animate-spin"
                                />
                                <span class="truncate">{{ taskListStatusMessage }}</span>
                            </div>
                            <span
                                v-if="taskListPartialProgress !== null"
                                class="shrink-0 font-semibold tabular-nums text-blue-50"
                            >
                                {{ taskListPartialProgress }}%
                            </span>
                        </div>
                        <div
                            v-if="taskListPartialProgress !== null"
                            class="mt-2 h-1.5 overflow-hidden rounded-full bg-blue-950/70"
                        >
                            <div
                                class="h-full rounded-full bg-blue-300 transition-all duration-300"
                                :style="{ width: `${taskListPartialProgress}%` }"
                            ></div>
                        </div>
                    </div>
                    <!-- As high as the navigation above the open finding, so the list and the finding start on one line. -->
                    <div v-if="showReviewBacklog" class="flex min-h-12 shrink-0 items-center justify-between pb-2 pr-2" data-testid="review-backlog-heading">
                        <h2 class="font-bold">Review backlog <span class="ml-1 text-sm font-normal text-gray-400">{{ filteredGroupCount }}</span></h2>
                        <button type="button" class="text-sm text-cyan-300 underline" @click="showFilterDrawer = true">Filters</button>
                    </div>
                    <div class="sr-only" role="status" aria-live="polite" data-testid="list-announcement">{{ listAnnouncement }}</div>
                    <div
                        v-if="viewMode === 'analysis'"
                        :ref="setListScrollContainer"
                        data-testid="vuln-list-scroll"
                        :aria-busy="taskListWindowLoading"
                        class="min-h-0 w-[calc(100%_+_1.5rem)] flex-1 overflow-y-auto pb-8 pr-6 [overflow-anchor:none]"
                        :style="{ paddingTop: showReviewBacklog ? 0 : `${projectToolbarOffset}px` }"
                    >
                        <div
                            v-if="showTaskListStatus"
                            class="mb-2 rounded-xl border border-blue-400/20 bg-blue-500/10 px-3 py-2 text-xs text-blue-100"
                        >
                            <div class="flex items-center justify-between gap-3">
                                <div class="inline-flex min-w-0 items-center gap-2">
                                    <Loader2 v-if="taskListWindowLoading" :size="14" class="shrink-0 animate-spin" />
                                    <span class="truncate">{{ taskListStatusMessage }}</span>
                                </div>
                                <span v-if="taskListPartialProgress !== null" class="shrink-0 font-semibold tabular-nums text-blue-50">
                                    {{ taskListPartialProgress }}%
                                </span>
                            </div>
                            <div v-if="taskListPartialProgress !== null" class="mt-2 h-1.5 overflow-hidden rounded-full bg-blue-950/70">
                                <div class="h-full rounded-full bg-blue-300 transition-all duration-300" :style="{ width: `${taskListPartialProgress}%` }"></div>
                            </div>
                        </div>
                        <div
                            aria-hidden="true"
                            class="shrink-0"
                            :style="{ height: `${virtualPaddingTop}px` }"
                        ></div>
                        <TransitionGroup tag="div" name="finding" :css="animateResultChange"
                            class="relative flex flex-col gap-2" @before-leave="prepareLeavingRow">
                            <VulnRowCompact
                                v-for="item in visibleListItems"
                                :key="item.id"
                                :ref="element => measureListRow(item, element)"
                                :item="item"
                                :backlog="showReviewBacklog"
                                :selected="selectedGroupId === item.id"
                                :reloading="reloadingGroupIds.has(item.id)"
                                :reload-error="groupReloadErrors[item.id]"
                                :data-group-id="item.id"
                                @select="selectGroupWithDraftGuard"
                                @reload="handleReloadGroup"
                            />
                        </TransitionGroup>
                        <div
                            aria-hidden="true"
                            class="shrink-0"
                            :style="{ height: `${virtualPaddingBottom}px` }"
                        ></div>
                        <div v-if="taskListWindowError" class="py-3 text-center text-xs font-semibold text-red-300">
                            {{ taskListWindowError }}
                        </div>
                        <div
                            v-if="hasMoreTaskListGroups || taskListAppendLoading"
                            class="flex justify-center py-4"
                        >
                            <button
                                type="button"
                                class="inline-flex h-10 items-center gap-2 rounded-xl border border-gray-600/50 bg-slate-950/40 px-4 text-xs font-semibold uppercase tracking-wider text-slate-200 transition-colors hover:bg-slate-900/70 hover:text-gray-100 disabled:cursor-wait disabled:opacity-60"
                                :disabled="taskListAppendLoading"
                                @click="loadTaskGroupWindow({ reset: false })"
                            >
                                <Loader2 v-if="taskListAppendLoading" :size="14" class="animate-spin" />
                                <span>{{ taskListAppendLoading ? 'Loading more' : `Load more (${loadedGroupCount}/${filteredGroupCount})` }}</span>
                            </button>
                        </div>
                        <div
                            v-if="showPreparingListStatus"
                            class="flex min-h-[20rem] w-full min-w-full flex-col items-center justify-center gap-3 py-16 text-center text-gray-400"
                            role="status"
                            data-testid="preparing-list-status"
                        >
                            <Loader2 :size="28" class="animate-spin text-blue-300" />
                            <div class="text-sm font-semibold uppercase tracking-wider text-gray-300">
                                Preparing vulnerability list...
                            </div>
                            <div class="max-w-xl text-sm text-blue-100">
                                {{ preparingListDetailMessage }}
                            </div>
                            <div class="w-full max-w-xl">
                                <div class="mb-1 flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-gray-500">
                                    <span>Progress</span>
                                    <span v-if="preparingListProgressLabel" class="text-blue-100">
                                        {{ preparingListProgressLabel }}
                                    </span>
                                </div>
                                <div class="h-2 overflow-hidden rounded bg-gray-950/30">
                                    <div
                                        v-if="preparingListProgressWidth === null"
                                        class="h-full w-1/3 animate-pulse rounded-full bg-blue-300/70"
                                    ></div>
                                    <div
                                        v-else
                                        class="h-full rounded-full bg-blue-300 transition-all duration-300"
                                        :style="{ width: `${preparingListProgressWidth}%` }"
                                    ></div>
                                </div>
                            </div>
                            <div
                                v-if="preparingListLog.length > 0"
                                class="max-w-xl space-y-1 text-xs text-gray-500"
                            >
                                <div
                                    v-for="entry in preparingListLog"
                                    :key="entry"
                                    class="truncate"
                                >
                                    {{ entry }}
                                </div>
                            </div>
                        </div>
                        <div v-else-if="filteredGroupCount === 0" class="text-gray-500 text-center py-16 font-medium min-h-[20rem] w-full min-w-full">
                            <p>No vulnerabilities found matching criteria.</p>
                            <p class="mt-2 text-sm">Filters combine. Try another overall status or assessment choice.</p>
                            <button type="button" class="mt-3 text-blue-400 underline" @click="clearFilters">Clear filters</button>
                        </div>
                    </div>
                    <div v-else class="space-y-4">
                        <div v-if="statsLoading" class="text-center py-16">
                            <div class="animate-pulse flex flex-col items-center">
                                <BarChart3 :size="48" class="text-blue-500 mb-4" />
                                <div class="text-xl font-black text-gray-300 uppercase tracking-tight">Calculating metrics...</div>
                            </div>
                        </div>
                        <div v-else-if="statsError" class="text-red-500 text-center py-16">{{ statsError }}</div>
                        <ProjectStatistics v-else-if="stats" :stats="stats" :projectName="($route.params.name as string)" :distribution-counts="visibleResultCounts" :distributions-updating="resultCountsUpdating" />
                        <GoneFindingsStatistics v-if="stats && !statsLoading && !statsError" :project-name="($route.params.name as string)" />
                    </div>
                </div>
            </div>
        </div>

        <ProjectSidebarFrame v-if="showStatisticsRail && !error" label="Filtered statistics" :top-offset="detailOpen ? 0 : projectToolbarOffset"
            class="statistics-rail">
            <StatsSidebar v-bind="filterSidebarProps" panel="statistics" />
        </ProjectSidebarFrame>
    </div>

        <div v-if="detailOpen" data-testid="finding-review-workspace"
            class="review-detail absolute inset-0 z-30 flex min-h-0 flex-col pb-6">
            <nav aria-label="Finding navigation" class="flex min-h-12 shrink-0 flex-wrap items-center gap-x-3 gap-y-1 pb-2 text-sm text-gray-300">
                <button ref="backButton" type="button" class="font-semibold text-cyan-300" @click="closeSelectedGroupWithDraftGuard">← Back to findings</button>
                <button v-if="!showStatisticsRail" type="button" class="text-cyan-300" @click="openStatisticsDrawer">Statistics</button>
                <ProjectActivityMenu
                    :entries="activity.entries.value" :persistent="activity.persistent.value"
                    :busy="activityBusy" :error="activityError"
                    @open="openActivity" @clear="activity.clear"
                />
                <span v-if="selectedIndex >= 0" class="ml-auto text-xs">{{ selectedIndex + 1 }} of {{ filteredGroupCount }}</span>
                <span v-else class="ml-auto text-xs">{{ hasMoreTaskListGroups ? 'Outside loaded results' : 'Outside current results' }}</span>
                <button type="button" :disabled="selectedIndex <= 0" class="disabled:opacity-40" @click="navigateFinding(-1)">Previous</button>
                <button type="button" class="disabled:opacity-40" :disabled="selectedIndex < 0 || taskListAppendLoading || (selectedIndex >= sortedItems.length - 1 && !hasMoreTaskListGroups)" @click="navigateFinding(1)">Next</button>
            </nav>
            <p v-if="taskListWindowError" role="alert" class="text-sm text-red-300">{{ taskListWindowError }}</p>
            <div
                v-if="selectedGroupLoading && !selectedGroup"
                class="flex h-full items-center justify-center text-xs font-semibold uppercase tracking-wide text-gray-500"
            >
                Loading vulnerability details...
            </div>
            <VulnDetailInspector
                v-else-if="selectedGroup"
                ref="detailInspectorRef"
                :group="selectedGroup"
                :activeTeamFilter="tagFilter"
                :key="selectedGroup.id"
                :scroll-tabs-only="true"
                :component-scope-in-backlog="showReviewBacklog"
                class="h-full min-h-0 w-full"
                @close="closeSelectedGroupWithDraftGuard"
                @update:assessment="(data) => selectedGroup && handleLocalAssessmentUpdate(selectedGroup, data)"
            />
        </div>



    <Teleport to="body">
        <div
            v-if="showFilterDrawer"
            class="fixed inset-0 z-[70]"
        >
            <button
                type="button"
                class="absolute inset-0 bg-gray-950/80 backdrop-blur-sm"
                title="Close filters"
                @click="showFilterDrawer = false"
            >
                <span class="sr-only">Close filters</span>
            </button>
            <aside class="absolute inset-y-0 left-0 w-[min(26rem,calc(100vw-1rem))] overflow-y-auto border-r border-gray-600/50 bg-gray-950 p-2 shadow-2xl">
                <div class="mb-2 flex items-center justify-between gap-3 px-1">
                    <div class="text-xs font-semibold uppercase tracking-widest text-gray-400">Filters</div>
                    <button
                        type="button"
                        class="inline-flex h-8 w-8 items-center justify-center rounded border border-gray-600/50 bg-gray-700/30 text-gray-300 transition-colors hover:bg-gray-700/60 hover:text-gray-100"
                        title="Close filters"
                        @click="showFilterDrawer = false"
                    >
                        <X :size="14" />
                        <span class="sr-only">Close filters</span>
                    </button>
                </div>
                <StatsSidebar
                    v-bind="filterSidebarProps"
                    :initial-tab="drawerTab"
                    :panel="showStatisticsRail ? 'filters' : undefined"
                    @update:filters="handleSidebarFilterUpdate"
                    @reset-filters="resetFilters"
                >
                    <template #quick-views-actions>
                        <SavedViewsMenu
                            :project="($route.params.name as string)"
                            :current-query="currentViewQuery"
                            :current-url="filterUrl"
                            :factory-view-name="activeFactoryViewName"
                            @apply="applyFilterQuery"
                            @defaults-changed="loadDefaultView"
                        />
                    </template>
                </StatsSidebar>
            </aside>
        </div>
    </Teleport>

    <BulkWorkflowModal
        :show="showBulkWorkflowModal"
        :task-id="currentVulnTaskId"
        :query="taskGroupListQuery"
        :list-filters-custom="bulkListFiltersCustom"
        :scope-labels="bulkScopeLabels"
        @close="showBulkWorkflowModal = false"
        @applied="handleBulkWorkflowApplied"
    />
  </div>
</template>

<style scoped>
.filter-progress { animation: filter-progress-appear 150ms step-end; }
@keyframes filter-progress-appear { from { opacity: 0; } to { opacity: 1; } }
@media (prefers-reduced-motion: no-preference) {
    .finding-enter-active, .finding-leave-active { transition: opacity 200ms ease-out; }
    .finding-enter-from, .finding-leave-to { opacity: 0; }
    .finding-leave-active { position: absolute; inset-inline: 0; pointer-events: none; }

    .filter-progress > div { animation: filter-progress-slide 1.4s ease-in-out infinite; }
    @keyframes filter-progress-slide { from { transform: translateX(-100%); } to { transform: translateX(300%); } }
}
.project-view { --project-sidebar-width: clamp(16rem, 18vw, 20rem); }
/* The two sidebars share one grid row and the same top inset. */
.with-statistics-rail .project-findings {
    grid-template-columns: var(--project-sidebar-width) minmax(0, 1fr) var(--project-sidebar-width);
    grid-template-rows: minmax(0, 1fr);
    column-gap: 1.25rem;
}
.statistics-rail { grid-column: -2; grid-row: 1; }
.with-statistics-rail .review-detail { right: calc(var(--project-sidebar-width) + 1.25rem); }
.with-review-backlog { --backlog-width: clamp(15rem, 17vw, 20rem); }
.with-review-backlog .project-findings { grid-template-columns: var(--backlog-width) minmax(0, 1fr); }
.with-review-backlog.with-statistics-rail .project-findings { grid-template-columns: var(--backlog-width) minmax(0, 1fr) var(--project-sidebar-width); }
.with-review-backlog .review-detail { left: calc(var(--backlog-width) + 1.25rem); }
/* The list, the open finding and the statistics end on one line: the sidebar frame leaves 1.5rem below itself. */
.with-review-backlog [data-testid="vuln-list-scroll"] { width: 100%; padding-right: .4rem; margin-bottom: 1.5rem; }
@media (max-width: 640px) {
    .review-detail { inset-inline: -1rem; }
}
</style>
