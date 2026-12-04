<script setup lang="ts">
import { computed, ref, onMounted, inject, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { Archive, Download, RefreshCw, Upload, X } from '@lucide/vue'
import {
    applyProjectArchiveImport,
    getProjectArchiveSnapshotDownloadUrl,
    getProjectArchiveTaskDownloadUrl,
    getPerformanceStatus,
    getRoles,
    getAutoAnalysisGuidance,
    getTeamGroups,
    listProjectArchiveSnapshots,
    startProjectArchiveExport,
    updateAutoAnalysisGuidance,
    updateRescoreRules,
    updateRoles,
    updateTeamGroups,
    uploadAutoAnalysisGuidance,
    uploadProjectArchiveImport,
    uploadRescoreRules,
    uploadRoles,
    waitForProjectArchiveTask,
    getTeamMappingTeams,
    getRescoreRules,
} from '../lib/api'
import type { TeamGroupConfig } from '../lib/api'
import AccessTokensPanel from '../components/AccessTokensPanel.vue'
import { sourceWritesDisabled } from '../lib/sourceWritePolicy'
import ExportQueuePanel from '../components/ExportQueuePanel.vue'
import TeamMappingEditor from '../components/team-mapping/TeamMappingEditor.vue'
import { teamRosterFromDocument } from '../lib/team-config'
import type { TeamRosterEntry } from '../lib/team-mapping'
import type {
    BackendPerformanceStatus,
    ProjectArchiveApplyResult,
    ProjectArchivePreview,
    ProjectArchiveSnapshot,
    ProjectArchiveTask,
} from '../types'

const user = inject<any>('user', { role: 'ANALYST' })
const { t } = useI18n()
const realRole = inject<any>('realRole', ref('ANALYST'))
const route = useRoute()
// The header's export warning links straight to the queue.
const activeTab = ref(route?.query?.tab === 'export' ? 'export' : 'mapping')
watch(() => route?.query?.tab, (tab) => {
    if (tab === 'export') activeTab.value = 'export'
})
// Unsaved team mapping changes live in the editor, which closes with its
// tab: switching away asks first.
const mappingDirty = ref(false)
const selectTab = (tab: string) => {
    if (tab === activeTab.value) return
    if (activeTab.value === 'mapping' && mappingDirty.value
        && !window.confirm(t('settings.leaveMapping'))) return
    if (activeTab.value === 'mapping') mappingDirty.value = false
    activeTab.value = tab
}
const settingsTabClass = (selected: boolean) => [
    'inline-flex items-center gap-2 whitespace-nowrap px-4 py-2.5 text-xs font-semibold uppercase tracking-wider border-b-2 transition-colors',
    selected ? 'border-blue-400 text-white' : 'border-transparent text-slate-400 hover:text-gray-100',
]
// Access tokens are the only setting every user manages for themselves; the
// other tabs configure the workspace and stay reviewer-only.
const showTokens = computed(() => activeTab.value === 'tokens' || realRole?.value !== 'REVIEWER')

// Runtime diagnostics state
const runtimeStatus = ref<BackendPerformanceStatus | null>(null)
const runtimeLoading = ref(false)
const runtimeError = ref('')

const runtimeExecutors = computed(() => {
    if (!runtimeStatus.value) return []
    return [
        { key: 'queries', label: t('settings.panels.executorQueries'), status: runtimeStatus.value.group_queries },
        { key: 'builds', label: t('settings.panels.executorBuilds'), status: runtimeStatus.value.group_builds },
        { key: 'postprocess', label: t('settings.panels.executorPostprocess'), status: runtimeStatus.value.group_postprocessing },
        { key: 'details', label: t('settings.panels.executorDetails'), status: runtimeStatus.value.group_details },
    ]
})

const loadRuntimeStatus = async () => {
    if (realRole?.value !== 'REVIEWER') return
    runtimeLoading.value = true
    runtimeError.value = ''
    try {
        runtimeStatus.value = await getPerformanceStatus()
    } catch (err: any) {
        runtimeError.value = err?.response?.data?.detail || err?.message || t('settings.panels.runtimeUnavailable')
    } finally {
        runtimeLoading.value = false
    }
}

// Every team of the team document (``GET /settings/mapping/teams``), also
// one that owns only projects or nothing yet: the team groups editor offers
// them. The mapping itself is edited in TeamMappingEditor.
const teamRosterList = ref<TeamRosterEntry[]>([])

// Team groups state
interface TeamGroupRow {
    id: string
    name: string
    teams: string[]
    groups: string[]
}

let nextTeamGroupRowId = 1
let lastTeamGroupsJsonFromRows = ''
let skipNextTeamGroupRowsSync = false
const teamGroupRows = ref<TeamGroupRow[]>([])
const teamGroupsJson = ref('')
const teamGroupsRawJsonError = ref('')
const teamGroupsMessage = ref('')
const teamGroupsError = ref('')
const savingTeamGroups = ref(false)

const createTeamGroupRow = (
    values: Omit<TeamGroupRow, 'id'>,
): TeamGroupRow => ({
    id: `team-group-row-${nextTeamGroupRowId++}`,
    ...values,
})

const teamGroupsToRows = (config: TeamGroupConfig | null): TeamGroupRow[] =>
    Object.entries(config || {})
        .sort(([left], [right]) => left.localeCompare(
            right,
            undefined,
            { sensitivity: 'base' },
        ))
        .map(([name, definition]) => createTeamGroupRow({
            name,
            teams: Array.isArray(definition?.teams) ? [...definition.teams] : [],
            groups: Array.isArray(definition?.groups) ? [...definition.groups] : [],
        }))

const uniqueTrimmed = (values: string[]): string[] => {
    const seen = new Set<string>()
    return values
        .map(value => value.trim())
        .filter((value) => {
            const normalized = value.toLowerCase()
            if (!value || seen.has(normalized)) return false
            seen.add(normalized)
            return true
        })
}

const rowsToTeamGroups = (): TeamGroupConfig => {
    const groups: TeamGroupConfig = {}
    teamGroupRows.value.forEach((row) => {
        const name = row.name.trim()
        if (!name) return
        groups[name] = {
            teams: uniqueTrimmed(row.teams),
            groups: uniqueTrimmed(row.groups),
        }
    })
    return groups
}

const updateTeamGroupsJsonFromRows = () => {
    lastTeamGroupsJsonFromRows = JSON.stringify(rowsToTeamGroups(), null, 2)
    teamGroupsJson.value = lastTeamGroupsJsonFromRows
    teamGroupsRawJsonError.value = ''
}

const addTeamGroupRow = () => {
    teamGroupRows.value.push(createTeamGroupRow({
        name: '',
        teams: [],
        groups: [],
    }))
}

const removeTeamGroupRow = (index: number) => {
    teamGroupRows.value.splice(index, 1)
    updateTeamGroupsJsonFromRows()
}

const canonicalTeams = computed(() => {
    return teamRosterList.value.map(team => team.name).sort((left, right) => left.localeCompare(
        right,
        undefined,
        { numeric: true, sensitivity: 'base' },
    ))
})

const nestedGroupOptions = (row: TeamGroupRow): string[] =>
    teamGroupRows.value
        .filter(candidate => candidate.id !== row.id && candidate.name.trim())
        .map(candidate => candidate.name.trim())
        .sort((left, right) => left.localeCompare(
            right,
            undefined,
            { numeric: true, sensitivity: 'base' },
        ))

// Roles state
const rolesFileInput = ref<HTMLInputElement | null>(null)
const uploadingRoles = ref(false)
const rolesMessage = ref('')
const rolesError = ref('')
const currentRoles = ref<Record<string, string> | null>(null)
const rolesJson = ref('')
const savingRoles = ref(false)

// Rescore Rules state
const rescoreFileInput = ref<HTMLInputElement | null>(null)
const uploadingRescore = ref(false)
const rescoreMessage = ref('')
const rescoreError = ref('')
const currentRescoreRules = ref<Record<string, any> | null>(null)
const rescoreJson = ref('')
const savingRescore = ref(false)

// Config state
const autoGuidanceFileInput = ref<HTMLInputElement | null>(null)
const uploadingAutoGuidance = ref(false)
const autoGuidanceMessage = ref('')
const autoGuidanceError = ref('')
const currentAutoGuidance = ref<Record<string, any> | null>(null)
const autoGuidanceJson = ref('')
const savingAutoGuidance = ref(false)

// Project archive state
const archiveProjectName = ref('')
const archiveExportTask = ref<ProjectArchiveTask | null>(null)
const archiveExporting = ref(false)
const archiveExportError = ref('')
const archiveFileInput = ref<HTMLInputElement | null>(null)
const archiveImportTask = ref<ProjectArchiveTask | null>(null)
const archiveImporting = ref(false)
const archiveImportError = ref('')
const archiveApplying = ref(false)
const archiveApplyError = ref('')
const archiveSnapshots = ref<ProjectArchiveSnapshot[]>([])
const archiveSnapshotsLoading = ref(false)

const loadMapping = async () => {
    try {
        teamRosterList.value = teamRosterFromDocument((await getTeamMappingTeams()).teams)
    } catch (e) {
        console.error("Failed to load mapping", e)
    }
}

watch(teamGroupRows, () => {
    if (skipNextTeamGroupRowsSync) {
        skipNextTeamGroupRowsSync = false
        return
    }
    updateTeamGroupsJsonFromRows()
}, { deep: true })

watch(teamGroupsJson, (value) => {
    if (value === lastTeamGroupsJsonFromRows) return
    try {
        const parsed = JSON.parse(value)
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            skipNextTeamGroupRowsSync = true
            teamGroupRows.value = teamGroupsToRows(parsed as TeamGroupConfig)
            teamGroupsRawJsonError.value = ''
        } else {
            teamGroupsRawJsonError.value = t('settings.panels.teamGroupsJsonObject')
        }
    } catch {
        teamGroupsRawJsonError.value = t('settings.panels.invalidJson')
    }
})

const loadTeamGroups = async () => {
    if (realRole?.value !== 'REVIEWER') return
    try {
        const config = await getTeamGroups()
        teamGroupRows.value = teamGroupsToRows(config)
        lastTeamGroupsJsonFromRows = JSON.stringify(config, null, 2)
        teamGroupsJson.value = lastTeamGroupsJsonFromRows
    } catch (e) {
        console.error('Failed to load team groups', e)
    }
}

const saveTeamGroups = async () => {
    savingTeamGroups.value = true
    teamGroupsMessage.value = ''
    teamGroupsError.value = ''
    try {
        const parsed = JSON.parse(teamGroupsJson.value)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            throw new Error(t('settings.panels.teamGroupsJsonObject'))
        }
        const res = await updateTeamGroups(parsed as TeamGroupConfig)
        if (res.status !== 'success') throw new Error(res.message)
        teamGroupsMessage.value = res.message || t('settings.panels.teamGroupsSaved')
        await loadTeamGroups()
    } catch (err: any) {
        teamGroupsError.value = err.message || t('settings.panels.teamGroupsSaveFailed')
    } finally {
        savingTeamGroups.value = false
    }
}

const loadRoles = async () => {
    if (realRole?.value !== 'REVIEWER') return
    try {
        currentRoles.value = await getRoles()
        rolesJson.value = JSON.stringify(currentRoles.value, null, 2)
    } catch (e) {
        console.error("Failed to load roles", e)
    }
}

const loadRescoreRules = async () => {
    if (realRole?.value !== 'REVIEWER') return
    try {
        currentRescoreRules.value = await getRescoreRules()
        rescoreJson.value = JSON.stringify(currentRescoreRules.value, null, 2)
    } catch (e) {
        console.error("Failed to load rescore rules", e)
    }
}

const loadAutoGuidance = async () => {
    if (realRole?.value !== 'REVIEWER') return
    try {
        currentAutoGuidance.value = await getAutoAnalysisGuidance()
        autoGuidanceJson.value = JSON.stringify(currentAutoGuidance.value, null, 2)
    } catch (e) {
        console.error("Failed to load auto-analysis guidance", e)
    }
}

const handleRolesUpload = async () => {
    if (!rolesFileInput.value?.files?.length) return

    const file = rolesFileInput.value.files[0]
    if (!file) return

    uploadingRoles.value = true
    rolesMessage.value = ''
    rolesError.value = ''

    try {
        const res = await uploadRoles(file)
        if (res.status === 'success') {
            rolesMessage.value = t('settings.panels.rolesSaved')
            if (rolesFileInput.value) rolesFileInput.value.value = ''
            await loadRoles()
        } else {
             throw new Error(res.message)
        }
    } catch (err: any) {
        rolesError.value = err.message
    } finally {
        uploadingRoles.value = false
    }
}

const saveRoles = async () => {
    savingRoles.value = true
    rolesMessage.value = ''
    rolesError.value = ''

    try {
        let parsed = {}
        try {
            parsed = JSON.parse(rolesJson.value)
        } catch (e) {
            throw new Error(t('settings.panels.invalidJson'))
        }

        const res = await updateRoles(parsed)

        if (res.status === 'success') {
            rolesMessage.value = res.message || t('settings.panels.rolesSaved')
            await loadRoles()
        } else {
            throw new Error(res.message)
        }
    } catch (err: any) {
        rolesError.value = err.message
    } finally {
        savingRoles.value = false
    }
}

const handleRescoreUpload = async () => {
    if (!rescoreFileInput.value?.files?.length) return

    const file = rescoreFileInput.value.files[0]
    if (!file) return

    uploadingRescore.value = true
    rescoreMessage.value = ''
    rescoreError.value = ''

    try {
        const res = await uploadRescoreRules(file)
        if (res.status === 'success') {
            rescoreMessage.value = t('settings.panels.rescoreSaved')
            if (rescoreFileInput.value) rescoreFileInput.value.value = ''
            await loadRescoreRules()
        } else {
             throw new Error(res.message)
        }
    } catch (err: any) {
        rescoreError.value = err.message
    } finally {
        uploadingRescore.value = false
    }
}

const saveRescoreRules = async () => {
    savingRescore.value = true
    rescoreMessage.value = ''
    rescoreError.value = ''

    try {
        let parsed = {}
        try {
            parsed = JSON.parse(rescoreJson.value)
        } catch (e) {
            throw new Error(t('settings.panels.invalidJson'))
        }

        const res = await updateRescoreRules(parsed)

        if (res.status === 'success') {
            rescoreMessage.value = res.message || t('settings.panels.rescoreSaved')
            await loadRescoreRules()
        } else {
            throw new Error(res.message)
        }
    } catch (err: any) {
        rescoreError.value = err.message
    } finally {
        savingRescore.value = false
    }
}

const handleAutoGuidanceUpload = async () => {
    if (!autoGuidanceFileInput.value?.files?.length) return

    const file = autoGuidanceFileInput.value.files[0]
    if (!file) return

    uploadingAutoGuidance.value = true
    autoGuidanceMessage.value = ''
    autoGuidanceError.value = ''

    try {
        const res = await uploadAutoAnalysisGuidance(file)
        if (res.status === 'success') {
            autoGuidanceMessage.value = t('settings.panels.guidanceSaved')
            if (autoGuidanceFileInput.value) autoGuidanceFileInput.value.value = ''
            await loadAutoGuidance()
        } else {
             throw new Error(res.message)
        }
    } catch (err: any) {
        autoGuidanceError.value = err.message
    } finally {
        uploadingAutoGuidance.value = false
    }
}

const saveAutoGuidance = async () => {
    savingAutoGuidance.value = true
    autoGuidanceMessage.value = ''
    autoGuidanceError.value = ''

    try {
        let parsed = {}
        try {
            parsed = JSON.parse(autoGuidanceJson.value)
        } catch (e) {
            throw new Error(t('settings.panels.invalidJson'))
        }
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            throw new Error(t('settings.panels.guidanceJsonObject'))
        }

        const res = await updateAutoAnalysisGuidance(parsed)

        if (res.status === 'success') {
            autoGuidanceMessage.value = res.message || t('settings.panels.guidanceSaved')
            await loadAutoGuidance()
        } else {
            throw new Error(res.message)
        }
    } catch (err: any) {
        autoGuidanceError.value = err.message
    } finally {
        savingAutoGuidance.value = false
    }
}

const updateArchiveTask = (status: ProjectArchiveTask) => {
    if (status.kind === 'export') {
        archiveExportTask.value = status
    } else {
        archiveImportTask.value = status
    }
}

const loadArchiveSnapshots = async () => {
    if (realRole?.value !== 'REVIEWER') return
    archiveSnapshotsLoading.value = true
    try {
        archiveSnapshots.value = await listProjectArchiveSnapshots()
    } catch (e) {
        console.error("Failed to load project archives", e)
    } finally {
        archiveSnapshotsLoading.value = false
    }
}

const exportProjectArchive = async () => {
    if (!archiveProjectName.value.trim()) {
        archiveExportError.value = t('settings.panels.projectNameRequired')
        return
    }
    archiveExporting.value = true
    archiveExportError.value = ''
    archiveExportTask.value = null
    try {
        const { task_id } = await startProjectArchiveExport({
            project_name: archiveProjectName.value.trim(),
            refresh: true,
        })
        archiveExportTask.value = await waitForProjectArchiveTask(task_id, updateArchiveTask)
        await loadArchiveSnapshots()
    } catch (err: any) {
        archiveExportError.value = err.message || t('settings.panels.archiveExportFailed')
    } finally {
        archiveExporting.value = false
    }
}

const previewProjectArchive = async () => {
    const file = archiveFileInput.value?.files?.[0]
    if (!file) {
        archiveImportError.value = t('settings.panels.archiveRequired')
        return
    }
    archiveImporting.value = true
    archiveImportError.value = ''
    archiveApplyError.value = ''
    archiveImportTask.value = null
    try {
        const { task_id } = await uploadProjectArchiveImport(file)
        archiveImportTask.value = await waitForProjectArchiveTask(task_id, updateArchiveTask)
    } catch (err: any) {
        archiveImportError.value = err.message || t('settings.panels.archivePreviewFailed')
    } finally {
        archiveImporting.value = false
    }
}

const applyArchive = async (mode: 'create_missing' | 'update') => {
    if (sourceWritesDisabled.value || !archiveImportTask.value?.id) return
    archiveApplying.value = true
    archiveApplyError.value = ''
    try {
        const { task_id } = await applyProjectArchiveImport(archiveImportTask.value.id, mode)
        archiveImportTask.value = await waitForProjectArchiveTask(task_id, updateArchiveTask)
        await loadArchiveSnapshots()
    } catch (err: any) {
        archiveApplyError.value = err.message || t('settings.panels.archiveImportFailed')
    } finally {
        archiveApplying.value = false
    }
}

const archivePreview = () => archiveImportTask.value?.result as ProjectArchivePreview | null
const archiveApplyResult = () => archiveImportTask.value?.result as ProjectArchiveApplyResult | null

onMounted(() => {
    // Load data once we know the real permission of the user
    if (realRole?.value === 'REVIEWER') {
        loadMapping()
        loadTeamGroups()
        loadRoles()
        loadRescoreRules()
        loadAutoGuidance()
        loadArchiveSnapshots()
    }
})

// In case user info loads after the component mounts, reload when role becomes REVIEWER
watch(realRole, (role) => {
    if (role === 'REVIEWER') {
        loadMapping()
        loadTeamGroups()
        loadRoles()
        loadRescoreRules()
        loadAutoGuidance()
        loadArchiveSnapshots()
    }
})

// Reload roles if user role changes or tab becomes active
watch(() => activeTab.value, (newTab) => {
    if (newTab === 'roles' && realRole?.value === 'REVIEWER') {
        loadRoles()
    } else if (newTab === 'team-groups' && realRole?.value === 'REVIEWER') {
        loadMapping()
        loadTeamGroups()
    } else if (newTab === 'rescore' && realRole?.value === 'REVIEWER') {
        loadRescoreRules()
    } else if (newTab === 'config' && realRole?.value === 'REVIEWER') {
        loadAutoGuidance()
    } else if (newTab === 'archives' && realRole?.value === 'REVIEWER') {
        loadArchiveSnapshots()
    } else if (newTab === 'runtime' && realRole?.value === 'REVIEWER') {
        loadRuntimeStatus()
    }
})
</script>

<template>
  <div class="w-full min-w-0">
    <div class="mb-8 flex flex-col gap-2">
        <router-link to="/" class="text-blue-400 hover:text-blue-300 text-sm flex items-center gap-1">
            &larr; {{ t('settings.backDashboard') }}
        </router-link>
        <h2 class="text-3xl font-bold">{{ t('settings.title') }}</h2>
    </div>

    <!-- Tabs -->
    <div class="mb-6 flex w-full min-w-0 flex-wrap items-end border-b border-gray-700" role="tablist" :aria-label="t('settings.sections')">
        <button 
            type="button"
            role="tab"
            v-if="realRole === 'REVIEWER'"
            :aria-selected="activeTab === 'mapping'"
            @click="selectTab('mapping')"
            :class="settingsTabClass(activeTab === 'mapping')"
        >
            {{ t('settings.teamMapping') }}
        </button>
        <button
            type="button"
            role="tab"
            v-if="user?.role === 'REVIEWER'"
            :aria-selected="activeTab === 'team-groups'"
            @click="selectTab('team-groups')"
            :class="settingsTabClass(activeTab === 'team-groups')"
        >
            {{ t('settings.teamGroups') }}
        </button>
        <button 
            type="button"
            role="tab"
            v-if="user?.role === 'REVIEWER'"
            :aria-selected="activeTab === 'roles'"
            @click="selectTab('roles')"
            :class="settingsTabClass(activeTab === 'roles')"
        >
            {{ t('settings.userRoles') }}
        </button>
        <button 
            type="button"
            role="tab"
            v-if="user?.role === 'REVIEWER'"
            :aria-selected="activeTab === 'rescore'"
            @click="selectTab('rescore')"
            :class="settingsTabClass(activeTab === 'rescore')"
        >
            {{ t('settings.rescoreRules') }}
        </button>
        <button
            type="button"
            role="tab"
            v-if="user?.role === 'REVIEWER'"
            :aria-selected="activeTab === 'config'"
            @click="selectTab('config')"
            :class="settingsTabClass(activeTab === 'config')"
        >
            {{ t('settings.config') }}
        </button>
        <button
            type="button"
            role="tab"
            v-if="user?.role === 'REVIEWER'"
            :aria-selected="activeTab === 'archives'"
            @click="selectTab('archives')"
            :class="settingsTabClass(activeTab === 'archives')"
        >
            <Archive :size="14" />
            {{ t('settings.archives') }}
        </button>
        <button
            type="button"
            role="tab"
            v-if="user?.role === 'REVIEWER'"
            :aria-selected="activeTab === 'export'"
            @click="selectTab('export')"
            :class="settingsTabClass(activeTab === 'export')"
        >
            {{ t('settings.export') }}
        </button>
        <button
            type="button"
            role="tab"
            :aria-selected="showTokens"
            @click="selectTab('tokens')"
            :class="settingsTabClass(showTokens)"
        >
            {{ t('settings.accessTokens') }}
        </button>
        <button
            type="button"
            role="tab"
            v-if="user?.role === 'REVIEWER'"
            :aria-selected="activeTab === 'runtime'"
            @click="selectTab('runtime')"
            :class="settingsTabClass(activeTab === 'runtime')"
        >
            {{ t('settings.runtime') }}
        </button>
    </div>

    <ExportQueuePanel v-if="activeTab === 'export' && user?.role === 'REVIEWER'" />

    <AccessTokensPanel
        v-if="showTokens"
        :is-reviewer="realRole === 'REVIEWER'"
    />

    <div
        v-if="activeTab === 'runtime' && user?.role === 'REVIEWER'"
        class="space-y-6 rounded-lg border border-gray-700 bg-gray-800 p-6 shadow-lg"
        data-testid="backend-runtime-panel"
    >
        <div class="flex flex-wrap items-center justify-between gap-3">
            <div>
                <h3 class="text-xl font-bold text-gray-200">{{ t('settings.panels.runtimeTitle') }}</h3>
                <p class="mt-1 text-xs text-gray-400">
                    {{ t('settings.panels.runtimeDescription') }}
                </p>
            </div>
            <button
                type="button"
                @click="loadRuntimeStatus"
                :disabled="runtimeLoading"
                class="inline-flex items-center gap-2 rounded border border-gray-600 px-3 py-2 text-xs font-bold text-gray-200 hover:bg-gray-700 disabled:opacity-50"
                data-testid="refresh-backend-runtime"
            >
                <RefreshCw :size="14" :class="runtimeLoading ? 'animate-spin' : ''" />
                {{ t('common.refresh') }}
            </button>
        </div>

        <div v-if="runtimeLoading && !runtimeStatus" class="rounded border border-gray-700 bg-gray-900/40 p-4 text-sm text-gray-400">
            {{ t('settings.panels.runtimeLoading') }}
        </div>
        <div v-if="runtimeError" class="rounded border border-red-800 bg-red-900/30 p-4 text-sm text-red-300">
            {{ runtimeError }}
        </div>

        <template v-if="runtimeStatus">
            <section class="rounded border border-gray-700 bg-gray-900/40 p-4">
                <div class="flex flex-wrap items-start justify-between gap-4">
                    <div>
                        <div class="text-xs font-bold uppercase tracking-wider text-gray-500">{{ t('settings.panels.pythonRuntime') }}</div>
                        <div class="mt-1 text-lg font-semibold text-gray-100" data-testid="backend-python-version">
                            {{ runtimeStatus.python.implementation }} {{ runtimeStatus.python.version }}
                        </div>
                    </div>
                    <div
                        :class="[
                            'rounded-full border px-3 py-1 text-xs font-bold',
                            runtimeStatus.python.free_threading_active
                                ? 'border-emerald-600/60 bg-emerald-900/30 text-emerald-300'
                                : 'border-amber-600/60 bg-amber-900/30 text-amber-300',
                        ]"
                        data-testid="backend-gil-state"
                    >
                        {{ runtimeStatus.python.free_threading_active
                            ? t('settings.panels.gilFreeThreaded')
                            : runtimeStatus.python.gil_enabled
                                ? t('settings.panels.gilEnabledFallback')
                                : t('settings.panels.gilInactive') }}
                    </div>
                </div>
                <dl class="mt-4 grid gap-3 text-xs sm:grid-cols-3">
                    <div class="rounded bg-gray-950/50 p-3">
                        <dt class="text-gray-500">{{ t('settings.panels.freeThreadedBuild') }}</dt>
                        <dd class="mt-1 font-semibold text-gray-200">{{ t(runtimeStatus.python.free_threaded_build ? 'settings.panels.yes' : 'settings.panels.no') }}</dd>
                    </div>
                    <div class="rounded bg-gray-950/50 p-3">
                        <dt class="text-gray-500">{{ t('settings.panels.freeThreadingRequired') }}</dt>
                        <dd class="mt-1 font-semibold text-gray-200">{{ t(runtimeStatus.python.free_threading_required ? 'settings.panels.yes' : 'settings.panels.no') }}</dd>
                    </div>
                    <div class="rounded bg-gray-950/50 p-3">
                        <dt class="text-gray-500">{{ t('settings.panels.gilEnabled') }}</dt>
                        <dd class="mt-1 font-semibold text-gray-200">{{ t(runtimeStatus.python.gil_enabled === null ? 'settings.panels.unknown' : runtimeStatus.python.gil_enabled ? 'settings.panels.yes' : 'settings.panels.no') }}</dd>
                    </div>
                </dl>
            </section>

            <section>
                <h4 class="mb-3 text-xs font-bold uppercase tracking-wider text-gray-500">{{ t('settings.panels.workerCapacity') }}</h4>
                <div class="grid gap-3 lg:grid-cols-3">
                    <article
                        v-for="executor in runtimeExecutors"
                        :key="executor.key"
                        class="rounded border border-gray-700 bg-gray-900/40 p-4"
                        :data-testid="`backend-executor-${executor.key}`"
                    >
                        <div class="font-semibold text-gray-200">{{ executor.label }}</div>
                        <div class="mt-3 grid grid-cols-3 gap-2 text-center text-xs">
                            <div class="rounded bg-gray-950/50 p-2">
                                <div class="text-lg font-bold text-cyan-300">{{ executor.status.active }}</div>
                                <div class="text-gray-500">{{ t('settings.panels.active') }}</div>
                            </div>
                            <div class="rounded bg-gray-950/50 p-2">
                                <div class="text-lg font-bold text-amber-300">{{ executor.status.queued }}</div>
                                <div class="text-gray-500">{{ t('settings.panels.queued') }}</div>
                            </div>
                            <div class="rounded bg-gray-950/50 p-2">
                                <div class="text-lg font-bold text-gray-200">{{ executor.status.capacity }}</div>
                                <div class="text-gray-500">{{ t('settings.panels.capacity') }}</div>
                            </div>
                        </div>
                        <div class="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-gray-500">
                            <span>{{ t('settings.panels.workersCount', { count: executor.status.workers }) }}</span>
                            <span>{{ t('settings.panels.peakCount', { count: executor.status.max_outstanding }) }}</span>
                            <span>{{ t('settings.panels.failedCount', { count: executor.status.failed_total }) }}</span>
                            <span v-if="executor.status.rejected_total !== undefined">{{ t('settings.panels.rejectedCount', { count: executor.status.rejected_total }) }}</span>
                        </div>
                    </article>
                </div>
            </section>

            <section class="grid gap-3 lg:grid-cols-2">
                <article class="rounded border border-gray-700 bg-gray-900/40 p-4">
                    <h4 class="text-xs font-bold uppercase tracking-wider text-gray-500">{{ t('settings.panels.retainedTasks') }}</h4>
                    <div class="mt-2 text-3xl font-bold text-gray-100">{{ runtimeStatus.grouped_tasks.total }}</div>
                    <div class="mt-3 flex flex-wrap gap-2 text-xs">
                        <span
                            v-for="(count, status) in runtimeStatus.grouped_tasks.by_status"
                            :key="status"
                            class="rounded-full border border-gray-700 bg-gray-950/50 px-3 py-1 text-gray-300"
                        >
                            {{ status }} {{ count }}
                        </span>
                    </div>
                </article>
                <article class="rounded border border-gray-700 bg-gray-900/40 p-4">
                    <h4 class="text-xs font-bold uppercase tracking-wider text-gray-500">{{ t('settings.panels.processCache') }}</h4>
                    <dl class="mt-3 grid grid-cols-2 gap-3 text-xs">
                        <div><dt class="text-gray-500">{{ t('settings.panels.memoryEntries') }}</dt><dd class="font-semibold text-gray-200">{{ runtimeStatus.cache.memory_entries }} / {{ runtimeStatus.cache.memory_entry_limit }}</dd></div>
                        <div><dt class="text-gray-500">{{ t('settings.panels.watchedVersions') }}</dt><dd class="font-semibold text-gray-200">{{ runtimeStatus.cache.active_projects }}</dd></div>
                        <div><dt class="text-gray-500">{{ t('settings.panels.namedQueries') }}</dt><dd class="font-semibold text-gray-200">{{ runtimeStatus.cache.named_project_queries }} / {{ runtimeStatus.cache.named_project_query_limit }}</dd></div>
                        <div><dt class="text-gray-500">{{ t('settings.panels.dirtyErrors') }}</dt><dd class="font-semibold text-gray-200">{{ runtimeStatus.cache.dirty_entries }} / {{ runtimeStatus.cache.write_errors }}</dd></div>
                    </dl>
                </article>
            </section>
        </template>
    </div>

    <div v-if="activeTab === 'mapping' && realRole === 'REVIEWER'" class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg">
        <TeamMappingEditor @saved="loadMapping" @dirty-change="mappingDirty = $event" />
    </div>

    <div
        v-if="activeTab === 'team-groups' && user?.role === 'REVIEWER'"
        class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg"
    >
        <h3 class="text-xl font-bold mb-2 text-gray-200">{{ t('settings.panels.groupsTitle') }}</h3>
        <p class="text-gray-400 mb-6 text-xs">{{ t('settings.panels.groupsDescription', { group: 'Core-MUC', team: 'Core-MUC', thirdParty: '3rd Party' }) }}</p>

        <div class="space-y-4 mb-6" data-testid="team-group-editor">
            <div
                v-for="(row, index) in teamGroupRows"
                :key="row.id"
                class="grid gap-3 rounded-lg border border-gray-700 bg-gray-900/40 p-4 lg:grid-cols-[1fr_1.2fr_1.2fr_auto]"
            >
                <div>
                    <label class="mb-1 block text-xs text-gray-400">{{ t('settings.panels.groupName') }}</label>
                    <input
                        v-model="row.name"
                        :data-testid="`team-group-name-${row.id}`"
                        placeholder="Core-MUC"
                        class="w-full rounded border border-gray-700 bg-gray-900 px-3 py-2 text-xs text-gray-100"
                    />
                </div>
                <div>
                    <label class="mb-1 block text-xs text-gray-400">{{ t('settings.panels.directTeams') }}</label>
                    <select
                        v-model="row.teams"
                        multiple
                        :data-testid="`team-group-teams-${row.id}`"
                        class="h-28 w-full rounded border border-gray-700 bg-gray-900 px-2 py-1 text-xs text-gray-100"
                    >
                        <option v-for="team in canonicalTeams" :key="team" :value="team">
                            {{ team }}
                        </option>
                    </select>
                    <p class="mt-1 text-micro text-gray-500">{{ t('settings.panels.multiSelectHelp') }}</p>
                </div>
                <div>
                    <label class="mb-1 block text-xs text-gray-400">{{ t('settings.panels.nestedGroups') }}</label>
                    <select
                        v-model="row.groups"
                        multiple
                        :data-testid="`team-group-groups-${row.id}`"
                        class="h-28 w-full rounded border border-gray-700 bg-gray-900 px-2 py-1 text-xs text-gray-100"
                    >
                        <option
                            v-for="group in nestedGroupOptions(row)"
                            :key="group"
                            :value="group"
                        >
                            {{ group }}
                        </option>
                    </select>
                    <p class="mt-1 text-micro text-gray-500">{{ t('settings.panels.nestedGroupsHelp') }}</p>
                </div>
                <button
                    type="button"
                    @click="removeTeamGroupRow(index)"
                    class="flex h-10 min-w-[2.5rem] items-center justify-center self-start rounded bg-red-600 text-white transition-colors hover:bg-red-700"
                    :title="t('settings.panels.removeTeamGroup')"
                >
                    <X :size="14" />
                </button>
            </div>
            <button
                type="button"
                @click="addTeamGroupRow"
                class="rounded bg-blue-600 px-3 py-2 text-xs font-semibold text-white transition-colors hover:bg-blue-700"
            >
                {{ t('settings.panels.addTeamGroup') }}
            </button>
        </div>

        <h4 class="text-xs font-bold uppercase text-gray-500 mb-2">{{ t('settings.panels.rawJsonEditor') }}</h4>
        <p class="text-gray-400 mb-2 text-xs">{{ t('settings.panels.groupsJsonHelp') }}</p>
        <div class="relative">
            <textarea
                v-model="teamGroupsJson"
                data-testid="team-groups-json"
                class="w-full h-64 bg-gray-900 p-4 rounded border border-gray-700 font-mono text-blue-300 text-xs focus:ring-2 focus:ring-blue-500 focus:outline-none"
                spellcheck="false"
            ></textarea>
            <div class="absolute bottom-4 right-4 flex gap-2">
                <button
                    @click="saveTeamGroups"
                    :disabled="savingTeamGroups || Boolean(teamGroupsRawJsonError)"
                    data-testid="save-team-groups"
                    class="bg-green-600 hover:bg-green-700 text-white font-bold py-1 px-4 rounded text-xs transition-colors disabled:opacity-50 disabled:cursor-not-allowed shadow-lg"
                >
                    {{ t(savingTeamGroups ? 'settings.panels.saving' : 'settings.panels.saveChanges') }}
                </button>
            </div>
        </div>
        <div
            v-if="teamGroupsRawJsonError"
            class="mt-2 p-3 bg-red-900/30 border border-red-800 text-red-400 rounded text-xs"
        >
            {{ teamGroupsRawJsonError }}
        </div>
        <div
            v-if="teamGroupsMessage"
            class="mt-3 p-3 bg-green-900/30 border border-green-800 text-green-400 rounded"
        >
            {{ teamGroupsMessage }}
        </div>
        <div
            v-if="teamGroupsError"
            class="mt-3 p-3 bg-red-900/30 border border-red-800 text-red-400 rounded"
        >
            {{ teamGroupsError }}
        </div>
    </div>

    <!-- User Roles Tab -->
    <div v-if="activeTab === 'roles' && user?.role === 'REVIEWER'" class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg">
        <h3 class="text-xl font-bold mb-4 text-gray-200">{{ t('settings.panels.userRolesTitle') }}</h3>
        
        <div class="mb-6">
             <h4 class="text-xs font-bold uppercase text-gray-500 mb-2">{{ t('settings.panels.editor') }}</h4>
             <p class="text-gray-400 mb-2 text-xs">
                {{ t('settings.panels.jsonUploadHelp') }} <code>REVIEWER</code>, <code>ANALYST</code>.
            </p>
             <div class="relative">
                <textarea 
                    v-model="rolesJson"
                    class="w-full h-64 bg-gray-900 p-4 rounded border border-gray-700 font-mono text-blue-300 text-xs focus:ring-2 focus:ring-blue-500 focus:outline-none"
                    spellcheck="false"
                ></textarea>
                <div class="absolute bottom-4 right-4 flex gap-2">
                    <button 
                        @click="saveRoles"
                        :disabled="savingRoles"
                        class="bg-green-600 hover:bg-green-700 text-white font-bold py-1 px-4 rounded text-xs transition-colors disabled:opacity-50 disabled:cursor-not-allowed shadow-lg"
                    >
                        {{ t(savingRoles ? 'settings.panels.saving' : 'settings.panels.saveChanges') }}
                    </button>
                </div>
             </div>
        </div>
        
        <div class="space-y-4 pt-6 border-t border-gray-700">
            <div>
                <label class="block text-sm font-semibold text-gray-300 mb-2">{{ t('settings.panels.uploadRolesFile') }}</label>
                <input 
                    ref="rolesFileInput"
                    type="file" 
                    accept=".json"
                    class="block w-full text-sm text-gray-400
                        file:mr-4 file:py-2 file:px-4
                        file:rounded-full file:border-0
                        file:text-sm file:font-semibold
                        file:bg-blue-900 file:text-blue-200
                        hover:file:bg-blue-800
                        cursor-pointer"
                />
            </div>

            <button 
                @click="handleRolesUpload"
                :disabled="uploadingRoles"
                class="bg-blue-600 hover:bg-blue-700 text-white font-bold py-2 px-6 rounded transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
            >
                {{ t(uploadingRoles ? 'settings.panels.uploading' : 'settings.panels.uploadRoles') }}
            </button>
            
            <div v-if="rolesMessage" class="p-3 bg-green-900/30 border border-green-800 text-green-400 rounded">
                {{ rolesMessage }}
            </div>
            
            <div v-if="rolesError" class="p-3 bg-red-900/30 border border-red-800 text-red-400 rounded">
                {{ rolesError }}
            </div>
        </div>
    </div>

    <!-- Rescore Rules Tab -->
    <div v-if="activeTab === 'rescore' && user?.role === 'REVIEWER'" class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg">
        <h3 class="text-xl font-bold mb-4 text-gray-200">{{ t('settings.panels.rescoreTitle') }}</h3>
        
        <div class="mb-6">
             <h4 class="text-xs font-bold uppercase text-gray-500 mb-2">{{ t('settings.panels.editor') }}</h4>
             <p class="text-gray-400 mb-2 text-xs">
                {{ t('settings.panels.rescoreDescription') }}
             </p>
             <div class="relative">
                <textarea 
                    v-model="rescoreJson"
                    class="w-full h-64 bg-gray-900 p-4 rounded border border-gray-700 font-mono text-blue-300 text-xs focus:ring-2 focus:ring-blue-500 focus:outline-none"
                    spellcheck="false"
                ></textarea>
                <div class="absolute bottom-4 right-4 flex gap-2">
                    <button 
                        @click="saveRescoreRules"
                        :disabled="savingRescore"
                        class="bg-green-600 hover:bg-green-700 text-white font-bold py-1 px-4 rounded text-xs transition-colors disabled:opacity-50 disabled:cursor-not-allowed shadow-lg"
                    >
                        {{ t(savingRescore ? 'settings.panels.saving' : 'settings.panels.saveChanges') }}
                    </button>
                </div>
             </div>
        </div>
        
        <div class="space-y-4 pt-6 border-t border-gray-700">
            <div>
                <label class="block text-sm font-semibold text-gray-300 mb-2">{{ t('settings.panels.uploadRescoreFile') }}</label>
                <input 
                    ref="rescoreFileInput"
                    type="file" 
                    accept=".json"
                    class="block w-full text-sm text-gray-400
                        file:mr-4 file:py-2 file:px-4
                        file:rounded-full file:border-0
                        file:text-sm file:font-semibold
                        file:bg-blue-900 file:text-blue-200
                        hover:file:bg-blue-800
                        cursor-pointer"
                />
            </div>

            <button 
                @click="handleRescoreUpload"
                :disabled="uploadingRescore"
                class="bg-blue-600 hover:bg-blue-700 text-white font-bold py-2 px-6 rounded transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
            >
                {{ t(uploadingRescore ? 'settings.panels.uploading' : 'settings.panels.uploadRules') }}
            </button>
            
            <div v-if="rescoreMessage" class="p-3 bg-green-900/30 border border-green-800 text-green-400 rounded">
                {{ rescoreMessage }}
            </div>
            
            <div v-if="rescoreError" class="p-3 bg-red-900/30 border border-red-800 text-red-400 rounded">
                {{ rescoreError }}
            </div>
        </div>
    </div>

    <!-- Config Tab -->
    <div v-if="activeTab === 'config' && user?.role === 'REVIEWER'" class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg">
        <h3 class="text-xl font-bold mb-4 text-gray-200">{{ t('settings.panels.configTitle') }}</h3>

        <section class="space-y-4">
            <div>
                <h4 class="text-xs font-bold uppercase text-gray-500 mb-2">{{ t('settings.panels.codeAnalysisGuidance') }}</h4>
                <p class="text-gray-400 mb-2 text-xs">{{ t('settings.panels.guidanceDescription') }}</p>
                <pre class="mb-3 overflow-x-auto rounded border border-gray-700 bg-gray-950 p-3 text-xs text-gray-400">{
  "default": "Always verify runtime reachability against code evidence.",
  "components": {
    "keycloak-extension": {
      "guidance": [
        "This component extends Keycloak.",
        "If the extension is not affected, still consider whether upstream Keycloak itself is vulnerable."
      ]
    }
  }
}</pre>
                <div class="relative">
                    <textarea
                        v-model="autoGuidanceJson"
                        class="w-full h-80 bg-gray-900 p-4 rounded border border-gray-700 font-mono text-blue-300 text-xs focus:ring-2 focus:ring-blue-500 focus:outline-none"
                        spellcheck="false"
                    ></textarea>
                    <div class="absolute bottom-4 right-4 flex gap-2">
                        <button
                            @click="saveAutoGuidance"
                            :disabled="savingAutoGuidance"
                            class="bg-green-600 hover:bg-green-700 text-white font-bold py-1 px-4 rounded text-xs transition-colors disabled:opacity-50 disabled:cursor-not-allowed shadow-lg"
                        >
                            {{ t(savingAutoGuidance ? 'settings.panels.saving' : 'settings.panels.saveChanges') }}
                        </button>
                    </div>
                </div>
            </div>

            <div class="space-y-4 pt-6 border-t border-gray-700">
                <div>
                    <label class="block text-sm font-semibold text-gray-300 mb-2">{{ t('settings.panels.uploadGuidanceFile') }}</label>
                    <input
                        ref="autoGuidanceFileInput"
                        type="file"
                        accept=".json"
                        class="block w-full text-sm text-gray-400
                            file:mr-4 file:py-2 file:px-4
                            file:rounded-full file:border-0
                            file:text-sm file:font-semibold
                            file:bg-blue-900 file:text-blue-200
                            hover:file:bg-blue-800
                            cursor-pointer"
                    />
                </div>

                <button
                    @click="handleAutoGuidanceUpload"
                    :disabled="uploadingAutoGuidance"
                    class="bg-blue-600 hover:bg-blue-700 text-white font-bold py-2 px-6 rounded transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                >
                    {{ t(uploadingAutoGuidance ? 'settings.panels.uploading' : 'settings.panels.uploadGuidance') }}
                </button>

                <div v-if="autoGuidanceMessage" class="p-3 bg-green-900/30 border border-green-800 text-green-400 rounded">
                    {{ autoGuidanceMessage }}
                </div>

                <div v-if="autoGuidanceError" class="p-3 bg-red-900/30 border border-red-800 text-red-400 rounded">
                    {{ autoGuidanceError }}
                </div>
            </div>
        </section>
    </div>

    <!-- Project Archives Tab -->
    <div v-if="activeTab === 'archives' && user?.role === 'REVIEWER'" class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg">
        <h3 class="text-xl font-bold mb-6 text-gray-200">{{ t('settings.panels.archivesTitle') }}</h3>

        <div class="grid gap-6 xl:grid-cols-2">
            <section class="space-y-4 rounded border border-gray-700 bg-gray-900/40 p-4">
                <h4 class="text-xs font-bold uppercase text-gray-500">{{ t('settings.panels.exportHeading') }}</h4>
                <div>
                    <label class="block text-xs font-semibold text-gray-400 mb-2">{{ t('settings.panels.projectName') }}</label>
                    <input
                        v-model="archiveProjectName"
                        type="text"
                        class="w-full rounded border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-gray-100"
                        :placeholder="t('settings.panels.vulnerableProject')"
                    />
                </div>
                <button
                    type="button"
                    @click="exportProjectArchive"
                    :disabled="archiveExporting"
                    class="inline-flex items-center gap-2 rounded bg-blue-600 px-4 py-2 text-sm font-bold text-white transition-colors hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
                >
                    <Archive :size="16" />
                    {{ t(archiveExporting ? 'settings.panels.exporting' : 'settings.panels.exportArchive') }}
                </button>
                <div v-if="archiveExportTask" class="rounded border border-gray-700 bg-gray-950/20 p-3 text-sm text-gray-300">
                    <div class="flex items-center justify-between gap-3">
                        <span>{{ archiveExportTask.message }}</span>
                        <span class="text-xs font-bold text-blue-300">{{ archiveExportTask.progress }}%</span>
                    </div>
                    <div class="mt-2 h-2 overflow-hidden rounded bg-gray-950">
                        <div class="h-full bg-blue-500 transition-all" :style="{ width: `${archiveExportTask.progress}%` }"></div>
                    </div>
                    <a
                        v-if="archiveExportTask.status === 'completed'"
                        :href="getProjectArchiveTaskDownloadUrl(archiveExportTask.id)"
                        class="mt-3 inline-flex items-center gap-2 rounded bg-green-700 px-3 py-2 text-xs font-bold text-white hover:bg-green-600"
                    >
                        <Download :size="14" />
                        {{ t('settings.panels.download') }}
                    </a>
                </div>
                <div v-if="archiveExportError" class="rounded border border-red-800 bg-red-900/30 p-3 text-sm text-red-300">
                    {{ archiveExportError }}
                </div>
            </section>

            <section class="space-y-4 rounded border border-gray-700 bg-gray-900/40 p-4">
                <h4 class="text-xs font-bold uppercase text-gray-500">{{ t('settings.panels.import') }}</h4>
                <input
                    ref="archiveFileInput"
                    type="file"
                    accept=".zip"
                    class="block w-full text-sm text-gray-400
                        file:mr-4 file:rounded-full file:border-0
                        file:bg-blue-900 file:px-4 file:py-2
                        file:text-sm file:font-semibold file:text-blue-200
                        hover:file:bg-blue-800"
                />
                <div class="flex flex-wrap gap-2">
                    <button
                        type="button"
                        @click="previewProjectArchive"
                        :disabled="archiveImporting || archiveApplying"
                        class="inline-flex items-center gap-2 rounded bg-blue-600 px-4 py-2 text-sm font-bold text-white transition-colors hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                        <Upload :size="16" />
                        {{ t(archiveImporting ? 'settings.panels.importing' : 'settings.panels.uploadPreview') }}
                    </button>
                    <button
                        v-if="archiveImportTask?.status === 'completed' && archiveImportTask.kind === 'import_preview'"
                        type="button"
                        @click="applyArchive('create_missing')"
                        :disabled="archiveApplying || sourceWritesDisabled"
                        class="rounded bg-green-700 px-4 py-2 text-sm font-bold text-white transition-colors hover:bg-green-600 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                        {{ t('settings.panels.createMissing') }}
                    </button>
                    <button
                        v-if="archiveImportTask?.status === 'completed' && archiveImportTask.kind === 'import_preview'"
                        type="button"
                        @click="applyArchive('update')"
                        :disabled="archiveApplying || sourceWritesDisabled"
                        class="rounded bg-amber-600 px-4 py-2 text-sm font-bold text-white transition-colors hover:bg-amber-500 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                        {{ t('settings.panels.updateExisting') }}
                    </button>
                </div>
                <div v-if="archiveImportTask" class="rounded border border-gray-700 bg-gray-950/20 p-3 text-sm text-gray-300">
                    <div class="flex items-center justify-between gap-3">
                        <span>{{ archiveImportTask.message }}</span>
                        <span class="text-xs font-bold text-blue-300">{{ archiveImportTask.progress }}%</span>
                    </div>
                    <div class="mt-2 h-2 overflow-hidden rounded bg-gray-950">
                        <div class="h-full bg-blue-500 transition-all" :style="{ width: `${archiveImportTask.progress}%` }"></div>
                    </div>
                </div>
                <div v-if="archiveImportTask?.kind === 'import_preview' && archivePreview()" class="overflow-x-auto rounded border border-gray-700">
                    <p v-if="archivePreview()?.evidence_records" class="p-3 text-xs text-gray-300">{{ t('settings.panels.includesEvidence', { records: archivePreview()?.evidence_records, versions: archivePreview()?.attachment_versions || 0 }) }}</p>
                    <table class="min-w-full divide-y divide-gray-700 text-left text-xs">
                        <thead class="bg-gray-950/60 text-gray-400">
                            <tr>
                                <th class="px-3 py-2">{{ t('settings.panels.version') }}</th>
                                <th class="px-3 py-2">{{ t('settings.panels.target') }}</th>
                                <th class="px-3 py-2">{{ t('settings.panels.findings') }}</th>
                                <th class="px-3 py-2">{{ t('settings.panels.assessments') }}</th>
                            </tr>
                        </thead>
                        <tbody class="divide-y divide-gray-700 text-gray-200">
                            <tr v-for="version in archivePreview()?.versions || []" :key="version.source_uuid">
                                <td class="px-3 py-2 font-semibold">{{ version.version || t('settings.panels.empty') }}</td>
                                <td class="px-3 py-2">{{ t(version.target_exists ? 'settings.panels.exists' : 'settings.panels.missing') }}</td>
                                <td class="px-3 py-2">{{ version.finding_count }}</td>
                                <td class="px-3 py-2">{{ version.restorable_assessment_count }} / {{ version.assessment_count }}</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
                <div v-if="archiveImportTask?.kind === 'import_apply' && archiveApplyResult()" class="rounded border border-green-800 bg-green-900/20 p-3 text-sm text-green-200">
                    {{ t('settings.panels.archiveApplied', { created: archiveApplyResult()?.summary.created, updated: archiveApplyResult()?.summary.updated, restored: archiveApplyResult()?.summary.restored_assessments }) }}
                    <p v-if="archiveApplyResult()?.evidence_result" class="mt-1">{{ t('settings.panels.supportingEvidence', { count: archiveApplyResult()?.evidence_result?.added }) }}</p>
                    <p v-if="archiveApplyResult()?.evidence_result?.unmatched_target_findings?.length" class="mt-1 text-amber-300">{{ t('settings.panels.unmatchedEvidence', { count: archiveApplyResult()?.evidence_result?.unmatched_target_findings?.length }) }}</p>
                </div>
                <div v-if="archiveImportError || archiveApplyError" class="rounded border border-red-800 bg-red-900/30 p-3 text-sm text-red-300">
                    {{ archiveImportError || archiveApplyError }}
                </div>
            </section>
        </div>

        <section class="mt-6 space-y-4 rounded border border-gray-700 bg-gray-900/40 p-4">
            <div class="flex items-center justify-between gap-3">
                <h4 class="text-xs font-bold uppercase text-gray-500">{{ t('settings.panels.storedArchives') }}</h4>
                <button
                    type="button"
                    @click="loadArchiveSnapshots"
                    :disabled="archiveSnapshotsLoading"
                    class="inline-flex items-center gap-2 rounded border border-gray-600 px-3 py-2 text-xs font-bold text-gray-200 hover:bg-gray-700 disabled:opacity-50"
                >
                    <RefreshCw :size="14" />
                    {{ t('common.refresh') }}
                </button>
            </div>
            <div v-if="archiveSnapshots.length === 0" class="text-sm text-gray-500">
                {{ t('settings.panels.noStoredArchives') }}
            </div>
            <div v-else class="overflow-x-auto rounded border border-gray-700">
                <table class="min-w-full divide-y divide-gray-700 text-left text-xs">
                    <thead class="bg-gray-950/60 text-gray-400">
                        <tr>
                            <th class="px-3 py-2">{{ t('settings.panels.project') }}</th>
                            <th class="px-3 py-2">{{ t('settings.panels.created') }}</th>
                            <th class="px-3 py-2">{{ t('settings.panels.versions') }}</th>
                            <th class="px-3 py-2">{{ t('settings.panels.size') }}</th>
                            <th class="px-3 py-2"></th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-gray-700 text-gray-200">
                        <tr v-for="snapshot in archiveSnapshots" :key="snapshot.filename">
                            <td class="px-3 py-2 font-semibold">{{ snapshot.project_name || snapshot.filename }}</td>
                            <td class="px-3 py-2">{{ snapshot.created_at || snapshot.modified_at }}</td>
                            <td class="px-3 py-2">{{ snapshot.version_count ?? '-' }}</td>
                            <td class="px-3 py-2">{{ Math.ceil(snapshot.size / 1024) }} {{ t('settings.panels.kilobytes') }}</td>
                            <td class="px-3 py-2 text-right">
                                <a
                                    :href="getProjectArchiveSnapshotDownloadUrl(snapshot.filename)"
                                    class="inline-flex items-center gap-2 rounded bg-gray-700 px-3 py-1.5 font-bold text-white hover:bg-gray-600"
                                >
                                    <Download :size="13" />
                                    {{ t('settings.panels.download') }}
                                </a>
                            </td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </section>
    </div>
  </div>
</template>
