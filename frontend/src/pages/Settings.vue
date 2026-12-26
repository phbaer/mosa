<script setup lang="ts">
import { computed, ref, inject, nextTick, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { Archive, BadgeCheck, Ban, Bot, Clock3, Mail, Pencil, UserRound, FolderTree, UsersRound, Download, LockKeyhole, RefreshCw, ShieldUser, Upload, UserRoundSearch, X } from '@lucide/vue'
import {
    applyProjectArchiveImport,
    blockUser,
    dismissPendingUser,
    getAccessOverview,
    grantAccess,
    unblockUser,
    getProjectArchiveSnapshotDownloadUrl,
    getProjectArchiveTaskDownloadUrl,
    getPerformanceStatus,
    getProjects,
    getRoles,
    getSignInDirectory,
    getTeamGroups,
    listProjectArchiveSnapshots,
    startProjectArchiveExport,
    updateRescoreRules,
    updateRoles,
    updateTeamGroups,
    uploadProjectArchiveImport,
    uploadRescoreRules,
    uploadRoles,
    waitForProjectArchiveTask,
    getTeamMappingTeams,
    getRescoreRules,
} from '../lib/api'
import type { AccessOverview, TeamGroupConfig, UserDirectory, UserProfile, SignInIdentity } from '../lib/api'
import AccessGroups from '../components/AccessGroups.vue'
import AccessRecord from '../components/AccessRecord.vue'
import AssessmentEmailSettingsPanel from '../components/AssessmentEmailSettingsPanel.vue'
import AdvisoryFeedsPanel from '../components/AdvisoryFeedsPanel.vue'
import BehaviourSettingPanel from '../components/BehaviourSettingPanel.vue'
import ManagedFeedFindingsSettingsPanel from '../components/ManagedFeedFindingsSettingsPanel.vue'
import InstanceBackupsPanel from '../components/InstanceBackupsPanel.vue'
import SystemPanel from '../components/SystemPanel.vue'
import WorkspaceCleanupPanel from '../components/WorkspaceCleanupPanel.vue'
import MembershipPicker from '../components/MembershipPicker.vue'
import RescoreRuleEditor from '../components/RescoreRuleEditor.vue'
import AccessTokensPanel from '../components/AccessTokensPanel.vue'
import AutomationTokensPanel from '../components/AutomationTokensPanel.vue'
import { sourceWritesDisabled } from '../lib/sourceWritePolicy'
import ExportQueuePanel from '../components/ExportQueuePanel.vue'
import TeamMappingEditor from '../components/team-mapping/TeamMappingEditor.vue'
import { teamRosterFromDocument } from '../lib/team-config'
import ProjectTypeIcon from '../components/ProjectTypeIcon.vue'
import { projectLabelOfId, projectTextOfId, projectTypeOfId } from '../lib/projectNames'
import { editableProfile, setAutomation } from '../lib/userDirectory'
import { apiErrorDetail } from '../lib/apiError'
import type { TeamRosterEntry } from '../lib/team-mapping'
import type {
    BackendPerformanceStatus,
    ProjectArchiveApplyResult,
    ProjectArchivePreview,
    ProjectArchiveSnapshot,
    ProjectArchiveTask,
} from '../types'

const user = inject<any>('user', { role: 'ANALYST' })
const { t, locale } = useI18n()
const signInTime = computed(() => new Intl.DateTimeFormat(locale.value, { dateStyle: 'medium', timeStyle: 'short' }))
const realRole = inject<any>('realRole', ref('ANALYST'))
const reloadCurrentUser = inject<() => Promise<void>>('reloadCurrentUser')
const isAdmin = computed(() => (user?.value ?? user)?.sysadmin === true)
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
// Access tokens are available to everyone, including users arriving via an obsolete tab link.
const reviewTabs = new Set(['export', 'archives', 'runtime'])
const showTokens = computed(() => {
    if (activeTab.value === 'tokens') return true
    if (reviewTabs.has(activeTab.value)) return realRole.value !== 'REVIEWER'
    return !isAdmin.value
})

// Runtime diagnostics state
const runtimeStatus = ref<BackendPerformanceStatus | null>(null)
const runtimeLoading = ref(false)
const runtimeError = ref('')

const runtimeExecutors = computed(() => {
    if (!runtimeStatus.value) return []
    return [
        { key: 'queries', label: t('settings.panels.executorQueries'), status: runtimeStatus.value.group_queries },
        { key: 'builds', label: t('settings.panels.executorBuilds'), status: runtimeStatus.value.group_builds },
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
const groupSearch = ref('')
const membershipKinds = ['teams', 'groups'] as const
const visibleGroups = computed(() => {
    const query = groupSearch.value.trim().toLowerCase()
    return teamGroupRows.value.filter(row =>
        [row.name, ...row.teams, ...row.groups].some(name => name.toLowerCase().includes(query)))
})
const teamGroupsJson = ref('')
const teamGroupsRawJsonError = ref('')
const teamGroupsMessage = ref('')
const teamGroupsError = ref('')
const savingTeamGroups = ref(false)
let teamGroupsRevision: string | undefined
const groupsLoaded = ref(false)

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
    const groups: TeamGroupConfig = Object.create(null)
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
    groupSearch.value = ''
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
type UserRow = { id: number; username: string; profile: UserProfile; identity?: SignInIdentity; configured?: boolean }
let nextUserRowId = 0
const userRows = ref<UserRow[]>([])
const userSearch = ref('')
const connectedUsers = ref<string[] | null>(null)
const bootstrapSubject = ref<string | null>(null)
const roleFilter = ref('')
const teamFilter = ref<string | null>('')
const signInFilter = ref('')
const userTeamOptions = computed(() => {
    const teams = new Set(userRows.value.flatMap(row => row.profile.teams || []))
    if (teamFilter.value) teams.add(teamFilter.value)
    return [...teams].sort((a, b) => a.localeCompare(b))
})
const filteringUsers = computed(() => Boolean(userSearch.value || roleFilter.value || teamFilter.value !== '' || signInFilter.value))
function clearUserFilters() {
    userSearch.value = ''
    roleFilter.value = ''
    teamFilter.value = ''
    signInFilter.value = ''
}
const visibleUsers = computed(() => {
    const query = userSearch.value.trim().toLowerCase()
    return userRows.value.filter(row => {
        if (roleFilter.value === 'sysadmin') {
            if (!row.profile.sysadmin && row.username !== bootstrapSubject.value) return false
        } else if (roleFilter.value === 'automation') {
            if (!row.profile.automation) return false
        } else if (roleFilter.value && (row.profile.role !== roleFilter.value || row.profile.automation)) return false
        const teams = row.profile.teams || []
        if (teamFilter.value === null && teams.length) return false
        if (teamFilter.value && !teams.includes(teamFilter.value)) return false
        if (signInFilter.value && Boolean(row.identity) !== (signInFilter.value === 'signed-in')) return false
        return [row.username, row.identity?.email].some(value => value?.toLowerCase().includes(query))
    })
})
const userSections = computed(() => [
    { label: 'settings.panels.oidcUsers', rows: visibleUsers.value.filter(row => row.identity) },
    { label: 'settings.panels.preconfiguredUsers', rows: visibleUsers.value.filter(row => !row.identity) },
].filter(section => section.rows.length))
const usersLoaded = ref(false)
const directoryRevision = ref<string>()
let loadedAssignments: UserDirectory | null = null
const editingSubjectId = ref<number | null>(null)
async function editSubject(id: number) {
    editingSubjectId.value = id
    await nextTick()
    document.getElementById(`user-subject-${id}`)?.focus()
}
const addUser = () => {
    clearUserFilters()
    const id = nextUserRowId++
    userRows.value.push({
        id, username: '', profile: { role: 'ANALYST', sysadmin: false, teams: [] },
    })
    void editSubject(id)
}
const savingRoles = ref(false)

// Access to mosa (ADR 0042). A directory entry is a grant; a block, kept
// apart from the directory, overrides it.
const accessOverview = ref<AccessOverview | null>(null)
const accessError = ref('')
const accessBusy = ref(false)
const blockingRowId = ref<number | null>(null)
const blockReason = ref('')
const currentUsername = computed(() => (user?.value ?? user)?.username as string | undefined)
// The groups that admit the row's user (ADR 0042 step 2), or [].
const accessGroupsOf = (row: UserRow) => accessOverview.value?.groups.by_user[row.username]?.groups ?? []
const accessOf = (row: UserRow): 'granted' | 'none' | 'blocked' => {
    if (accessOverview.value?.blocked[row.username]) return 'blocked'
    if (row.configured || !row.identity || row.username === bootstrapSubject.value || accessOverview.value?.mode === 'open') return 'granted'
    return accessGroupsOf(row).length ? 'granted' : 'none'
}
const accessLabel = (row: UserRow) => {
    const state = accessOf(row)
    if (state === 'blocked') return t('access.blocked')
    if (state === 'none') return t('access.noAccess')
    // A directory entry or open mode admits them whatever their groups say.
    const viaGroups = !row.configured && accessOverview.value?.mode !== 'open' && row.username !== bootstrapSubject.value
    const byGroups = accessOverview.value?.groups.by_user[row.username]
    if (!viaGroups || !byGroups?.groups.length) return t('access.granted')
    // The card's role badges show the directory entry; the groups may give more.
    const role = t(byGroups.role === 'REVIEWER' ? 'access.roleReviewer' : 'access.roleAnalyst')
    return t('access.grantedByGroup', { groups: byGroups.groups.join(', '), role })
}
// Why the row's access cannot be taken away here, as a message key, or ''.
const accessLock = (row: UserRow) => {
    if (row.username === bootstrapSubject.value) return 'access.blockLockedBootstrap'
    if (row.username === currentUsername.value) return 'access.blockLockedSelf'
    return ''
}
const blockedNote = (row: UserRow) => {
    const block = accessOverview.value?.blocked[row.username]
    return block ? t('access.blockedBy', { by: block.blocked_by, at: signInTime.value.format(new Date(block.blocked_at)), reason: block.reason }) : ''
}
const grantRow = (row: UserRow) => { row.configured = true }
const removeRowAccess = (row: UserRow) => {
    // Saved like any edit: the entry leaves the directory, and the server
    // ends the user's sessions.
    row.configured = false
    row.profile = { role: 'ANALYST', sysadmin: false, teams: [] }
}
async function runAccess(action: () => Promise<AccessOverview>) {
    accessBusy.value = true
    accessError.value = ''
    try {
        accessOverview.value = await action()
        return true
    } catch (err: any) {
        accessError.value = err?.response?.data?.detail || t('access.failed')
        return false
    } finally {
        accessBusy.value = false
    }
}
async function grantPending(username: string, role: 'ANALYST' | 'REVIEWER') {
    if (await runAccess(() => grantAccess(username, role))) await showGrantedUser(username)
}
/** Shows the new entry and keeps what is edited in the other rows. */
async function showGrantedUser(username: string) {
    const loaded = loadedAssignments
    if (!usersLoaded.value || !loaded) return loadRoles()
    try {
        let revision: string | undefined
        const assignments = await getRoles(value => { revision = value }) || {}
        const row = userRows.value.find(candidate => candidate.username === username)
        const profile = editableProfile(Object.hasOwn(assignments, username) ? assignments[username] : undefined)
        if (row) Object.assign(row, { profile, configured: true })
        else userRows.value.push({ id: nextUserRowId++, username, configured: true, identity: undefined, profile })
        // The grant is the only change since the form was loaded: go on from
        // the new directory. Otherwise the old revision stays, so saving
        // reports what somebody else changed.
        const others = (directory: UserDirectory) => JSON.stringify(
            Object.entries(directory).filter(([name]) => name !== username).sort(([a], [b]) => a < b ? -1 : 1))
        if (others(assignments) === others(loaded)) {
            directoryRevision.value = revision
            loadedAssignments = assignments
        }
    } catch (error: any) {
        rolesError.value = apiErrorDetail(error, error.message)
    }
}
const dismissPending = (username: string) => runAccess(() => dismissPendingUser(username))
function startBlock(row: UserRow) {
    blockingRowId.value = row.id
    blockReason.value = ''
    void nextTick(() => document.getElementById(`block-reason-${row.id}`)?.focus())
}
async function confirmBlock(row: UserRow) {
    if (!blockReason.value.trim()) {
        accessError.value = t('access.blockReasonRequired')
        return
    }
    if (await runAccess(() => blockUser(row.username, blockReason.value.trim()))) blockingRowId.value = null
}
const unblock = (row: UserRow) => runAccess(() => unblockUser(row.username))
// Why a user cannot be made an automation user, as a message key, or '' when they can.
// An automation user cannot sign in, so neither account may lose its access this way.
// A mark that a file already carries can always be taken off again.
const automationLock = (row: UserRow) => {
    if (row.profile.automation) return ''
    if (row.username === bootstrapSubject.value) return 'automation.lockedBootstrap'
    if (row.username === (user?.value ?? user)?.username) return 'automation.lockedSelf'
    return ''
}

// Rescore Rules state
const rescoreFileInput = ref<HTMLInputElement | null>(null)
const uploadingRescore = ref(false)
const rescoreMessage = ref('')
const rescoreError = ref('')
const currentRescoreRules = ref<Record<string, any> | null>(null)
const rescoreJson = ref('')
const savingRescore = ref(false)
let rescoreRevision: string | undefined

// Config state

// Project archive state
// The ID of the project to export. It is picked from the project list by
// label and type; when the list cannot be read, it is typed.
const archiveProjectName = ref('')
const archiveProjectIds = ref<string[]>([])
const loadArchiveProjects = async () => {
    try {
        const ids = new Set((await getProjects()).map(project => project.name))
        archiveProjectIds.value = [...ids].sort((a, b) =>
            projectLabelOfId(a).localeCompare(projectLabelOfId(b)) || a.localeCompare(b))
    } catch {
        archiveProjectIds.value = []
    }
}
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
    if (!isAdmin.value) return
    try {
        let revision: string | undefined
        const config = await getTeamGroups(value => { revision = value })
        teamGroupsRevision = revision
        teamGroupRows.value = teamGroupsToRows(config)
        lastTeamGroupsJsonFromRows = JSON.stringify(config, null, 2)
        teamGroupsJson.value = lastTeamGroupsJsonFromRows
        groupsLoaded.value = true
    } catch (error: any) {
        teamGroupsError.value = apiErrorDetail(error, error.message)
    }
}

const saveTeamGroups = async () => {
    savingTeamGroups.value = true
    teamGroupsMessage.value = ''
    teamGroupsError.value = ''
    try {
        const names = teamGroupRows.value.map(row => row.name.trim().toLowerCase())
        if (names.includes('') || new Set(names).size !== names.length) throw new Error(t('settings.panels.uniqueGroup'))
        const parsed = JSON.parse(teamGroupsJson.value)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            throw new Error(t('settings.panels.teamGroupsJsonObject'))
        }
        const res = await updateTeamGroups(parsed as TeamGroupConfig, teamGroupsRevision)
        if (res.status !== 'success') throw new Error(res.message)
        teamGroupsMessage.value = res.message || t('settings.panels.teamGroupsSaved')
        await loadTeamGroups()
    } catch (err: any) {
        teamGroupsError.value = apiErrorDetail(err, err.message || t('settings.panels.teamGroupsSaveFailed'))
    } finally {
        savingTeamGroups.value = false
    }
}

const loadRoles = async (signal?: AbortSignal) => {
    if (!isAdmin.value) return
    usersLoaded.value = false
    let revision: string | undefined
    try {
        const [assignments, directory, access] = await Promise.all([
            getRoles(value => { revision = value }),
            getSignInDirectory(signal),
            // Not needed to edit the directory: a failure is shown, not fatal.
            getAccessOverview(signal).catch(() => null),
        ])
        if (signal?.aborted) return
        rolesError.value = ''
        accessOverview.value = access
        accessError.value = access ? '' : t('access.loadFailed')
        directoryRevision.value = revision
        loadedAssignments = assignments || {}
        connectedUsers.value = directory.connected_users ?? null
        bootstrapSubject.value = directory.bootstrap_sysadmin
        const identities = new Map(directory.users.map(identity => [identity.username, identity]))
        const subjects = new Set([...Object.keys(assignments || {}), ...identities.keys()])
        userRows.value = [...subjects].sort((a, b) => a.localeCompare(b)).map(username => {
            const entry = assignments && Object.hasOwn(assignments, username) ? assignments[username] : undefined
            return { id: nextUserRowId++, username, configured: entry !== undefined, identity: identities.get(username),
                profile: editableProfile(entry) }
        })
        usersLoaded.value = true
    } catch (error: any) {
        if (!signal?.aborted) rolesError.value = apiErrorDetail(error, error.message)
    }
}

// Live sign-ins update identity metadata only. Role and team edits, including
// the revision used to detect conflicting saves, belong to the open form.
watch(() => activeTab.value === 'roles' && isAdmin.value, (open, _, onCleanup) => {
    if (!open) return
    const controller = new AbortController()
    let pending = false
    const refresh = async () => {
        if (document.hidden || pending || savingRoles.value || uploadingRoles.value) return
        pending = true
        try {
            if (!usersLoaded.value) {
                await loadRoles(controller.signal)
                return
            }
            const rows = userRows.value
            const [directory, access] = await Promise.all([
                getSignInDirectory(controller.signal),
                getAccessOverview(controller.signal).catch(() => accessOverview.value),
            ])
            if (controller.signal.aborted || rows !== userRows.value || !usersLoaded.value) return
            accessOverview.value = access
            connectedUsers.value = directory.connected_users ?? null
            const bySubject = new Map(rows.map(row => [row.username, row]))
            for (const identity of directory.users) {
                const row = bySubject.get(identity.username)
                if (row) {
                    if (row.identity?.last_login_at !== identity.last_login_at || row.identity?.email !== identity.email) {
                        row.identity = identity
                    }
                } else {
                    rows.push({ id: nextUserRowId++, username: identity.username, identity,
                        profile: { role: 'ANALYST', sysadmin: false, teams: [] } })
                }
            }
        } catch {
            if (!controller.signal.aborted) connectedUsers.value = null
            // Keep the editable directory on a transient failure and retry on the next refresh.
        } finally {
            pending = false
        }
    }
    void refresh()
    const timer = window.setInterval(refresh, 15_000)
    document.addEventListener('visibilitychange', refresh)
    onCleanup(() => {
        controller.abort()
        window.clearInterval(timer)
        document.removeEventListener('visibilitychange', refresh)
    })
})

const loadRescoreRules = async () => {
    if (!isAdmin.value) return
    try {
        let revision: string | undefined
        currentRescoreRules.value = await getRescoreRules(value => { revision = value })
        rescoreRevision = revision
        rescoreJson.value = JSON.stringify(currentRescoreRules.value, null, 2)
    } catch (error: any) {
        rescoreError.value = apiErrorDetail(error, error.message)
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
            await reloadCurrentUser?.()
            await loadRoles()
        } else {
             throw new Error(res.message)
        }
    } catch (err: any) {
        rolesError.value = err.response?.data?.detail || err.message
    } finally {
        uploadingRoles.value = false
    }
}

const saveRoles = async () => {
    savingRoles.value = true
    rolesMessage.value = ''
    rolesError.value = ''

    try {
        const parsed: UserDirectory = Object.create(null)
        const seen = new Set<string>()
        for (const { username, profile, identity, configured } of userRows.value) {
            if (!username.trim() || seen.has(username.trim())) {
                throw new Error(t('settings.panels.uniqueUser'))
            }
            seen.add(username.trim())
            const unchangedDefault = profile.role === 'ANALYST' && !profile.sysadmin && !profile.teams?.length && !profile.automation
            if (identity && !configured && unchangedDefault) continue
            parsed[username.trim()] = profile
        }

        const res = await updateRoles(parsed, directoryRevision.value)

        if (res.status === 'success') {
            rolesMessage.value = res.message || t('settings.panels.rolesSaved')
            await reloadCurrentUser?.()
            await loadRoles()
        } else {
            throw new Error(res.message)
        }
    } catch (err: any) {
        rolesError.value = err.response?.data?.detail || err.message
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

        const res = await updateRescoreRules(parsed, rescoreRevision)

        if (res.status === 'success') {
            rescoreMessage.value = res.message || t('settings.panels.rescoreSaved')
            await loadRescoreRules()
        } else {
            throw new Error(res.message)
        }
    } catch (err: any) {
        rescoreError.value = apiErrorDetail(err, err.message)
    } finally {
        savingRescore.value = false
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
    void loadArchiveProjects()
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
    if (archiveApplyBlocked() || !archiveImportTask.value?.id) return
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
// Export mode `disabled` forbids writing to another system. The preview says
// whether applying the archive does: the archive of a direct project is
// written inside mosa. A preview that does not say is treated as writing.
const archiveApplyBlocked = () => sourceWritesDisabled.value && archivePreview()?.writes_to_source !== false
const archiveApplyResult = () => archiveImportTask.value?.result as ProjectArchiveApplyResult | null

watch(isAdmin, (admin) => {
    if (admin) {
        loadMapping()
    }
}, { immediate: true })

watch(realRole, (role) => {
    if (role === 'REVIEWER') loadArchiveSnapshots()
}, { immediate: true })

// Reload roles if user role changes or tab becomes active
watch(() => activeTab.value, (newTab) => {
    if (newTab === 'team-groups' && isAdmin.value) {
        loadMapping()
        if (!groupsLoaded.value) loadTeamGroups()
    } else if (newTab === 'rescore' && isAdmin.value) {
        if (!currentRescoreRules.value) loadRescoreRules()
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
            v-if="isAdmin"
            :aria-selected="activeTab === 'mapping'"
            @click="selectTab('mapping')"
            :class="settingsTabClass(activeTab === 'mapping')"
        >
            {{ t('settings.teamMapping') }}
        </button>
        <button
            type="button"
            role="tab"
            v-if="isAdmin"
            :aria-selected="activeTab === 'team-groups'"
            @click="selectTab('team-groups')"
            :class="settingsTabClass(activeTab === 'team-groups')"
        >
            {{ t('settings.teamGroups') }}
        </button>
        <button 
            type="button"
            role="tab"
            v-if="isAdmin"
            :aria-selected="activeTab === 'roles'"
            @click="selectTab('roles')"
            :class="settingsTabClass(activeTab === 'roles')"
        >
            {{ t('settings.userRoles') }}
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
        <span v-if="isAdmin" role="presentation" aria-hidden="true" data-testid="settings-tab-group" class="mx-2 mb-1.5 h-5 self-center border-l border-gray-600"></span>
        <button 
            type="button"
            role="tab"
            v-if="isAdmin"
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
            :aria-selected="activeTab === 'export'"
            @click="selectTab('export')"
            :class="settingsTabClass(activeTab === 'export')"
        >
            {{ t('settings.export') }}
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
        <span role="presentation" aria-hidden="true" data-testid="settings-tab-group" class="mx-2 mb-1.5 h-5 self-center border-l border-gray-600"></span>
        <button v-if="isAdmin" type="button" role="tab" :aria-selected="activeTab === 'feeds'"
            :class="settingsTabClass(activeTab === 'feeds')" @click="selectTab('feeds')">
            {{ t('settings.feeds.title') }}
        </button>
        <button v-if="isAdmin" type="button" role="tab" :aria-selected="activeTab === 'behaviour'"
            :class="settingsTabClass(activeTab === 'behaviour')" @click="selectTab('behaviour')">
            {{ t('settings.behaviour') }}
        </button>
        <button v-if="isAdmin" type="button" role="tab" :aria-selected="activeTab === 'backups'"
            :class="settingsTabClass(activeTab === 'backups')" @click="selectTab('backups')">
            {{ t('settings.backup.title') }}
        </button>
        <button v-if="isAdmin" type="button" role="tab" :aria-selected="activeTab === 'cleanup'"
            :class="settingsTabClass(activeTab === 'cleanup')" @click="selectTab('cleanup')">
            {{ t('settings.cleanup.title') }}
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
        <button v-if="isAdmin" type="button" role="tab" :aria-selected="activeTab === 'system'"
            :class="settingsTabClass(activeTab === 'system')" @click="selectTab('system')">
            {{ t('settings.system.title') }}
        </button>
    </div>

    <InstanceBackupsPanel v-if="activeTab === 'backups' && isAdmin" />
    <WorkspaceCleanupPanel v-if="activeTab === 'cleanup' && isAdmin" />
    <AdvisoryFeedsPanel v-if="activeTab === 'feeds' && isAdmin" />
    <!-- Settings that change how the application behaves for everyone. -->
    <div v-if="activeTab === 'behaviour' && isAdmin" class="space-y-6" data-testid="behaviour-settings">
        <AssessmentEmailSettingsPanel />
        <ManagedFeedFindingsSettingsPanel />
        <BehaviourSettingPanel />
    </div>
    <SystemPanel v-if="activeTab === 'system' && isAdmin" />
    <ExportQueuePanel v-if="activeTab === 'export' && user?.role === 'REVIEWER'" />

    <!-- Every token is on this tab: a user's own access tokens, and for a
         system administrator the upload tokens of the automation users. -->
    <AccessTokensPanel
        v-if="showTokens"
        :is-reviewer="realRole === 'REVIEWER'"
    />
    <AutomationTokensPanel v-if="showTokens && isAdmin" class="mt-6" @open-user-roles="selectTab('roles')" />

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
                        <div><dt class="text-gray-500">{{ t('settings.panels.watchedVersions') }}</dt><dd class="font-semibold text-gray-200">{{ runtimeStatus.cache.active_projects }}</dd></div>
                        <div><dt class="text-gray-500">{{ t('settings.panels.namedQueries') }}</dt><dd class="font-semibold text-gray-200">{{ runtimeStatus.cache.named_project_queries }} / {{ runtimeStatus.cache.named_project_query_limit }}</dd></div>
                        <div><dt class="text-gray-500">{{ t('settings.panels.dirtyErrors') }}</dt><dd class="font-semibold text-gray-200">{{ runtimeStatus.cache.dirty_entries }} / {{ runtimeStatus.cache.write_errors }}</dd></div>
                    </dl>
                </article>
            </section>
        </template>
    </div>

    <div v-if="activeTab === 'mapping' && isAdmin" class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg">
        <TeamMappingEditor @saved="loadMapping" @dirty-change="mappingDirty = $event" />
    </div>

    <div
        v-if="activeTab === 'team-groups' && isAdmin"
        class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg"
    >
        <h3 class="text-xl font-bold mb-2 text-gray-200">{{ t('settings.panels.groupsTitle') }}</h3>
        <p class="text-gray-400 mb-6 text-xs">{{ t('settings.panels.groupsDescription', { group: 'Core-MUC', team: 'Core-MUC', thirdParty: '3rd Party' }) }}</p>

        <div class="mb-4 space-y-3" data-testid="team-group-editor">
            <div class="user-filters">
                <input type="search" v-model="groupSearch" :aria-label="t('settings.panels.searchGroups')" :placeholder="t('settings.panels.searchGroups')" />
                <button v-if="groupSearch" type="button" class="text-sm underline" @click="groupSearch = ''">{{ t('common.reset') }}</button>
                <button type="button" @click="addTeamGroupRow" class="rounded bg-blue-600 px-3 py-2 text-xs font-semibold text-white hover:bg-blue-700">
                    {{ t('settings.panels.addTeamGroup') }}
                </button>
            </div>
            <p v-if="groupSearch && !visibleGroups.length" role="status" class="text-sm text-gray-400">{{ t('settings.panels.noGroupsMatch') }}</p>
            <div class="directory-grid">
                <article v-for="row in visibleGroups" :key="row.id" class="min-w-0 space-y-2 rounded-lg border border-gray-700 bg-gray-900/40 p-3">
                    <div class="flex items-center gap-2">
                        <label :for="row.id" class="sr-only">{{ t('settings.panels.groupName') }}</label>
                        <input v-model="row.name" :id="row.id" :data-testid="`team-group-name-${row.id}`"
                            :placeholder="t('settings.panels.groupName')" class="min-w-0 flex-1 rounded border border-gray-700 bg-gray-900 px-2 py-1 text-sm font-semibold" />
                        <button type="button" @click="removeTeamGroupRow(teamGroupRows.indexOf(row))"
                            class="rounded p-2 text-red-300 hover:bg-red-900/30" :title="t('settings.panels.removeTeamGroup')">
                            <X :size="14" />
                        </button>
                    </div>
                    <div class="grid grid-cols-[auto_fit-content(40%)_minmax(0,1fr)] items-center gap-x-2 gap-y-2">
                        <template v-for="kind in membershipKinds" :key="kind">
                            <component :is="kind === 'teams' ? UsersRound : FolderTree" :size="16" aria-hidden="true"
                                :class="kind === 'teams' ? 'text-blue-400' : 'text-purple-400'" />
                            <span class="text-xs text-gray-400">{{ t(kind === 'teams' ? 'settings.panels.directTeams' : 'settings.panels.nestedGroups') }}</span>
                            <MembershipPicker v-model="row[kind]" hide-label :options="kind === 'teams' ? canonicalTeams : nestedGroupOptions(row)"
                                :label="t(kind === 'teams' ? 'settings.panels.directTeams' : 'settings.panels.nestedGroups')"
                                :data-testid="`team-group-${kind}-${row.id}`" />
                        </template>
                    </div>
                </article>
            </div>
        </div>

        <details class="my-4 rounded-lg border border-gray-700 p-3">
            <summary class="cursor-pointer text-sm">{{ t('settings.panels.rawJsonEditor') }}</summary>
            <textarea v-model="teamGroupsJson" data-testid="team-groups-json" :aria-label="t('settings.panels.rawJsonEditor')" spellcheck="false"
                class="mt-3 h-56 w-full rounded bg-gray-900 p-3 font-mono text-xs" />
        </details>
        <button @click="saveTeamGroups" :disabled="!groupsLoaded || savingTeamGroups || Boolean(teamGroupsRawJsonError)"
            data-testid="save-team-groups" class="rounded bg-green-600 px-4 py-2 text-sm font-semibold text-white disabled:opacity-50">
            {{ t(savingTeamGroups ? 'settings.panels.saving' : 'settings.panels.saveChanges') }}
        </button>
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
    <div v-if="activeTab === 'roles' && isAdmin" class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg">
        <h3 class="text-xl font-bold mb-4 text-gray-200">{{ t('settings.panels.userRolesTitle') }}</h3>
        
        <details v-if="usersLoaded && connectedUsers" class="mb-4 text-sm">
            <summary class="cursor-pointer">{{ t('settings.connectedUsers') }} ({{ connectedUsers.length }})</summary>
            <ul class="mt-2 flex flex-wrap gap-2">
                <li v-for="name in connectedUsers" :key="name" class="rounded bg-gray-700 px-2 py-1">{{ name }}</li>
            </ul>
        </details>
        <p class="mb-2 text-sm text-gray-400">{{ t('settings.panels.userHelp') }}</p>
        <p v-if="accessOverview?.mode === 'open'" role="alert" data-testid="access-open-mode"
            class="mb-2 rounded border border-amber-400/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-100">{{ t('access.openMode') }}</p>
        <p v-else-if="accessOverview" class="mb-2 text-sm text-gray-400">{{ t('access.assignedHelp') }}</p>
        <p v-if="accessError" role="alert" class="mb-2 text-sm text-red-300" data-testid="access-error">{{ accessError }}</p>
        <section v-if="accessOverview?.pending.length" class="mb-6 rounded-lg border border-blue-500/40 p-3" data-testid="access-pending-users"
            :aria-label="t('access.waitingTitle')">
            <h4 class="mb-1 text-sm font-semibold">{{ t('access.waitingTitle') }} <span class="font-normal text-gray-400">({{ accessOverview.pending.length }})</span></h4>
            <p class="mb-3 text-sm text-gray-400">{{ t('access.waitingHelp') }}</p>
            <ul class="space-y-2">
                <li v-for="identity in accessOverview.pending" :key="identity.username" class="flex flex-wrap items-center gap-2 text-sm">
                    <span class="min-w-0 font-semibold">{{ identity.username }}</span>
                    <span v-if="identity.email" class="text-gray-400">{{ identity.email }}</span>
                    <span class="text-xs text-gray-400">{{ t('access.lastSignIn') }}
                        <time :datetime="identity.last_login_at">{{ signInTime.format(new Date(identity.last_login_at)) }}</time></span>
                    <span v-if="identity.groups?.length" class="break-all text-xs text-gray-400" data-testid="access-pending-groups">{{ t('access.pendingGroups', { groups: identity.groups.join(', ') }) }}</span>
                    <span class="ml-auto flex gap-2">
                        <button type="button" class="rounded border px-2 py-0.5" :disabled="accessBusy" @click="grantPending(identity.username, 'ANALYST')">{{ t('access.grantAnalyst') }}</button>
                        <button type="button" class="rounded border px-2 py-0.5" :disabled="accessBusy" @click="grantPending(identity.username, 'REVIEWER')">{{ t('access.grantReviewer') }}</button>
                        <button type="button" class="rounded px-2 py-0.5 underline" :disabled="accessBusy" @click="dismissPending(identity.username)">{{ t('access.dismiss') }}</button>
                    </span>
                </li>
            </ul>
        </section>
        <AccessGroups v-if="accessOverview && accessOverview.mode === 'assigned'" :groups="accessOverview.groups" :disabled="accessBusy"
            @changed="accessOverview = $event" />
        <p class="mb-4 flex items-start gap-2 text-sm text-gray-400" data-testid="automation-user-help">
            <Bot :size="16" class="mt-0.5 shrink-0" aria-hidden="true" />{{ t('automation.roleHelp') }}
        </p>
        <form v-if="usersLoaded" class="mb-6 space-y-3" @submit.prevent="saveRoles">
            <div v-if="userRows.length || filteringUsers" class="user-filters">
                <input type="search" v-model="userSearch" :placeholder="t('settings.panels.searchUsers')" :aria-label="t('settings.panels.searchUsers')" @keydown.enter.prevent />
                <select v-model="roleFilter" :aria-label="t('settings.panels.allRoles')">
                    <option value="">{{ t('settings.panels.allRoles') }}</option>
                    <option value="ANALYST">{{ t('nav.analystRole') }}</option>
                    <option value="REVIEWER">{{ t('settings.panels.reviewRole') }}</option>
                    <option value="sysadmin">{{ t('settings.panels.sysadmin') }}</option>
                    <option value="automation">{{ t('automation.roleLabel') }}</option>
                </select>
                <select v-model="teamFilter" :aria-label="t('settings.panels.allTeams')">
                    <option value="">{{ t('settings.panels.allTeams') }}</option>
                    <option :value="null">{{ t('settings.panels.noTeam') }}</option>
                    <option v-for="team in userTeamOptions" :key="team">{{ team }}</option>
                </select>
                <select v-model="signInFilter" :aria-label="t('settings.panels.signInStatus')">
                    <option value="">{{ t('settings.panels.signInStatus') }}</option>
                    <option value="signed-in">{{ t('settings.panels.hasSignedIn') }}</option>
                    <option value="pending">{{ t('settings.panels.neverSignedIn') }}</option>
                </select>
                <button v-if="filteringUsers" type="button" class="text-sm underline" @click="clearUserFilters">{{ t('common.reset') }}</button>
            </div>
            <p v-if="filteringUsers && !visibleUsers.length" role="status" class="text-sm text-gray-400">{{ t('settings.panels.noUsersMatch') }}</p>
            <section v-for="section in userSections" :key="section.label" :aria-label="t(section.label)">
                <h4 class="mb-2 text-sm font-semibold">{{ t(section.label) }} <span class="font-normal text-gray-400">({{ section.rows.length }})</span></h4>
                <div class="directory-grid">
                    <fieldset v-for="row in section.rows" :key="row.id" class="user-card relative min-w-0 rounded-lg border border-gray-700 bg-gray-900/40 p-3">
                        <div class="user-role-controls" role="group" :aria-label="t('settings.userRoles')">
                            <!-- An automation user is none of the three: its role buttons are off and locked. -->
                            <button type="button" class="role-icon role-analyst" :aria-label="t('nav.analystRole')" :title="t('nav.analystRole')"
                                :disabled="row.profile.automation"
                                :aria-pressed="row.profile.role !== 'REVIEWER' && !row.profile.automation" @click="row.profile.role = 'ANALYST'">
                                <UserRoundSearch aria-hidden="true" :size="17" />
                            </button>
                            <button type="button" class="role-icon role-reviewer" :aria-label="t('settings.panels.reviewRole')" :title="t('settings.panels.reviewRole')"
                                :disabled="row.profile.automation"
                                :aria-pressed="row.profile.role === 'REVIEWER'" @click="row.profile.role = row.profile.role === 'REVIEWER' ? 'ANALYST' : 'REVIEWER'">
                                <BadgeCheck aria-hidden="true" :size="17" />
                            </button>
                            <button type="button" class="role-icon role-admin" :aria-label="t('settings.panels.sysadmin')"
                                :title="row.username === bootstrapSubject ? t('settings.panels.sysadmin') + ' (' + t('settings.panels.operatorGrant') + ')' : t('settings.panels.sysadmin')"
                                :disabled="row.username === bootstrapSubject || row.profile.automation" :aria-pressed="row.profile.sysadmin || row.username === bootstrapSubject"
                                @click="row.profile.sysadmin = !row.profile.sysadmin">
                                <ShieldUser aria-hidden="true" :size="17" />
                                <LockKeyhole v-if="row.username === bootstrapSubject" class="role-lock" aria-hidden="true" :size="10" />
                            </button>
                            <button type="button" class="role-icon role-automation" :aria-label="t('automation.roleLabel')"
                                :title="t(automationLock(row) || 'automation.roleLabel')"
                                :disabled="Boolean(automationLock(row))" :aria-pressed="row.profile.automation === true"
                                @click="setAutomation(row.profile, !row.profile.automation)">
                                <Bot aria-hidden="true" :size="17" />
                            </button>
                        </div>
                        <div class="user-card-fields">
                            <div class="user-card-field user-card-identity">
                                <span :title="t('settings.panels.userId')"><UserRound :size="16" aria-hidden="true" /></span>
                                <div class="flex min-w-0 items-center gap-1">
                                    <template v-if="row.identity">
                                        <div class="min-w-0 truncate font-semibold" :title="row.username">
                                            <span class="sr-only">{{ t('settings.panels.userId') }} · </span><span>{{ row.username }}</span>
                                        </div>
                                        <span class="sso-badge ml-auto inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-0.5 text-xs font-medium"
                                            :title="t('settings.panels.ssoManagedIdentity')">
                                            <LockKeyhole :size="12" aria-hidden="true" /><span aria-hidden="true">SSO</span>
                                            <span class="sr-only">{{ t('settings.panels.ssoManagedIdentity') }}</span>
                                        </span>
                                    </template>
                                    <template v-else>
                                        <input v-if="editingSubjectId === row.id || !row.username" :id="`user-subject-${row.id}`" v-model="row.username"
                                            :aria-label="t('settings.panels.userId')" :placeholder="t('settings.panels.userId')" required
                                            class="user-subject-input" @focus="editingSubjectId = row.id" @blur="editingSubjectId = null"
                                            @keydown.enter.prevent="($event.target as HTMLInputElement).blur()" />
                                        <button v-else type="button" class="user-subject-display" :aria-label="t('settings.panels.editSubject', { name: row.username })"
                                            :title="t('settings.panels.editSubject', { name: row.username })" @click="editSubject(row.id)">
                                            <span class="truncate">{{ row.username }}</span><Pencil :size="12" aria-hidden="true" class="shrink-0 text-gray-400" />
                                        </button>
                                        <button type="button" class="ml-auto shrink-0 rounded p-1 text-red-300" :aria-label="t('settings.panels.removeUser') + ' ' + row.username"
                                            :title="t('settings.panels.removeUser')" @click="userRows = userRows.filter(candidate => candidate.id !== row.id)"><X :size="14" /></button>
                                    </template>
                                </div>
                            </div>
                            <div v-if="row.identity?.email" class="user-card-field text-xs text-gray-400">
                                <span :title="t('profile.email')"><Mail :size="15" aria-hidden="true" /></span>
                                <div class="truncate" :title="row.identity.email"><span class="sr-only">{{ t('profile.email') }} · </span><span>{{ row.identity.email }}</span></div>
                            </div>
                            <!-- An automation user has no teams; the row says what the account is instead. -->
                            <div v-if="row.profile.automation" class="user-card-field row-start-3 text-xs text-gray-400" data-testid="automation-user-note">
                                <span :title="t('automation.roleLabel')"><Bot :size="16" aria-hidden="true" /></span>
                                <span><span class="sr-only">{{ t('automation.roleLabel') }} · </span>{{ t('automation.cardNote') }}</span>
                            </div>
                            <div v-else class="user-card-field row-start-3">
                                <span :title="t('settings.panels.assignedTeams')"><UsersRound :size="16" aria-hidden="true" /></span>
                                <MembershipPicker v-model="row.profile.teams" hide-label :options="canonicalTeams" :label="t('settings.panels.assignedTeams')" />
                            </div>
                            <div class="user-card-field user-card-signin text-xs text-gray-400" :title="t('settings.panels.lastLogin')">
                                <Clock3 :size="15" aria-hidden="true" />
                                <span><span class="sr-only">{{ t('settings.panels.lastLogin') }} · </span>
                                    <time v-if="row.identity" :datetime="row.identity.last_login_at">{{ signInTime.format(new Date(row.identity.last_login_at)) }}</time>
                                    <template v-else>{{ t('settings.panels.neverSignedIn') }}</template>
                                </span>
                            </div>
                        </div>
                        <div v-if="accessOverview && row.username && !row.profile.automation" class="user-card-access" data-testid="user-access">
                            <span class="access-badge" :class="`access-${accessOf(row)}`" :title="blockedNote(row) || undefined">
                                <Ban v-if="accessOf(row) === 'blocked'" :size="12" aria-hidden="true" />
                                {{ accessLabel(row) }}
                            </span>
                            <span class="ml-auto flex flex-wrap justify-end gap-2">
                                <button v-if="row.identity && accessOf(row) === 'none'" type="button" class="underline" @click="grantRow(row)">{{ t('access.grant') }}</button>
                                <button v-else-if="row.identity && row.configured && accessOf(row) === 'granted' && accessOverview.mode === 'assigned'" type="button" class="underline"
                                    :disabled="Boolean(accessLock(row))" :title="t(accessLock(row) || 'access.removeAccessHelp')" @click="removeRowAccess(row)">{{ t('access.removeAccess') }}</button>
                                <button v-if="accessOf(row) === 'blocked'" type="button" class="underline" :disabled="accessBusy" @click="unblock(row)">{{ t('access.unblock') }}</button>
                                <button v-else-if="blockingRowId !== row.id" type="button" class="text-red-300 underline" :disabled="accessBusy || Boolean(accessLock(row))"
                                    :title="accessLock(row) ? t(accessLock(row)) : undefined" @click="startBlock(row)">{{ t('access.block') }}</button>
                            </span>
                            <div v-if="blockingRowId === row.id" class="access-block-form">
                                <label :for="`block-reason-${row.id}`" class="text-xs text-gray-400">{{ t('access.blockReason', { username: row.username }) }}</label>
                                <input :id="`block-reason-${row.id}`" v-model="blockReason" maxlength="500" class="rounded border px-2 py-0.5"
                                    @keydown.enter.prevent="confirmBlock(row)" @keydown.escape.prevent="blockingRowId = null" />
                                <span class="flex gap-2">
                                    <button type="button" class="rounded bg-red-800 px-2 py-0.5" :disabled="accessBusy" @click="confirmBlock(row)">{{ t('access.blockConfirm') }}</button>
                                    <button type="button" class="underline" @click="blockingRowId = null">{{ t('common.cancel') }}</button>
                                </span>
                            </div>
                        </div>
                    </fieldset>
                </div>
            </section>
            <button type="button" class="mr-4 rounded border px-3 py-1" @click="addUser">{{ t('settings.panels.addUser') }}</button>
            <button :disabled="savingRoles" class="rounded bg-green-700 px-3 py-1">{{ t('settings.panels.saveChanges') }}</button>
        </form>
        <AccessRecord v-if="usersLoaded" />

        <details class="my-4 rounded-lg border border-gray-700 p-3">
            <summary class="cursor-pointer text-sm">{{ t('settings.panels.uploadRolesFile') }}</summary>
            <div class="my-3">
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
            
        </details>
        <div role="status">
            <div v-if="rolesMessage" class="p-3 bg-green-900/30 border border-green-800 text-green-400 rounded">
                {{ rolesMessage }}
            </div>
            
            <div v-if="rolesError" class="p-3 bg-red-900/30 border border-red-800 text-red-400 rounded">
                {{ rolesError }}
            </div>
        </div>
    </div>

    <!-- Rescore Rules Tab -->
    <div v-if="activeTab === 'rescore' && isAdmin" class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg">
        <h3 class="text-xl font-bold mb-4 text-gray-200">{{ t('settings.panels.rescoreTitle') }}</h3>
        
        <RescoreRuleEditor v-model="rescoreJson" />
        <details class="my-4 rounded-lg border border-gray-700 p-3">
            <summary class="cursor-pointer text-sm">{{ t('settings.panels.rawJsonEditor') }}</summary>
            <textarea v-model="rescoreJson" :aria-label="t('settings.panels.rawJsonEditor')" spellcheck="false"
                class="mt-3 h-56 w-full rounded bg-gray-900 p-3 font-mono text-xs" />
        </details>
        <button @click="saveRescoreRules" :disabled="savingRescore || !rescoreJson" class="rounded bg-green-600 px-4 py-2 text-sm font-semibold text-white disabled:opacity-50">
            {{ t(savingRescore ? 'settings.panels.saving' : 'settings.panels.saveChanges') }}
        </button>
        <details class="my-4 rounded-lg border border-gray-700 p-3">
            <summary class="cursor-pointer text-sm">{{ t('settings.panels.uploadRescoreFile') }}</summary>
            <div class="my-3">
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
            
        </details>
        <div role="status">
            <div v-if="rescoreMessage" class="p-3 bg-green-900/30 border border-green-800 text-green-400 rounded">
                {{ rescoreMessage }}
            </div>
            
            <div v-if="rescoreError" class="p-3 bg-red-900/30 border border-red-800 text-red-400 rounded">
                {{ rescoreError }}
            </div>
        </div>
    </div>


    <!-- Project Archives Tab -->
    <div v-if="activeTab === 'archives' && user?.role === 'REVIEWER'" class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg">
        <h3 class="text-xl font-bold mb-6 text-gray-200">{{ t('settings.panels.archivesTitle') }}</h3>

        <div class="grid gap-6 xl:grid-cols-2">
            <section class="space-y-4 rounded border border-gray-700 bg-gray-900/40 p-4">
                <h4 class="text-xs font-bold uppercase text-gray-500">{{ t('settings.panels.exportHeading') }}</h4>
                <div>
                    <label class="block text-xs font-semibold text-gray-400 mb-2">{{ t('settings.panels.projectName') }}</label>
                    <select
                        v-if="archiveProjectIds.length"
                        v-model="archiveProjectName"
                        data-testid="archive-project"
                        :aria-label="t('settings.panels.projectName')"
                        class="w-full rounded border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-gray-100"
                    >
                        <option value=""></option>
                        <option v-for="id in archiveProjectIds" :key="id" :value="id">{{ projectTextOfId(id) }}</option>
                    </select>
                    <input
                        v-else
                        v-model="archiveProjectName"
                        type="text"
                        data-testid="archive-project"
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
                        :disabled="archiveApplying || archiveApplyBlocked()"
                        class="rounded bg-green-700 px-4 py-2 text-sm font-bold text-white transition-colors hover:bg-green-600 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                        {{ t('settings.panels.createMissing') }}
                    </button>
                    <button
                        v-if="archiveImportTask?.status === 'completed' && archiveImportTask.kind === 'import_preview'"
                        type="button"
                        @click="applyArchive('update')"
                        :disabled="archiveApplying || archiveApplyBlocked()"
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
                            <td class="px-3 py-2 font-semibold">
                                <span v-if="snapshot.project_name" class="inline-flex items-center gap-1.5">
                                    <ProjectTypeIcon :type="projectTypeOfId(snapshot.project_name)" :size="12" class="!p-0.5" />
                                    {{ projectLabelOfId(snapshot.project_name) }}
                                </span>
                                <template v-else>{{ snapshot.filename }}</template>
                            </td>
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

<style scoped>
.directory-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(100%, 24rem), 1fr));
    grid-auto-rows: 1fr;
    gap: .625rem;
}
.sso-badge {
    color: var(--mosa-action);
    background-color: color-mix(in srgb, currentColor 10%, transparent);
    border-color: color-mix(in srgb, currentColor 40%, transparent);
}
.user-card { display: grid; grid-template-columns: auto minmax(0, 1fr); align-content: start; gap: .5rem .75rem; }
.user-card-fields { display: grid; min-width: 0; grid-template-rows: minmax(1.75rem, auto) minmax(1rem, auto) auto 1fr; gap: .375rem; }
.user-card-field { display: grid; grid-template-columns: 1rem minmax(0, 1fr); align-items: center; gap: .5rem; }
.user-card-field > :first-child { color: var(--mosa-muted); }
.user-card-signin { grid-row: 4; align-self: end; padding-top: .25rem; }
.user-card-access { grid-column: 1 / -1; display: flex; flex-wrap: wrap; align-items: center; gap: .5rem; border-top: 1px solid var(--mosa-glass-border); padding-top: .5rem; font-size: .75rem; }
.access-badge { display: inline-flex; align-items: center; gap: .25rem; border: 1px solid currentColor; border-radius: .25rem; padding: 0 .375rem; font-weight: 500; }
.access-granted { color: light-dark(#166534, #86efac); }
.access-none { color: var(--mosa-muted); }
.access-blocked { color: light-dark(#991b1b, #fca5a5); }
.access-block-form { flex-basis: 100%; display: flex; flex-direction: column; gap: .375rem; }
.user-subject-input, .user-subject-display { min-width: 0; flex: 1; font-weight: 600; }
.user-subject-input { width: 100%; padding: .25rem 0; background: transparent; border-bottom: 1px solid var(--mosa-action); }
.user-subject-display { display: flex; align-items: center; gap: .375rem; text-align: start; }
.user-subject-display:hover { color: var(--mosa-action); }
.user-role-controls { border-right: 1px solid var(--mosa-glass-border); padding-right: .5rem; display: flex; flex-direction: column; align-items: start; gap: .25rem; }
.role-analyst { --role-color: light-dark(#235985, #93c5fd); }
.role-reviewer { --role-color: light-dark(#176346, #86dfba); }
.role-admin { --role-color: light-dark(#71389a, #d8b4fe); }
.role-automation { --role-color: light-dark(#8a4b08, #fcd34d); }
.role-icon { position: relative; display: grid; place-items: center; width: 1.8rem; height: 1.8rem; border-radius: .375rem; color: var(--mosa-muted); border: 1px solid transparent; }
.role-icon:hover, .role-icon:focus-visible { outline: 1px solid currentColor; }
.role-icon[aria-pressed="true"] { color: var(--role-color); background: color-mix(in srgb, currentColor 14%, transparent); border-color: currentColor; }
.role-icon:disabled { cursor: default; }
.role-lock { position: absolute; bottom: 0; right: 0; background: var(--mosa-surface); }
.user-filters { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem; }
.user-filters input, .user-filters select {
    min-width: 0;
    max-width: 100%;
    padding: .375rem .625rem;
    font-size: .875rem;
    border: 1px solid var(--mosa-border, #64748b);
    border-radius: .375rem;
    background: var(--mosa-surface);
}
.user-filters input { width: min(100%, 18rem); }
</style>
