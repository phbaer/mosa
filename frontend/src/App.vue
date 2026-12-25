<script setup lang="ts">
import { ref, onMounted, onBeforeUnmount, provide, computed, watch, nextTick } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { projectHeaderState } from './lib/projectHeaderStore'
import { getVersion, getUserInfo, logout, getChangelog } from './lib/api'
import { provideAssessmentIdentity } from './lib/assessmentIdentity'
import { getRuntimeConfig } from './lib/env'
import { buildVersionStore, recordServerIdentity } from './lib/buildVersion'
import { eventStream } from './lib/eventStream'
import {
    ACCESS_LOST_EVENT,
    AUTH_EXPIRED_EVENT,
    consumeAuthReturnPath,
    rememberAuthReturnPath,
    resetAccessLostNotification,
    resetAuthExpiredNotification,
} from './lib/authSession'
import SourceWriteNotice from './components/SourceWriteNotice.vue'
import AboutDialog from './components/AboutDialog.vue'
import {
    loadSeen,
    nextSeen,
    releasesSince,
    saveSeen,
    upgradeSize,
    type Release,
} from './lib/whatsNew'
import ExportIssuesIndicator from './components/ExportIssuesIndicator.vue'
import type { PythonRuntimeStatus } from './types'
import MosaWordmark from './components/MosaWordmark.vue'
import ProjectTypeIcon from './components/ProjectTypeIcon.vue'
import { projectLabelOfId, projectTypeOfId } from './lib/projectNames'
import { ChartNoAxesCombined, ChevronDown, CircleUserRound, FolderKanban, Info, LogOut, Monitor, Moon, Settings2, Sun, Waves, Workflow } from '@lucide/vue'
import { setThemePreference, themePreference, type MosaThemePreference } from './lib/theme'
import { backgroundImageEnabled, setBackgroundImageEnabled } from './lib/backgroundImage'
import { useI18n } from 'vue-i18n'
import AccountAvatar from './components/AccountAvatar.vue'
import LocaleSelector from './components/LocaleSelector.vue'

const version = ref('')
const build = ref('')
const backendRuntime = ref<PythonRuntimeStatus | null>(null)
const emptyUser = () => ({ show_assessment_emails: false, username: '', role: '', sysadmin: false, teams: [] as string[], backlog_teams: null as string[] | null, picture_png: null as string | null })
const user = ref(emptyUser())
provideAssessmentIdentity(computed(() => user.value.show_assessment_emails ? user.value.username : ''))
const realRole = ref('')
const isAnalystView = ref(false)
const bootStatus = ref<'loading' | 'ready' | 'unavailable'>('loading')
const bootError = ref('')
const router = useRouter()
const route = useRoute()
const { t } = useI18n()
const appMenuOpen = ref(false)
const appMenuRoot = ref<HTMLElement | null>(null)
const appMenuButton = ref<HTMLButtonElement | null>(null)
const appMenuPanel = ref<HTMLElement | null>(null)
const menuPosition = ref({ top: 0, right: 12, height: 0, width: 288, triggerWidth: 0 })
const aboutInitialTab = ref<'about' | 'whats-new'>('about')
const themeOptions: { value: MosaThemePreference; labelKey: string; icon: typeof Monitor }[] = [
    { value: 'system', labelKey: 'appearance.system', icon: Monitor },
    { value: 'light', labelKey: 'appearance.light', icon: Sun },
    { value: 'dark', labelKey: 'appearance.dark', icon: Moon },
]

const projectAuthor = ref('')
const projectEmail = ref('')
const projectUrls = ref({ homepage: '', main: '', github: '', mastodon: '' })

const contextPathRaw = getRuntimeConfig('MOSA_CONTEXT_PATH', '')
const contextPath = contextPathRaw ? (contextPathRaw.startsWith('/') ? contextPathRaw.replace(/\/$/, '') : '/' + contextPathRaw.replace(/\/$/, '')) : ''
const apiBase = `${contextPath || ''}/api`
const sbomUrl = ref(`${apiBase}/sbom`)
const metadataUrl = `${apiBase}/metadata`

// "What's new": shown once after an upgrade (prominent for a new major
// version, compact otherwise) and on request from the account menu.
const releases = ref<Release[] | null>(null)
const whatsNew = ref<{
    mode: 'major' | 'compact' | 'browse'
    shown: Release[]
    previousVersion: string | null
    automatic: boolean
} | null>(null)
const aboutOpen = ref(false)

const effectiveRole = computed(() =>
    isAnalystView.value ? 'ANALYST' : realRole.value
)

provide('user', computed(() => ({
    ...user.value,
    role: effectiveRole.value
})))
provide('realRole', effectiveRole)

const isAuthFailure = (error: any) => {
    const status = error?.response?.status
    return status === 401
}

const describeBootstrapError = (error: any) => {
    const status = error?.response?.status
    if (status) {
        return `Backend replied with HTTP ${status}. It may still be initialising.`
    }
    if (error?.message) {
        return error.message
    }
    return 'The backend is not reachable yet.'
}

const loadVersionInfo = async () => {
    const v = await getVersion()
    version.value = v.version
    build.value = v.build
    backendRuntime.value = v.runtime || null

    // Baseline for staleness detection: whatever the server reports now is, by
    // definition, the build this tab just loaded.
    recordServerIdentity(v)
}

const loadReleases = async (): Promise<Release[]> => {
    if (releases.value === null) {
        const res = await getChangelog()
        releases.value = Array.isArray(res.releases) ? res.releases : []
    }
    return releases.value
}

// After an upgrade: the releases the user has not seen, sized by the upgrade.
// A first visit only remembers the version; an upgrade without anything for
// users is remembered silently.
const checkWhatsNew = async () => {
    const username = user.value.username
    const current = version.value
    if (!username || !current || current === '0.0.0') return
    const seen = loadSeen(username)
    const size = upgradeSize(seen, current)
    if (size === 'none') return
    if (size === 'first') {
        saveSeen(username, nextSeen(seen, current))
        return
    }
    try {
        const shown = releasesSince(await loadReleases(), seen?.version ?? null, current)
        if (shown.length === 0) {
            saveSeen(username, nextSeen(seen, current))
            return
        }
        whatsNew.value = {
            mode: size === 'major' ? 'major' : 'compact',
            shown,
            previousVersion: seen?.version ?? null,
            automatic: true,
        }
        aboutInitialTab.value = 'whats-new'
        aboutOpen.value = true
    } catch (e) {
        console.error('Failed to fetch the release notes', e)
    }
}

const closeWhatsNew = () => {
    if (whatsNew.value?.automatic && user.value.username) {
        saveSeen(user.value.username, nextSeen(loadSeen(user.value.username), version.value))
    }
    whatsNew.value = null
}

const closeAbout = () => {
    if (whatsNew.value?.automatic) closeWhatsNew()
    aboutOpen.value = false
}

const loadProjectMetadata = async () => {
    try {
        const metaRes = await fetch(metadataUrl, { credentials: 'include' })
        if (metaRes.ok) {
            const meta = await metaRes.json()
            if (Array.isArray(meta.authors) && meta.authors.length > 0) {
                const author = meta.authors[0]
                const nameMatch = author.match(/^([^<]+)/)
                const emailMatch = author.match(/<([^>]+)>/)
                projectAuthor.value = (nameMatch && nameMatch[1].trim()) || author
                projectEmail.value = (emailMatch && emailMatch[1]) || ''
            }
            if (meta.urls) {
                projectUrls.value = {
                    homepage: meta.urls.Homepage || projectUrls.value.homepage,
                    main: meta.urls['Main repo'] || projectUrls.value.main,
                    github: meta.urls.GitHub || projectUrls.value.github,
                    mastodon: meta.urls.Mastodon || projectUrls.value.mastodon,
                }
            }
        }
    } catch (e) {
        console.error('Failed to fetch metadata', e)
    }
}

// Pages without the application frame: sign-in, and the page for users
// without access (ADR 0042).
const bareRoutes = ['/login', '/pending']
const isBareRoute = computed(() => bareRoutes.includes(route.path))

const loadCurrentUser = async () => {
    try {
        const u = await getUserInfo()
        if (u.access && u.access !== 'granted') {
            // Signed in, but nothing of mosa may load: only the pending page.
            user.value = emptyUser()
            realRole.value = ''
            if (route.path !== '/pending') await router.replace('/pending')
            return
        }
        user.value = { 
            username: u.username,
            show_assessment_emails: u.show_assessment_emails === true,
            role: u.role || 'ANALYST',
            sysadmin: u.sysadmin === true,
            teams: u.teams || [],
            backlog_teams: u.backlog_teams ?? null,
            picture_png: u.picture_png ?? null,
        }
        realRole.value = u.role || 'ANALYST'
        resetAuthExpiredNotification()
        resetAccessLostNotification()
    } catch (e) {
        if (isAuthFailure(e)) {
            user.value = emptyUser()
            realRole.value = ''
            if (route.path !== '/login') {
                await router.replace('/login')
            }
            return
        }
        throw e
    }
}

provide('reloadCurrentUser', loadCurrentUser)

const bootstrapApp = async () => {
    bootStatus.value = 'loading'
    bootError.value = ''

    try {
        // The user first: what mosa says about itself (version, build, its
        // authors and links, the release notes) is for signed-in users only,
        // so nothing of it is asked for on the sign-in page.
        await loadCurrentUser()
        if (user.value.username) {
            await loadVersionInfo()
            await loadProjectMetadata()
            await checkWhatsNew()
        }

        const returnPath = consumeAuthReturnPath()
        if (route.path === '/' && returnPath) {
            await router.replace(returnPath)
        }

        if (!returnPath && route.meta.role && route.meta.role !== realRole.value) {
            await router.replace('/')
        }

        bootStatus.value = 'ready'
        // One live-update stream per browser, shared by its tabs.
        if (user.value.username) eventStream.start()
    } catch (e) {
        console.error('Failed to initialise mosa', e)
        bootError.value = describeBootstrapError(e)
        bootStatus.value = 'unavailable'
    }
}

const handleAccessLost = () => {
    eventStream.stop('auth')
    user.value = emptyUser()
    realRole.value = ''
    if (route.path !== '/pending') void router.replace('/pending')
}

const handleAuthExpired = () => {
    eventStream.stop('auth')
    user.value = emptyUser()
    realRole.value = ''
    rememberAuthReturnPath(route.fullPath)
    if (route.path !== '/login') {
        void router.replace({ path: '/login', query: { expired: '1' } })
    }
}

const handleMenuDismiss = (event: Event) => {
    if (event instanceof KeyboardEvent && event.key === 'Escape') {
        appMenuOpen.value = false
        void nextTick(() => appMenuButton.value?.focus())
    } else if (event instanceof PointerEvent
        && !appMenuRoot.value?.contains(event.target as Node)
        && !appMenuPanel.value?.contains(event.target as Node)) {
        appMenuOpen.value = false
    }
}

const updateMenuPosition = () => {
    if (!appMenuOpen.value || !appMenuButton.value) return
    const rect = appMenuButton.value.getBoundingClientRect()
    const width = Math.min(288, window.innerWidth - 24)
    menuPosition.value = {
        top: Math.round(rect.bottom),
        right: Math.max(12, Math.round(window.innerWidth - rect.right)),
        height: appMenuPanel.value?.offsetHeight ?? 0,
        width,
        triggerWidth: rect.width,
    }
}

const toggleAppMenu = async () => {
    appMenuOpen.value = !appMenuOpen.value
    if (appMenuOpen.value) {
        await nextTick()
        updateMenuPosition()
    }
}

// The product this tab shows; the browser's leader keeps it watched by the
// server's sync (ADR 0004 step 4a).
watch(
    () => (route.path?.startsWith('/project/') ? String(route.params?.name || '') : ''),
    name => eventStream.setInterest(name ? [name] : []),
    { immediate: true },
)

onMounted(() => {
    window.addEventListener(AUTH_EXPIRED_EVENT, handleAuthExpired)
    window.addEventListener(ACCESS_LOST_EVENT, handleAccessLost)
    document.addEventListener('pointerdown', handleMenuDismiss)
    document.addEventListener('keydown', handleMenuDismiss)
    window.addEventListener('resize', updateMenuPosition)
    document.addEventListener('scroll', updateMenuPosition, true)
    void bootstrapApp()
})

onBeforeUnmount(() => {
    window.removeEventListener(AUTH_EXPIRED_EVENT, handleAuthExpired)
    window.removeEventListener(ACCESS_LOST_EVENT, handleAccessLost)
    document.removeEventListener('pointerdown', handleMenuDismiss)
    document.removeEventListener('keydown', handleMenuDismiss)
    window.removeEventListener('resize', updateMenuPosition)
    document.removeEventListener('scroll', updateMenuPosition, true)
    eventStream.stop('manual')
})

// Tell the other tabs first, so they stop their stream and go to sign-in.
const handleLogout = () => {
    eventStream.stop('logout')
    logout()
}

const toggleView = () => {
    isAnalystView.value = !isAnalystView.value
}

const goTo = (path: string) => {
    appMenuOpen.value = false
    router.push(path)
}

const openAbout = async () => {
    appMenuOpen.value = false
    aboutInitialTab.value = 'about'
    if (!whatsNew.value?.automatic) whatsNew.value = null
    aboutOpen.value = true
    try {
        await loadReleases()
    } catch (e) {
        console.error('Failed to fetch the release notes', e)
    }
}

const goToAllProjects = () => {
    projectHeaderState.currentProjectName.value = null
    projectHeaderState.lastProjectName.value = null
    projectHeaderState.lastProjectPath.value = null
    projectHeaderState.isAllProjects.value = true
    router.push('/')
}

const projectListPath = (name: string) => `/project/${encodeURIComponent(name)}`

const goToProjectHome = () => {
    const name = currentProjectName.value?.trim()
    if (!name) return
    projectHeaderState.viewMode.value = 'analysis'
    router.push(projectListPath(name))
}

const firstQueryValue = (value: unknown) => Array.isArray(value) ? value[0] : value

const statisticsProjectName = computed(() => {
    if (route.path !== '/statistics') return ''
    return String(firstQueryValue(route.query?.name) || '').trim()
})

const returnProjectName = computed(() =>
    statisticsProjectName.value || projectHeaderState.lastProjectName.value || ''
)

const returnProjectPath = computed(() => {
    const name = returnProjectName.value
    if (!name) return ''
    if (
        projectHeaderState.lastProjectName.value === name
        && projectHeaderState.lastProjectPath.value
    ) {
        return projectHeaderState.lastProjectPath.value
    }
    return projectListPath(name)
})

const showVulnListReturn = computed(() =>
    (route.path === '/statistics')
    && !!returnProjectPath.value
)

const goToVulnList = () => {
    if (!returnProjectPath.value) return
    projectHeaderState.viewMode.value = 'analysis'
    router.push(returnProjectPath.value)
}

const toggleProjectView = () => {
    if (!projectHeaderState.isAllProjects.value) {
        projectHeaderState.viewMode.value = projectHeaderState.viewMode.value === 'analysis' ? 'statistics' : 'analysis'
    }
}

const headerButtonBase = 'mosa-header-button'
const headerButtonDefault = 'mosa-header-button-default'
const headerButtonActive = 'mosa-header-button-active'
const headerButtonContext = 'mosa-header-button-context'

// The ID of the project on screen. The header shows its label and type.
const currentProjectName = computed(() => projectHeaderState.currentProjectName.value)
const isAllProjects = computed(() => projectHeaderState.isAllProjects.value)
const showProjectHeaderButtons = computed(
    () => {
        const name = currentProjectName.value
        return !!name && name.trim().length > 0 && !isAllProjects.value
    }
)

watch(() => route.path, (path) => {
    if (!path.startsWith('/project/')) {
        projectHeaderState.currentProjectName.value = null
        projectHeaderState.isAllProjects.value = true
        if (path === '/') {
            projectHeaderState.lastProjectName.value = null
            projectHeaderState.lastProjectPath.value = null
        }
    }
}, { immediate: true })

const updateAvailable = buildVersionStore.updateAvailable

const backendRuntimeLabel = computed(() => {
    const runtime = backendRuntime.value
    if (!runtime) return ''
    const python = `${runtime.implementation} ${runtime.version}`
    if (runtime.free_threading_active) {
        return `Backend ${python} · Free-threaded · GIL off`
    }
    if (runtime.gil_enabled === true) {
        return `Backend ${python} · GIL enabled`
    }
    return `Backend ${python} · GIL state unknown`
})

const reloadForUpdate = () => {
    window.location.reload()
}
</script>

<template>
  <div class="mosa-app-shell h-screen w-full overflow-hidden flex flex-col text-white">
    <div
        v-if="updateAvailable"
        class="flex shrink-0 flex-wrap items-center justify-center gap-x-3 gap-y-1 border-b border-amber-500/40 bg-amber-500/15 px-4 py-2 text-sm text-amber-100"
        role="status"
        data-testid="app-update-banner"
    >
        <span>A newer version of mosa has been deployed. This tab is out of date and has stopped updating.</span>
        <button
            type="button"
            class="rounded border border-amber-400/60 bg-amber-400/20 px-3 py-1 font-medium text-amber-50 hover:bg-amber-400/30"
            data-testid="app-update-reload"
            @click="reloadForUpdate"
        >
            Reload
        </button>
    </div>
    <template v-if="!isBareRoute">
        <div
            v-if="bootStatus !== 'ready'"
            class="min-h-0 flex-1 flex items-center justify-center px-6"
            data-testid="app-bootstrap-state"
        >
            <div class="w-full max-w-md text-center">
                <div class="mx-auto mb-6 flex h-14 w-14 items-center justify-center rounded-full border border-blue-400/30 bg-blue-500/10">
                    <div
                        v-if="bootStatus === 'loading'"
                        class="h-7 w-7 animate-spin rounded-full border-2 border-blue-200/30 border-t-blue-300"
                    ></div>
                    <span v-else class="text-xl font-black text-amber-300">!</span>
                </div>
                <h1 class="text-2xl font-black uppercase tracking-[0.18em] text-white">
                    {{ bootStatus === 'loading' ? 'mosa is starting' : 'mosa is still starting' }}
                </h1>
                <p class="mt-4 text-sm leading-6 text-slate-300">
                    {{ bootStatus === 'loading'
                        ? 'Connecting to the backend and loading application metadata.'
                        : 'The backend is not ready yet. You can retry while the container finishes initialisation.' }}
                </p>
                <p
                    v-if="bootError"
                    class="mt-4 rounded border border-amber-400/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-100"
                    data-testid="app-bootstrap-error"
                >
                    {{ bootError }}
                </p>
                <button
                    v-if="bootStatus === 'unavailable'"
                    type="button"
                    @click="bootstrapApp"
                    class="mt-6 inline-flex h-9 items-center rounded border border-blue-300/30 bg-blue-500/15 px-4 text-xs font-bold uppercase tracking-widest text-blue-100 transition-colors hover:bg-blue-500/25"
                >
                    {{ t('common.retry') }}
                </button>
            </div>
        </div>
        <template v-else>
        <header data-app-header class="relative z-[100] shrink-0 border-b border-gray-700/70 bg-gray-800/75 backdrop-blur-2xl">
            <!-- One row at every width: on a phone the navigation buttons show
                 their icons only and the project name truncates. -->
            <div class="w-full p-2 sm:p-3 flex items-center justify-between gap-2 sm:gap-3">
                <div class="flex min-w-0 flex-1 items-center gap-2 sm:gap-3">
                    <router-link
                        to="/"
                        class="inline-flex shrink-0 items-center rounded focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-blue-400"
                        data-testid="brand"
                    >
                        <MosaWordmark class="text-[22px] sm:text-[27px] text-[color:var(--mosa-text)]" />
                    </router-link>

                    <template v-if="showProjectHeaderButtons">
                        <router-link
                            to="/"
                            @click.prevent="goToAllProjects"
                            :class="[headerButtonBase, headerButtonDefault, 'shrink-0']"
                            :aria-label="t('nav.allProjects')"
                            :title="t('nav.allProjects')"
                        >
                            <FolderKanban :size="14" aria-hidden="true" />
                            <span class="hidden sm:inline">{{ t('nav.allProjects') }}</span>
                        </router-link>
                        <button type="button" @click="goToProjectHome" :class="[headerButtonBase, headerButtonActive, 'min-w-0']" :title="projectLabelOfId(currentProjectName ?? '')" data-testid="header-project">
                            <span data-testid="header-project-label" class="min-w-0 truncate">{{ projectLabelOfId(currentProjectName ?? '') }}</span>
                            <ProjectTypeIcon :type="projectTypeOfId(currentProjectName ?? '')" :size="12" class="order-first !p-0.5" />
                        </button>
                    </template>
                    <template v-else>
                        <router-link
                            to="/"
                            @click.prevent="goToAllProjects"
                            :class="[headerButtonBase, route.path === '/' ? headerButtonActive : headerButtonDefault, 'shrink-0']"
                            :aria-label="t('nav.allProjects')"
                            :title="t('nav.allProjects')"
                        >
                            <FolderKanban :size="14" aria-hidden="true" />
                            <span class="hidden sm:inline">{{ t('nav.allProjects') }}</span>
                        </router-link>
                    </template>

                    <button
                        v-if="showVulnListReturn"
                        type="button"
                        @click="goToVulnList"
                        :class="[headerButtonBase, headerButtonContext, 'shrink-0']"
                        :aria-label="t('nav.findings')"
                        :title="t('nav.findings')"
                    >
                        <Waves :size="14" aria-hidden="true" />
                        <span class="hidden sm:inline">{{ t('nav.findings') }}</span>
                    </button>
                    <ExportIssuesIndicator v-if="realRole === 'REVIEWER'" @open="router.push({ path: '/settings', query: { tab: 'export' } })" />

                </div>
                <div ref="appMenuRoot" class="relative flex shrink-0 items-center">
                    <button
                        ref="appMenuButton"
                        type="button"
                        :class="[headerButtonBase, appMenuOpen ? headerButtonActive : headerButtonDefault, 'focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--mosa-action)]']"
                        :aria-expanded="appMenuOpen"
                        aria-haspopup="dialog"
                        :data-connected-dropdown-trigger="appMenuOpen ? 'below' : undefined"
                        :aria-label="t('nav.openMenu')"
                        data-testid="app-menu-toggle"
                        @click="toggleAppMenu"
                    >
                        <AccountAvatar :subject="user.username" :picture="user.picture_png" class="size-6 text-xs" />
                        <span class="hidden max-w-36 truncate sm:inline">{{ user.username || 'Account' }}</span>
                        <ChevronDown :size="14" class="hidden text-gray-400 transition-transform sm:block" :class="appMenuOpen && 'rotate-180'" aria-hidden="true" />
                    </button>
                    <Teleport to="body">
                    <div
                        v-if="appMenuOpen"
                        class="app-menu-shadow pointer-events-none fixed w-72 max-w-[calc(100vw-1.5rem)] rounded-2xl"
                        :style="{ top: `${menuPosition.top}px`, right: `${menuPosition.right}px`, height: `${menuPosition.height || 384}px`, zIndex: 35 }"
                        aria-hidden="true"
                    ></div>
                    <div
                        v-if="appMenuOpen"
                        ref="appMenuPanel"
                        class="mosa-dropdown-surface fixed z-[110] w-72 max-w-[calc(100vw-1.5rem)] overflow-hidden rounded-2xl border border-gray-600/50 bg-gray-900 p-2 text-gray-200"
                        :data-connected-dropdown-extend="menuPosition.width > menuPosition.triggerWidth + 1 ? 'left' : undefined"
                        :style="{
                            top: `${menuPosition.top}px`,
                            right: `${menuPosition.right}px`,
                            width: `${menuPosition.width}px`,
                            '--mosa-dropdown-trigger-width': `${menuPosition.triggerWidth}px`,
                        }"
                        role="dialog"
                        :aria-label="t('nav.menuLabel')"
                        data-connected-dropdown-panel="below"
                        data-testid="app-menu"
                    >
                        <div class="border-b border-gray-700/70 px-3 py-3">
                            <div class="flex items-center gap-3">
                                <AccountAvatar :subject="user.username" :picture="user.picture_png" class="size-10" />
                                <div class="min-w-0">
                                    <div class="truncate text-sm font-bold text-[var(--mosa-strong-text)]">{{ user.username || t('nav.signedOut') }}</div>
                                    <div class="mt-0.5 text-xs text-gray-400">{{ isAnalystView ? t('nav.analystView') : t(user.role === 'REVIEWER' ? 'nav.reviewerRole' : 'nav.analystRole') }}<span v-if="user.sysadmin"> · {{ t('settings.panels.sysadmin') }}</span></div>
                                </div>
                            </div>
                            <div v-if="realRole === 'REVIEWER'" class="mt-3 flex items-center justify-between rounded-xl px-3 py-2">
                                <span class="text-xs font-semibold text-gray-300">{{ isAnalystView ? t('nav.returnReviewer') : t('nav.switchAnalyst') }}</span>
                                <button
                                    type="button"
                                    role="switch"
                                    :aria-checked="isAnalystView"
                                    :aria-label="isAnalystView ? t('nav.returnReviewer') : t('nav.switchAnalyst')"
                                    data-testid="user-view-switch"
                                    class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--mosa-action)]"
                                    :class="isAnalystView ? 'bg-blue-600' : 'bg-purple-600'"
                                    @click="toggleView"
                                >
                                    <span class="inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform" :class="isAnalystView ? 'translate-x-6' : 'translate-x-1'"></span>
                                </button>
                            </div>
                        </div>
                        <div class="space-y-1 py-2">
                            <div class="px-3 pb-1 pt-1 text-micro font-extrabold uppercase tracking-widest text-gray-500">{{ t('appearance.title') }}</div>
                            <div class="grid grid-cols-3 gap-1 rounded-xl p-1" role="group" :aria-label="t('appearance.colourTheme')">
                                <button
                                    v-for="option in themeOptions"
                                    :key="option.value"
                                    type="button"
                                    :aria-pressed="themePreference === option.value"
                                    :data-testid="`theme-${option.value}`"
                                    class="flex flex-col items-center gap-1 rounded-lg px-2 py-2 text-micro font-bold transition-colors"
                                    :class="themePreference === option.value ? 'text-[var(--mosa-strong-text)] shadow-sm' : 'text-gray-400 hover:bg-gray-700/60 hover:text-gray-100'"
                                    :style="themePreference === option.value ? { backgroundColor: 'color-mix(in srgb, var(--mosa-action) 22%, transparent)' } : undefined"
                                    @click="setThemePreference(option.value)"
                                >
                                    <component :is="option.icon" :size="15" aria-hidden="true" />{{ t(option.labelKey) }}
                                </button>
                            </div>
                            <div class="mt-2 flex items-center justify-between rounded-xl px-3 py-2">
                                <span class="text-xs font-semibold text-gray-300">{{ t('appearance.backgroundImage') }}</span>
                                <button
                                    type="button"
                                    role="switch"
                                    :aria-checked="backgroundImageEnabled"
                                    :aria-label="t('appearance.backgroundImage')"
                                    data-testid="background-image-switch"
                                    class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--mosa-action)]"
                                    :class="backgroundImageEnabled ? 'bg-[var(--mosa-action)]' : 'bg-gray-600'"
                                    @click="setBackgroundImageEnabled(!backgroundImageEnabled)"
                                >
                                    <span class="inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform" :class="backgroundImageEnabled ? 'translate-x-6' : 'translate-x-1'"></span>
                                </button>
                            </div>
                            <LocaleSelector class="mx-2 my-2 flex justify-between" />
                            <button type="button" class="menu-item" data-testid="menu-statistics" @click="goTo('/statistics')"><ChartNoAxesCombined :size="16" aria-hidden="true" />{{ t('nav.statistics') }}</button>
                            <button v-if="showProjectHeaderButtons" type="button" class="menu-item" data-testid="menu-project-statistics" @click="appMenuOpen = false; toggleProjectView()"><ChartNoAxesCombined v-if="projectHeaderState.viewMode.value === 'analysis'" :size="16" aria-hidden="true" /><Waves v-else :size="16" aria-hidden="true" />{{ projectHeaderState.viewMode.value === 'analysis' ? t('nav.projectStatistics') : t('nav.findings') }}</button>
                            <button v-if="showProjectHeaderButtons && projectHeaderState.isReviewer.value" type="button" class="menu-item text-amber-300" :title="t('nav.bulkChangesTitle')" data-testid="menu-bulk-changes" @click="appMenuOpen = false; projectHeaderState.bulkWorkflowHandler.value?.()"><Workflow :size="16" aria-hidden="true" />{{ t('nav.bulkChanges') }}</button>
                            <button type="button" class="menu-item" data-testid="menu-profile" @click="goTo('/profile')"><CircleUserRound :size="16" aria-hidden="true" />{{ t('profile.title') }}</button>
                            <button type="button" class="menu-item" data-testid="menu-settings" @click="goTo('/settings')"><Settings2 :size="16" aria-hidden="true" />{{ t('nav.settings') }}</button>
                            <div class="my-2 border-t border-gray-700/70"></div>
                            <button type="button" class="menu-item" data-testid="menu-about" @click="openAbout()"><Info :size="16" aria-hidden="true" />{{ t('nav.about') }}</button>
                        </div>
                        <button type="button" class="menu-item w-full border-t border-gray-700/70 text-gray-300" data-testid="menu-logout" @click="appMenuOpen = false; handleLogout()"><LogOut :size="16" aria-hidden="true" />{{ t('nav.signOut') }}</button>
                    </div>
                    </Teleport>
                </div>
            </div>
        </header>
        <SourceWriteNotice v-if="user.username" />
        <main
            :class="[
                'min-h-0 w-full flex-1 px-6 pt-4 sm:px-8 sm:pt-6',
                route.path.startsWith('/project/')
                    ? 'overflow-visible pb-0'
                    : 'overflow-y-auto overscroll-contain pb-8'
            ]"
        >
            <router-view v-slot="{ Component, route }">
                <keep-alive>
                    <component
                        :is="Component"
                        :key="route.path"
                        v-if="route.path.startsWith('/project/')"
                    />
                </keep-alive>
                <component
                    :is="Component"
                    :key="route.fullPath"
                    v-if="!route.path.startsWith('/project/')"
                />
            </router-view>
        </main>
        <AboutDialog
            v-if="aboutOpen"
            :version="version"
            :build="build"
            :backend-runtime="realRole === 'REVIEWER' ? backendRuntimeLabel : ''"
            :initial-tab="aboutInitialTab"
            :current-version="version"
            :releases="releases ?? []"
            :whats-new-mode="whatsNew?.mode ?? 'browse'"
            :whats-new-shown="whatsNew?.shown ?? []"
            :whats-new-previous-version="whatsNew?.previousVersion ?? null"
            :author="projectAuthor"
            :email="projectEmail"
            :homepage="projectUrls.homepage"
            :main-repository="projectUrls.main"
            :github="projectUrls.github"
            :sbom-base-url="sbomUrl"
            @close="closeAbout"
        />
        </template>
    </template>
    <router-view v-else></router-view>
  </div>
</template>

<style scoped>
.menu-item {
    display: flex;
    width: 100%;
    align-items: center;
    gap: 0.75rem;
    border-radius: 0.75rem;
    padding: 0.625rem 0.75rem;
    color: var(--mosa-text);
    font-size: var(--text-card-meta);
    font-weight: 700;
    text-align: left;
    transition: background-color 150ms ease, color 150ms ease;
}

.menu-item:hover {
    background: color-mix(in srgb, var(--mosa-action) 12%, transparent);
}

.menu-item:focus-visible {
    outline: 2px solid var(--mosa-action);
    outline-offset: 1px;
}

.app-menu-shadow {
    box-shadow: 0 8px 18px rgb(12 18 20 / 18%);
}
</style>
