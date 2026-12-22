<script setup lang="ts">
// The uploaded SBOMs of one direct project (ADR 0038): the uploads of the
// selected version with their roots, conflicts and skipped entries, and the
// list of versions. Findings, the dependency tree and what the vulnerability
// check covered are on the general project pages, as for every project.
import { computed, inject, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute } from 'vue-router'
import DirectProjectLoadNotice from '../components/DirectProjectLoadNotice.vue'
import DirectProjectRootEditor from '../components/DirectProjectRootEditor.vue'
import DirectProjectUploadForm from '../components/DirectProjectUploadForm.vue'
import { apiErrorDetail } from '../lib/apiError'
import { formatTimestamp } from '../lib/formatTimestamp'
import { directProjectFullName, projectPagePath } from '../lib/projectNames'
import { useLatestLoad } from '../lib/useLatestLoad'
import {
    deleteDirectProjectSource,
    deleteDirectProjectVersion,
    getDirectProjectAssembly,
    getDirectProjectSources,
    getDirectProjectVersions,
    getNamedCycloneDxDownloadUrl,
    type DirectProjectAssembly,
    type DirectProjectComponent,
    type DirectProjectSource,
    type DirectProjectVersion,
} from '../lib/api'

const { t, locale } = useI18n()
const route = useRoute()
const user = inject<any>('user', { role: 'ANALYST' })
// The app mounts a new page for every address, so the name never changes here.
// It is the local name: the direct project API takes it as it is.
const name = String(route.params.name ?? '')
// The general pages and the export are addressed by the full name.
const fullName = directProjectFullName(name)
const findingsPath = projectPagePath(fullName)
const sbomTreePath = (version: string) => `${findingsPath}/sbom?version=${encodeURIComponent(version)}`
const inventoryUrl = (version: string) => getNamedCycloneDxDownloadUrl(fullName, version, 'inventory')

// Sysadmins and reviewers manage uploads and roots (the server checks the same rule).
const canManage = computed(() => {
    const current = user?.value ?? user
    return current?.sysadmin === true || String(current?.role ?? '').toUpperCase() === 'REVIEWER'
})

// Conflicts and skipped entries listed at most; a version rarely has more.
const MAX_ISSUES = 200

const versions = ref<DirectProjectVersion[]>([])
// False until the first answer; a later refresh keeps the page on screen.
const versionsLoaded = ref(false)
const error = ref('')
const notFound = ref(false)

// The data of the selected version. Each part is requested on its own and
// shown as soon as it answers.
const selected = ref<string | null>(null)
const sources = useLatestLoad<DirectProjectSource[]>()
const assembly = useLatestLoad<DirectProjectAssembly>()
const versionData = [sources, assembly]

const message = ref('')
const actionError = ref('')
// The upload whose created root is being edited (ADR 0038, decision 14).
const editingUploadKey = ref<string | null>(null)

const formatTime = (value: string) => formatTimestamp(value, locale.value)

const components = computed<DirectProjectComponent[]>(() => assembly.value?.bom.components ?? [])
const createdRoots = computed(() => (assembly.value?.roots ?? []).filter((root) => root.created))
const createdRootOf = (uploadKey: string) => createdRoots.value.find((root) => root.uploadKey === uploadKey) ?? null
const editingRoot = computed(() => (editingUploadKey.value ? createdRootOf(editingUploadKey.value) : null))
// The label the uploader gave an upload. Messages name an upload by it; the
// server names uploads by key, also in conflicts and skipped entries.
const sourceLabel = (uploadKey: string) => sources.value?.find((entry) => entry.key === uploadKey)?.source ?? uploadKey
async function loadVersions() {
    error.value = ''
    notFound.value = false
    try {
        versions.value = await getDirectProjectVersions(name)
    } catch (e: any) {
        if (e?.response?.status === 404) notFound.value = true
        else error.value = t('directProjects.fetchFailed')
    } finally {
        versionsLoaded.value = true
    }
}

/** Requests the data of the selected version. What is on screen stays until the answers arrive. */
function loadVersionData() {
    const version = selected.value
    if (!version) return
    void sources.load(() => getDirectProjectSources(name, version))
    void assembly.load(() => getDirectProjectAssembly(name, version))
}

// Another version: nothing of the old one may stay on screen, and its
// answers that are still on the way are dropped.
watch(selected, () => {
    for (const part of versionData) part.clear()
    editingUploadKey.value = null
    loadVersionData()
})

/**
 * After a change on the server: reads the versions again and shows
 * `preferred`, or the first version when that one is gone. The version data
 * is requested once: by the watcher when the selection changes, here when
 * it stays.
 */
async function refresh(preferred: string | null = selected.value) {
    await loadVersions()
    const next = versions.value.some((entry) => entry.version === preferred)
        ? preferred
        : versions.value[0]?.version ?? null
    if (next === selected.value) loadVersionData()
    else selected.value = next
}

async function onUploaded(upload: { version: string; source: string }) {
    actionError.value = ''
    message.value = t('directProjects.uploaded', upload)
    await refresh(upload.version)
}

async function removeSource(entry: DirectProjectSource) {
    if (!selected.value || !window.confirm(t('directProjects.confirmRemoveSource', { source: entry.source }))) return
    actionError.value = ''
    try {
        await deleteDirectProjectSource(name, selected.value, entry.key)
        await refresh()
    } catch (e) {
        actionError.value = apiErrorDetail(e, t('directProjects.removeFailed'))
    }
}

async function removeVersion(version: string) {
    if (!window.confirm(t('directProjects.confirmRemoveVersion', { version }))) return
    actionError.value = ''
    try {
        await deleteDirectProjectVersion(name, version)
        // Removing another version changes only the list; the data on screen is still right.
        if (version === selected.value) await refresh()
        else await loadVersions()
    } catch (e) {
        actionError.value = apiErrorDetail(e, t('directProjects.removeFailed'))
    }
}

function startEdit(uploadKey: string) {
    message.value = ''
    editingUploadKey.value = uploadKey
}

/** The editor saved or reset its root: say so, close it and show the new assembly. */
function onRootChanged(messageKey: 'directProjects.rootSaved' | 'directProjects.rootReset') {
    if (editingUploadKey.value) message.value = t(messageKey, { source: sourceLabel(editingUploadKey.value) })
    editingUploadKey.value = null
    loadVersionData()
}

onMounted(() => refresh())
</script>

<template>
    <div class="mx-auto w-full max-w-5xl space-y-4 pb-8" data-testid="direct-project-page">
        <router-link to="/" class="text-xs font-semibold uppercase tracking-wider text-cyan-300 hover:text-cyan-200">
            {{ t('directProjects.backDashboard') }}
        </router-link>

        <header class="flex flex-wrap items-end justify-between gap-3">
            <div class="min-w-0 space-y-1">
                <h1 class="break-all text-2xl font-bold">{{ name }}</h1>
                <span class="inline-block rounded bg-cyan-900/40 px-1.5 py-0.5 text-[10px] uppercase tracking-wider text-cyan-200"
                    data-testid="direct-origin">
                    {{ t('directProjects.originBadge') }}
                </span>
            </div>
            <div v-if="versions.length > 0" class="flex flex-wrap items-center gap-3">
                <label class="flex items-center gap-2 text-xs text-gray-400">
                    {{ t('directProjects.selectVersion') }}
                    <select v-model="selected" data-testid="direct-version-select"
                        class="h-9 rounded-lg border border-gray-600/60 bg-slate-900/60 px-2 font-mono text-sm text-gray-100">
                        <option v-for="entry in versions" :key="entry.version" :value="entry.version">{{ entry.version }}</option>
                    </select>
                </label>
                <a v-if="selected" :href="inventoryUrl(selected)" data-testid="direct-inventory"
                    class="text-xs font-semibold uppercase tracking-wider text-cyan-300 hover:text-cyan-200">
                    {{ t('directProjects.inventory') }}
                </a>
                <router-link v-if="selected" :to="sbomTreePath(selected)" data-testid="direct-open-sbom-tree"
                    class="text-xs font-semibold uppercase tracking-wider text-cyan-300 hover:text-cyan-200">
                    {{ t('directProjects.openSbomTree') }}
                </router-link>
                <router-link :to="findingsPath" data-testid="direct-open-findings"
                    class="text-xs font-semibold uppercase tracking-wider text-cyan-300 hover:text-cyan-200">
                    {{ t('directProjects.openFindings') }}
                </router-link>
            </div>
        </header>

        <p v-if="notFound" role="alert" class="text-sm text-amber-300">{{ t('directProjects.notFound') }}</p>
        <p v-else-if="error" role="alert" class="text-sm text-red-300">{{ error }}</p>
        <p v-else-if="!versionsLoaded" role="status" class="text-sm text-gray-400">{{ t('directProjects.loading') }}</p>

        <template v-else>
            <p v-if="message" role="status" class="text-sm text-emerald-300">{{ message }}</p>
            <p v-if="actionError" role="alert" class="text-sm text-red-300">{{ actionError }}</p>

            <!-- The uploads of the selected version: sources, roots, conflicts, skipped entries, and the upload form -->
            <section class="space-y-4 mosa-surface-shadow rounded-xl border border-[var(--mosa-glass-border)] p-4" data-testid="direct-sbom">
                <h2 class="text-sm font-semibold uppercase tracking-wider text-slate-200">{{ t('directProjects.sbomHeading') }}</h2>
                <p v-if="!selected" class="text-sm text-gray-500" data-testid="direct-no-version">{{ t('directProjects.noVersions') }}</p>
                <section v-if="selected" class="space-y-2" data-testid="direct-project-sources">
                    <h3 class="text-xs font-semibold uppercase tracking-wider text-slate-300">
                        {{ t('directProjects.sourcesOf', { version: selected }) }}
                    </h3>
                    <DirectProjectLoadNotice v-if="!sources.value" :state="sources.state" @retry="loadVersionData" />
                    <p v-else-if="sources.value.length === 0" class="text-sm text-gray-500">{{ t('directProjects.noSources') }}</p>
                    <table v-else class="w-full border-collapse text-left text-xs">
                        <thead class="uppercase tracking-wider text-gray-500">
                            <tr>
                                <th scope="col" class="px-2 py-1">{{ t('directProjects.source') }}</th>
                                <th scope="col" class="px-2 py-1">{{ t('directProjects.components') }}</th>
                                <th scope="col" class="px-2 py-1">{{ t('directProjects.uploadedBy') }}</th>
                                <th scope="col" class="px-2 py-1">{{ t('directProjects.lastUpload') }}</th>
                                <th scope="col" class="px-2 py-1"><span class="sr-only">{{ t('directProjects.actions') }}</span></th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr v-for="entry in sources.value" :key="entry.key" class="border-t border-gray-800/60">
                                <td class="px-2 py-1 font-mono text-gray-100" :title="entry.digest">
                                    {{ entry.source }}
                                    <code class="block break-all text-xs text-gray-400">{{ entry.key }}</code>
                                </td>
                                <td class="px-2 py-1 text-gray-300">{{ entry.components }}</td>
                                <td class="px-2 py-1 text-gray-300">{{ entry.uploader }}</td>
                                <td class="px-2 py-1 text-gray-300">{{ formatTime(entry.uploaded_at) }}</td>
                                <td class="space-x-3 px-2 py-1 text-right">
                                    <span v-if="createdRootOf(entry.key)" data-testid="created-root-badge"
                                        class="rounded bg-cyan-900/40 px-1.5 py-0.5 text-[10px] uppercase tracking-wider text-cyan-200">
                                        {{ t('directProjects.badge') }}
                                    </span>
                                    <button v-if="canManage && createdRootOf(entry.key)" type="button" data-testid="edit-root"
                                        class="font-semibold uppercase tracking-wider text-cyan-300 hover:text-cyan-200"
                                        @click="startEdit(entry.key)">
                                        {{ t('directProjects.editRoot') }}
                                    </button>
                                    <button v-if="canManage" type="button" data-testid="remove-source"
                                        class="font-semibold uppercase tracking-wider text-red-300 hover:text-red-200"
                                        @click="removeSource(entry)">
                                        {{ t('directProjects.removeSource') }}
                                    </button>
                                </td>
                            </tr>
                        </tbody>
                    </table>
                </section>

                <DirectProjectRootEditor
                    v-if="selected && editingRoot"
                    :key="editingRoot.uploadKey"
                    :project="name"
                    :version="selected"
                    :root="editingRoot"
                    :source-label="sourceLabel(editingRoot.uploadKey)"
                    :components="components"
                    @saved="onRootChanged('directProjects.rootSaved')"
                    @reset="onRootChanged('directProjects.rootReset')"
                    @cancel="editingUploadKey = null"
                />

                <section v-if="selected" class="space-y-3" data-testid="direct-conflicts">
                    <h3 class="text-xs font-semibold uppercase tracking-wider text-slate-300">{{ t('directProjects.conflictsHeading') }}</h3>
                    <DirectProjectLoadNotice v-if="!assembly.value" :state="assembly.state" @retry="loadVersionData" />
                    <template v-else>
                        <p v-if="assembly.value.conflicts.length === 0" class="text-sm text-gray-500">{{ t('directProjects.noConflicts') }}</p>
                        <ul v-else class="space-y-1 text-xs text-amber-200">
                            <li v-for="(conflict, index) in assembly.value.conflicts.slice(0, MAX_ISSUES)" :key="index">
                                {{ t('directProjects.conflictLine', { component: conflict.component, field: conflict.field, sources: Object.keys(conflict.sources).map(sourceLabel).join(', ') }) }}
                            </li>
                        </ul>
                        <h3 class="text-xs font-semibold uppercase tracking-wider text-slate-300">{{ t('directProjects.skippedHeading') }}</h3>
                        <p v-if="assembly.value.skipped.length === 0" class="text-sm text-gray-500">{{ t('directProjects.noSkipped') }}</p>
                        <ul v-else class="space-y-1 text-xs text-gray-300">
                            <li v-for="(entry, index) in assembly.value.skipped.slice(0, MAX_ISSUES)" :key="index">
                                {{ t('directProjects.skippedLine', { source: sourceLabel(entry.source), reason: entry.reason }) }}
                            </li>
                        </ul>
                    </template>
                </section>

                <DirectProjectUploadForm v-if="canManage" :project="name" @uploaded="onUploaded" />
            </section>

            <!-- Versions -->
            <section v-if="versions.length > 0" class="space-y-2 mosa-surface-shadow rounded-xl border border-[var(--mosa-glass-border)] p-4">
                <h2 class="text-sm font-semibold uppercase tracking-wider text-slate-200">{{ t('directProjects.versionsHeading') }}</h2>
                <table class="w-full border-collapse text-left text-sm" data-testid="direct-project-versions">
                    <thead class="text-xs uppercase tracking-wider text-gray-500">
                        <tr>
                            <th scope="col" class="px-3 py-2">{{ t('directProjects.version') }}</th>
                            <th scope="col" class="px-3 py-2">{{ t('directProjects.sources') }}</th>
                            <th scope="col" class="px-3 py-2">{{ t('directProjects.lastUpload') }}</th>
                            <th scope="col" class="px-3 py-2"><span class="sr-only">{{ t('directProjects.actions') }}</span></th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr v-for="entry in versions" :key="entry.version" class="border-t border-gray-800/60"
                            :aria-selected="selected === entry.version">
                            <td class="px-3 py-2">
                                <button type="button" class="font-mono text-gray-100 underline-offset-2 hover:underline"
                                    @click="selected = entry.version">
                                    {{ entry.version }}
                                </button>
                            </td>
                            <td class="px-3 py-2 text-gray-300">{{ entry.sources }}</td>
                            <td class="px-3 py-2 text-gray-300">{{ formatTime(entry.last_uploaded_at) }}</td>
                            <td class="space-x-3 px-3 py-2 text-right">
                                <a :href="inventoryUrl(entry.version)"
                                    class="text-xs font-semibold uppercase tracking-wider text-cyan-300 hover:text-cyan-200">
                                    {{ t('directProjects.inventory') }}
                                </a>
                                <button v-if="canManage" type="button" class="text-xs font-semibold uppercase tracking-wider text-red-300 hover:text-red-200"
                                    @click="removeVersion(entry.version)">
                                    {{ t('directProjects.removeVersion') }}
                                </button>
                            </td>
                        </tr>
                    </tbody>
                </table>
            </section>
        </template>
    </div>
</template>
