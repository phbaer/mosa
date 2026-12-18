<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { getProjects, getSbomHierarchy } from '../lib/api'
import { buildSbomTree, type SbomHierarchy, type SbomTree } from '../lib/sbom-hierarchy'
import SbomHierarchyTree from '../components/SbomHierarchyTree.vue'
import ProjectTypeIcon from '../components/ProjectTypeIcon.vue'
import { projectLabelOfId, projectTypeOfId } from '../lib/projectNames'

interface VersionOption {
    uuid: string
    version: string
}

const route = useRoute()
const router = useRouter()
const projectHref = computed(() => `/project/${encodeURIComponent(projectName.value)}`)

// Where the back link goes: the page it was opened from (the open finding and the
// project's filters live in that URL), if it is this project; otherwise the project.
const returnHref = computed(() => {
    const from = typeof route.query.from === 'string' ? route.query.from : ''
    const href = projectHref.value
    const sameProject = from === href || from.startsWith(`${href}?`) || from.startsWith(`${href}#`)
    return sameProject ? from : href
})

const backLabel = computed(() => {
    if (returnHref.value === projectHref.value) return `← Back to ${projectLabelOfId(projectName.value)}`
    return /[?&]vuln=/.test(returnHref.value) ? '← Back to the finding' : '← Back to the project view'
})

function backToProject(event: MouseEvent) {
    event.preventDefault()
    void router.push(returnHref.value)
}
const projectName = computed(() => String(route.params.name ?? ''))
// Links from a finding open this view on its version and searching for its component.
// `version` is the version's UUID, or its name where a page knows only that.
const requestedVersion = computed(() => (typeof route.query.version === 'string' ? route.query.version : ''))
const findRequestedVersion = () =>
    versions.value.find(option => option.uuid === requestedVersion.value)
    ?? versions.value.find(option => option.version === requestedVersion.value)
const requestedQuery = computed(() => (typeof route.query.q === 'string' ? route.query.q : ''))
const versions = ref<VersionOption[]>([])
const selectedUuid = ref('')
const hierarchy = ref<SbomHierarchy | null>(null)
const tree = ref<SbomTree | null>(null)
const loadingVersions = ref(true)
const loadingTree = ref(false)
const error = ref('')

// The root row is listed too, so a version has components only beyond it.
const hasComponents = computed(() => (tree.value?.rows.length ?? 0) > 1 || (tree.value?.unreached.length ?? 0) > 0)

async function loadVersions() {
    loadingVersions.value = true
    error.value = ''
    try {
        const projects = await getProjects(projectName.value)
        versions.value = projects
            .filter(project => project.name === projectName.value && project.uuid)
            .map(project => ({ uuid: project.uuid, version: String(project.version || '') }))
        selectedUuid.value = findRequestedVersion()?.uuid ?? versions.value[0]?.uuid ?? ''
    } catch (err: any) {
        error.value = `Could not load the versions: ${err?.message ?? err}`
    } finally {
        loadingVersions.value = false
    }
}

async function loadHierarchy(uuid: string) {
    hierarchy.value = null
    tree.value = null
    if (!uuid) return
    loadingTree.value = true
    error.value = ''
    try {
        const result = await getSbomHierarchy(uuid)
        hierarchy.value = result
        tree.value = buildSbomTree(result)
    } catch (err: any) {
        error.value = `Could not load the SBOM hierarchy: ${err?.message ?? err}`
    } finally {
        loadingTree.value = false
    }
}

watch(selectedUuid, uuid => {
    void loadHierarchy(uuid)
})

// The page is kept alive, so a new link with other parameters reaches it here.
watch(requestedVersion, () => {
    const requested = findRequestedVersion()
    if (requested) selectedUuid.value = requested.uuid
})

onMounted(async () => {
    await loadVersions()
})
</script>

<template>
    <div class="relative isolate flex h-full min-h-0 flex-col gap-6 pb-8">
        <!-- Soft shapes behind the tree box, so its backdrop blur has something to blur. -->
        <div aria-hidden="true" class="pointer-events-none absolute inset-0 -z-10 overflow-hidden">
            <div class="absolute -left-20 top-10 h-72 w-72 rounded-full bg-blue-600/40 blur-3xl" />
            <div class="absolute right-0 top-1/3 h-80 w-80 rounded-full bg-emerald-500/30 blur-3xl" />
            <div class="absolute bottom-0 left-1/3 h-64 w-64 rounded-full bg-fuchsia-600/30 blur-3xl" />
        </div>
        <nav aria-label="Breadcrumb" class="text-sm">
            <a
                :href="returnHref"
                class="font-semibold text-cyan-300 hover:text-cyan-200"
                @click="backToProject"
            >{{ backLabel }}</a>
        </nav>
        <div class="flex flex-wrap items-end justify-between gap-4">
            <div>
                <h2 class="text-3xl font-bold">SBOM hierarchy</h2>
                <p class="mt-1 flex items-center gap-1.5 text-gray-400">Project <span class="inline-flex items-center gap-1.5"><span class="text-blue-400" data-testid="sbom-project-label">{{ projectLabelOfId(projectName) }}</span><ProjectTypeIcon :type="projectTypeOfId(projectName)" :size="12" class="order-first !p-0.5" /></span></p>
            </div>
            <label v-if="versions.length > 0" class="flex items-center gap-2 text-sm text-gray-300">
                Version
                <select v-model="selectedUuid" class="rounded border border-gray-600 bg-gray-800 px-2 py-1 text-gray-100">
                    <option v-for="option in versions" :key="option.uuid" :value="option.uuid">{{ option.version || option.uuid }}</option>
                </select>
            </label>
        </div>

        <p v-if="error" role="alert" class="rounded border border-red-700 bg-red-950/40 p-3 text-sm text-red-200">{{ error }}</p>
        <p v-else-if="loadingVersions" class="text-gray-400">Loading versions…</p>
        <p v-else-if="versions.length === 0" class="text-gray-400">No versions of this project are available.</p>
        <p v-else-if="loadingTree" class="text-gray-400">Loading the dependency hierarchy…</p>

        <template v-else-if="hierarchy && tree">
            <p v-if="!hierarchy.root" class="rounded border border-gray-700 bg-gray-900/60 p-3 text-sm text-gray-300">
                This BOM names no root component, so no hierarchy can be shown. The components are listed under “Not reachable from the project root”.
            </p>
            <p v-else-if="!hasComponents" class="text-gray-400">This version has no components.</p>
            <p v-if="hierarchy.root && !hierarchy.findings_available" role="status" class="rounded border border-amber-700 bg-amber-950/40 p-3 text-sm text-amber-200">
                The findings could not be loaded, so the finding markers are missing. The components are still shown.
            </p>
            <div v-if="hasComponents" class="flex min-h-0 flex-1 flex-col">
                <SbomHierarchyTree :tree="tree" :initial-query="requestedQuery" />
            </div>
        </template>
    </div>
</template>
