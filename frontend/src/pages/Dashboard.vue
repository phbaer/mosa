<script setup lang="ts">
import { computed, inject, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { getProjectArchiveTaskDownloadUrl, getProjects, startProjectArchiveExport, waitForProjectArchiveTask } from '../lib/api'
import { getRuntimeConfig } from '../lib/env'
import type { Project, ProjectArchiveTask } from '../types'
import { Archive, ArrowRight, Download, FolderKanban, Loader2, Search } from '@lucide/vue'

const query = ref(getRuntimeConfig('MOSA_DEFAULT_PROJECT_FILTER', '')) // Kept for client-side filtering
const { t } = useI18n()
const cveFilter = ref('')
const findingQuery = computed(() => {
    const id = cveFilter.value.trim()
    return id ? { id } : {}
})
const realRole = inject<any>('realRole', ref('ANALYST'))
const allProjects = ref<Project[]>([])
const loading = ref(false)
const exportingProject = ref('')
const exportMessage = ref('')
const exportError = ref('')
const exportTask = ref<ProjectArchiveTask | null>(null)

const exportProgress = computed(() => {
    const progress = exportTask.value?.progress ?? 0
    return Math.max(0, Math.min(100, progress))
})

const exportDownloadUrl = computed(() => {
    if (exportTask.value?.status !== 'completed') return ''
    return getProjectArchiveTaskDownloadUrl(exportTask.value.id)
})

const fetchProjects = async () => {
    loading.value = true
    try {
        // Fetch projects from backend (backend handles filtering by name if provided)
        const data = await getProjects(query.value || '')
        allProjects.value = data
    } catch (err) {
        console.error(err)
        alert(t('projectList.fetchFailed'))
    } finally {
        loading.value = false
    }
}

// Fetch projects when the component mounts and whenever the search query changes.
// This ensures that the default project filter (from runtime config) is applied immediately.
watch(query, () => {
    fetchProjects()
}, { immediate: true })

// Grouping logic
interface GroupedProject {
    name: string;
    versions: Project[];
}

interface ClassifierGroup {
    classifier: string;
    projects: GroupedProject[];
}

const groupedProjects = computed(() => {
    // 1. Filter by client-side query
    let filtered = allProjects.value
    if (query.value) {
        const q = query.value.toLowerCase()
        filtered = filtered.filter(p => p.name.toLowerCase().includes(q))
    }

    // 2. Group by Classifier -> Name -> Versions
    const groups: Record<string, Record<string, Project[]>> = {}

    for (const p of filtered) {
        const classifier = p.classifier || 'Unclassified' // Handle missing classifier
        if (!groups[classifier]) {
            groups[classifier] = {}
        }
        const group = groups[classifier]!;
        if (!group[p.name]) {
            group[p.name] = []
        }
        group[p.name]!.push(p)
    }

    // 3. Convert to array and Sort
    const result: ClassifierGroup[] = Object.keys(groups).sort().map(classifier => {
        const group = groups[classifier]!;
        const projectNames = Object.keys(group).sort()
        const projects: GroupedProject[] = projectNames.map(name => {
            const versions = group[name]!.sort((a, b) => {
                // Simple version sort for now, ideally semver but lexicographical is often good enough for basic display
                // or we can try to use a natural sort order if needed.
                return b.version.localeCompare(a.version, undefined, { numeric: true, sensitivity: 'base' })
            })
            return { name, versions }
        })
        return { classifier, projects }
    })

    return result
})

const exportProject = async (name: string) => {
    exportingProject.value = name
    exportTask.value = null
    exportMessage.value = t('projectList.queueExport', { name })
    exportError.value = ''
    try {
        const { task_id } = await startProjectArchiveExport({ project_name: name, refresh: true })
        exportTask.value = {
            id: task_id,
            kind: 'export',
            status: 'pending',
            message: t('projectList.archiveQueued', { name }),
            progress: 0,
        }
        const task = await waitForProjectArchiveTask(task_id, (status) => {
            exportTask.value = status
            exportMessage.value = status.message
        })
        exportTask.value = task
        exportMessage.value = t('projectList.archiveReady', { name })
        window.location.href = getProjectArchiveTaskDownloadUrl(task.id)
    } catch (err: any) {
        exportError.value = err.message || t('projectList.archiveFailed')
    } finally {
        exportingProject.value = ''
    }
}
</script>

<template>
  <div class="w-full">
    <h1 class="mb-4 flex items-center gap-2 text-2xl font-bold text-[var(--mosa-strong-text)]">
        <FolderKanban :size="23" class="text-[var(--mosa-action)]" aria-hidden="true" />
        {{ t('projectList.heading') }}
    </h1>

    <div class="sticky top-0 z-30 mb-6">
        <div class="mosa-surface-shadow grid gap-3 rounded-2xl border border-[var(--mosa-glass-border)] p-3 sm:grid-cols-[minmax(0,1fr)_minmax(15rem,22rem)] sm:gap-4">
            <div class="min-w-0">
                <label for="project-search" class="mb-1.5 block text-xs font-semibold text-gray-300">{{ t('projectList.search') }}</label>
                <div class="relative">
                    <Search :size="16" class="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" aria-hidden="true" />
                    <input
                        id="project-search"
                        v-model="query"
                        type="search"
                        :placeholder="t('projectList.searchPlaceholder')"
                        class="h-10 w-full rounded-xl border border-gray-600/50 bg-slate-950/45 pl-9 pr-3 text-sm font-medium text-gray-100 placeholder:text-gray-500 focus-visible:outline-2 focus-visible:outline-[var(--mosa-action)]"
                    />
                </div>
            </div>
            <div class="min-w-0">
                <label for="project-cve" class="mb-1.5 block text-xs font-semibold text-gray-300">{{ t('projectList.cvePrompt') }} <span class="font-normal text-gray-400">{{ t('projectList.optional') }}</span></label>
                <input
                    id="project-cve"
                    v-model="cveFilter"
                    type="search"
                    :placeholder="t('projectList.cvePlaceholder')"
                    class="h-10 w-full rounded-xl border border-gray-600/50 bg-slate-950/45 px-3 text-sm font-medium text-gray-100 placeholder:text-gray-500 focus-visible:outline-2 focus-visible:outline-[var(--mosa-action)]"
                />
            </div>
        </div>
    </div>

    <div v-if="exportMessage || exportError" class="mb-4 rounded border px-4 py-3 text-sm"
        :class="exportError ? 'border-red-800 bg-red-900/30 text-red-300' : 'border-blue-800 bg-blue-900/20 text-blue-200'"
        role="status"
    >
        <div class="flex flex-wrap items-center justify-between gap-3">
            <span>{{ exportError || exportMessage }}</span>
            <span v-if="exportTask && !exportError" class="text-xs font-bold text-blue-200">{{ exportProgress }}%</span>
            <a
                v-if="exportDownloadUrl"
                :href="exportDownloadUrl"
                class="inline-flex items-center gap-1 rounded border border-green-500/30 bg-green-600/20 px-2 py-1 text-xs font-bold text-green-100 transition-colors hover:bg-green-600/30"
            >
                <Download :size="13" />
                {{ t('projectList.download') }}
            </a>
        </div>
        <div v-if="exportTask && !exportError && exportTask.status !== 'completed'" class="mt-3 h-2 overflow-hidden rounded bg-gray-950/30">
            <div class="h-full bg-blue-400 transition-all" :style="{ width: `${exportProgress}%` }"></div>
        </div>
    </div>
    
    <p v-if="loading" class="mosa-surface-shadow rounded-2xl border border-[var(--mosa-glass-border)] px-4 py-6 text-center text-sm text-gray-400" role="status">
        <Loader2 :size="16" class="mr-1 inline animate-spin" aria-hidden="true" /> {{ t('projectList.loading') }}
    </p>
    <p v-else-if="groupedProjects.length === 0" class="mosa-surface-shadow rounded-2xl border border-[var(--mosa-glass-border)] px-4 py-6 text-center text-sm text-gray-400" role="status">
        {{ t(query ? 'projectList.noMatch' : 'projectList.noneAvailable') }}
    </p>

    <div v-else class="space-y-6">
        <section v-for="group in groupedProjects" :key="group.classifier">
            <h2 class="mb-2.5 text-xs font-bold uppercase tracking-wider text-gray-400">{{ group.classifier }}</h2>

            <div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                <article
                    v-for="project in group.projects"
                    :key="project.name"
                    class="mosa-surface-shadow flex min-w-0 flex-col rounded-2xl border border-[var(--mosa-glass-border)]"
                >
                    <h3 class="text-base font-bold">
        <router-link
                            :to="{ path: `/project/${encodeURIComponent(project.name)}`, query: findingQuery }"
                            class="group flex items-center justify-between gap-3 rounded-t-2xl px-4 pb-2 pt-4 text-[var(--mosa-strong-text)] hover:text-[var(--mosa-action)] focus-visible:outline-2 focus-visible:outline-[var(--mosa-action)]"
                        >
                            <span class="min-w-0 wrap-anywhere group-hover:underline">{{ project.name }}</span>
                            <ArrowRight :size="16" class="shrink-0 text-[var(--mosa-action)]" aria-hidden="true" />
                        </router-link>
                    </h3>
                    <div class="flex flex-wrap gap-1.5 px-4 pb-4">
                        <span
                            v-for="version in project.versions"
                            :key="version.uuid"
                            class="mosa-filter-chip max-w-full wrap-anywhere rounded-full border border-gray-600/50 bg-slate-950/30 px-2.5 py-0.5 text-xs font-medium text-gray-400"
                        >
                            v{{ version.version }}
                        </span>
                    </div>

                    <div v-if="realRole === 'REVIEWER'" class="mt-auto flex flex-wrap items-center justify-end gap-2 border-t border-[var(--mosa-glass-border)] px-4 py-2">
                        <router-link
                            :to="`/project/${encodeURIComponent(project.name)}/tmrescore`"
                            class="mosa-header-button mosa-header-button-default"
                        >
                            {{ t('projectList.threatModel') }}
                        </router-link>
                        <button
                            type="button"
                            :disabled="exportingProject === project.name"
                            class="mosa-header-button mosa-header-button-default disabled:cursor-wait disabled:opacity-60"
                            :title="t('projectList.exportTitle')"
                            @click="exportProject(project.name)"
                        >
                            <Loader2 v-if="exportingProject === project.name" :size="14" class="animate-spin" aria-hidden="true" />
                            <Archive v-else :size="14" aria-hidden="true" />
                            <span class="sr-only">{{ t('projectList.exportAria', { name: project.name }) }}</span>
                        </button>
                    </div>
                </article>
            </div>
        </section>
    </div>
  </div>
</template>
