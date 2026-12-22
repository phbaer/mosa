<script setup lang="ts">
import { ref, watch, computed, inject, type Ref } from 'vue'
import { getDependencyChains } from '../lib/api'
import DependencyPathList from './DependencyPathList.vue'
import type { TeamMapping } from '../lib/team-mapping'

type ChainSource = {
    projectUuid: string
    componentUuid: string
    projectName: string
    paths?: string[]
    truncated?: boolean
}

const teamMapping = inject<Ref<TeamMapping>>('teamMapping', ref({}))

const props = defineProps<{
    projectUuid?: string
    componentUuid?: string
    projectName: string
    paths?: string[]
    /** The paths given are not all of them: the server stopped at its traversal limit. */
    truncated?: boolean
    sources?: ChainSource[]
    bare?: boolean
}>()

const emit = defineEmits<{
    (e: 'depth-updated', depth: number | null): void
}>()

const mergePaths = (pathGroups: Array<string[] | undefined>): string[] => {
    const unique = new Set<string>()
    pathGroups.forEach((group) => {
        ;(group || []).forEach((path) => {
            const normalized = path?.trim()
            if (normalized) unique.add(normalized)
        })
    })
    return Array.from(unique)
}

const paths = ref<string[]>([])
const partial = ref(false)
const loading = ref(false)
const error = ref('')

// Parent renders can recreate the source objects without changing the inputs.
const sources = computed<ChainSource[]>((previous) => {
    const current = props.sources?.length ? props.sources : [{
        projectUuid: props.projectUuid || '', componentUuid: props.componentUuid || '',
        projectName: props.projectName, paths: props.paths, truncated: Boolean(props.truncated)
    }]
    if (previous?.length === current.length && current.every((source, i) => {
        const old = previous[i]!
        return old.projectUuid === source.projectUuid && old.componentUuid === source.componentUuid
            && old.paths === source.paths && old.truncated === source.truncated
    })) return previous
    return current
})

const minimalDepth = computed<number | null>(() => {
    if (!paths.value || paths.value.length === 0) return null
    let min = Number.POSITIVE_INFINITY
    for (const p of paths.value) {
        const depth = p.split(' -> ').length - 1
        if (!Number.isNaN(depth) && depth >= 0) {
            min = Math.min(min, depth)
        }
    }
    return min === Number.POSITIVE_INFINITY ? null : min
})

watch(minimalDepth, (value) => {
    emit('depth-updated', value)
}, { immediate: true })

watch(sources, async (current, _, onCleanup) => {
    let stale = false
    onCleanup(() => { stale = true })
    paths.value = []
    error.value = ''
    partial.value = false
    loading.value = true
    try {
        const groups = []
        // A component may occur in every supported release. Keep at most
        // two detail requests in flight, including when some paths are embedded.
        for (let i = 0; i < current.length; i += 2) {
            const batch = await Promise.all(current.slice(i, i + 2).map(source => {
                if (source.paths?.length || source.truncated || !source.projectUuid || !source.componentUuid) {
                    return { paths: source.paths || [], truncated: source.truncated }
                }
                return getDependencyChains(source.projectUuid, source.componentUuid)
            }))
            if (stale) return
            groups.push(...batch)
        }
        paths.value = mergePaths(groups.map(group => group.paths))
        partial.value = groups.some(group => group.truncated)
    } catch (e: unknown) {
        if (!stale) error.value = e instanceof Error ? e.message : 'Failed to load chains'
    } finally {
        if (!stale) loading.value = false
    }
}, { immediate: true })
</script>

<template>
    <div>
        <div v-if="partial" role="status" class="text-xs text-amber-300">
            Dependency paths are incomplete. The traversal limit was reached.
        </div>
        <div v-if="loading" class="text-xs text-gray-500 italic">Loading...</div>
        <div v-else-if="error" class="text-xs text-red-500">{{ error }}</div>
        <div v-else-if="paths.length === 0 && !partial" class="text-xs text-gray-500 italic">No dependency chains found.</div>
        <DependencyPathList v-else :paths="paths" :project-name="projectName" :team-mapping="teamMapping" :bare="bare" />
    </div>
</template>
