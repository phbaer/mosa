<script setup lang="ts">
import { computed } from 'vue'
import type { Instance } from '../types'
import { stateLabel } from '../lib/teamOverview'
import { parseAssessmentBlocks } from '../lib/assessment-helpers'

const props = defineProps<{
    instances: Partial<Pick<Instance,
        'project_uuid' | 'project_version' | 'component_name' | 'component_group' | 'component_version' | 'analysis_state' | 'analysis_details' | 'analysisDetails'
    >>[]
    team?: string
    teamAliases?: string[]
}>()

interface ComponentRow {
    key: string
    component: string
    versions: Set<string>
    state: string
}

const compare = (left: string, right: string) => left.localeCompare(right, undefined, { numeric: true })
const releases = computed(() => {
    const products = new Map<string, Map<string, ComponentRow>>()
    const names = new Set([props.team || '', ...(props.teamAliases || [])].map(name => name.trim().toLowerCase()))
    for (const instance of props.instances) {
        const product = instance.project_version || 'Unknown product version'
        const component = [instance.component_group, instance.component_name].filter(Boolean).join('/') || 'Unknown component'
        const version = instance.component_version || 'Unknown component version'
        const rows = products.get(product) ?? new Map<string, ComponentRow>()
        products.set(product, rows)

        // Global and other teams' decisions never count as a team's own work.
        const states = props.team
            ? parseAssessmentBlocks(instance.analysis_details || instance.analysisDetails || '').filter(block => !block.historical && names.has(block.team.trim().toLowerCase()))
                .map(block => block.state || 'NOT_SET')
            : [instance.analysis_state || 'NOT_SET']
        for (const state of states.length ? states : ['NOT_SET']) {
            const key = JSON.stringify([component, state])
            if (!rows.has(key)) rows.set(key, { key, component, versions: new Set(), state })
            rows.get(key)!.versions.add(version)
        }
    }
    return [...products].sort(([a], [b]) => compare(a, b)).map(([product, rows]) => ({
        product,
        rows: [...rows.values()]
            .sort((a, b) => compare(a.component, b.component) || compare(a.state, b.state))
            .map(row => ({ ...row, versions: [...row.versions].sort(compare).join(', ') })),
    }))
})

const marker: Record<string, string> = {
    EXPLOITABLE: 'bg-red-400',
    IN_TRIAGE: 'bg-amber-400',
    NOT_AFFECTED: 'bg-emerald-400',
    RESOLVED: 'bg-emerald-400',
    FALSE_POSITIVE: 'bg-emerald-400',
}
</script>

<template>
    <section data-testid="reported-finding-scope" class="min-w-0 pb-2 [overflow-wrap:anywhere]">
        <h4 class="flex flex-wrap items-baseline justify-between gap-x-2 font-semibold">
            Components <span class="text-xs font-medium text-gray-400">{{ team || 'All teams' }}</span>
        </h4>
        <div v-if="releases.length" class="mt-2 max-h-80 space-y-3 overflow-y-auto text-xs">
            <div v-for="release in releases" :key="release.product">
                <h5 class="border-b border-gray-700/60 pb-1 font-semibold text-gray-300">
                    {{ release.product === 'Unknown product version' ? release.product : 'Product ' + release.product }}
                </h5>
                <dl>
                    <div v-for="row in release.rows" :key="row.key" class="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 py-1.5">
                        <dt class="min-w-0 font-medium text-gray-200">
                            {{ row.component }} <span class="font-mono text-gray-400">{{ row.versions }}</span>
                        </dt>
                        <dd class="flex items-center gap-1.5 text-gray-300">
                            <span aria-hidden="true" class="size-1.5 shrink-0 rounded-full" :class="marker[row.state] || 'bg-gray-500'"></span>
                            {{ row.state === 'NOT_SET' ? 'Not assessed' : stateLabel(row.state) }}
                        </dd>
                    </div>
                </dl>
            </div>
        </div>
        <p v-else class="mt-2 text-xs text-gray-400">{{ team ? 'No confirmed component ownership.' : 'No reported components.' }}</p>
    </section>
</template>
