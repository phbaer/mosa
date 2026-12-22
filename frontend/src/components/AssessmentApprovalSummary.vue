<script setup lang="ts">
import { computed } from 'vue'
import type { Instance } from '../types'

const props = defineProps<{
    decision: string
    instances: Instance[]
    manualDecision: boolean
    cvssSummary: string
    suppressionSummary: string
    ssvcTouched: boolean
    ready: boolean
}>()

const versions = computed(() => {
    const result = new Map<string, { label: string; coverage: string }>()
    for (const finding of props.instances) {
        const label = finding.project_version || '(unknown)'
        const coverage = finding.inventory_coverage_incomplete == null
            ? 'Coverage not reported here'
            : finding.inventory_coverage_incomplete ? 'Scan has coverage gaps' : 'Scan reported no coverage gaps'
        result.set(finding.project_uuid || label, { label, coverage })
    }
    return [...result.values()]
})
</script>

<template>
    <section data-testid="approval-confirmation" aria-label="Approval confirmation"
        class="mb-2 rounded border border-green-700/60 bg-green-950/35 px-3 py-2 text-xs text-green-100">
        <p role="status">
            Global: <strong>{{ decision }}</strong> · All teams · {{ instances.length }} findings · {{ versions.length }} product versions
        </p>
        <p class="mt-1">{{ manualDecision ? 'Reviewing the saved reviewer decision.' : 'Reviewing the Global draft and team inputs.' }}</p>
        <p class="mt-1">CVSS: {{ cvssSummary }} · {{ suppressionSummary }}</p>
        <p v-if="ssvcTouched" class="mt-1">Updated SSVC answers and rationale are included.</p>
        <details v-if="instances.some(finding => finding.inventory_fingerprint)" class="mt-1">
            <summary>Versions and scan coverage</summary>
            <ul class="mt-1 max-h-32 list-disc overflow-y-auto pl-4">
                <li v-for="version in versions" :key="version.label">{{ version.label }} · {{ version.coverage }}</li>
            </ul>
            <p class="mt-1">Approval checks that the current inventory still matches this scan.</p>
        </details>
        <p class="mt-1 text-green-200/75">
            Check the decision, rationale and scope below.
            {{ ready ? 'Confirm approval to save; Escape or Cancel returns to editing.' : 'Confirmation enables after a short pause; nothing is saved automatically.' }}
        </p>
    </section>
</template>
