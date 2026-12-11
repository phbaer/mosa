<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { getRescoreCatalog, type RescoreCatalog, type RescoreMetricRules } from '../lib/api'
import { DEFAULT_ANALYSIS_FILTERS } from '../lib/useProjectVulnFilters'

interface Transition { trigger?: { state?: string }; from?: string; actions: Record<string, Record<string, string>> }
interface Rules { transitions: Transition[]; metric_rules?: Record<string, RescoreMetricRules> }
const json = defineModel<string>({ required: true })
const { t } = useI18n()
const catalog = ref<RescoreCatalog>({})
const failed = ref(false)
async function load() {
    failed.value = false
    try { catalog.value = await getRescoreCatalog() } catch { failed.value = true }
}
onMounted(load)
const rules = computed<Rules | null>(() => {
    try {
        const data = JSON.parse(json.value)
        return Array.isArray(data?.transitions) && data.transitions.every((r: Transition) => r && typeof r.actions === 'object' && r.actions) ? data : null
    } catch { return null }
})
const stateOf = (rule: Transition) => (rule.trigger?.state || rule.from || '').trim().toUpperCase()
const states = computed(() => [...new Set([...DEFAULT_ANALYSIS_FILTERS, ...(rules.value?.transitions.map(stateOf) || [])])])
const state = ref('NOT_AFFECTED')
const versionChoice = ref('')
const definitions = computed(() => rules.value?.metric_rules ?? Object.fromEntries(
    Object.entries(catalog.value).map(([v, entry]) => [v, entry.defaults]),
))
const versions = computed(() => Object.keys(definitions.value).sort().reverse())
const version = computed(() => versions.value.includes(versionChoice.value) ? versionChoice.value : versions.value[0] || '')
const fields = computed(() => catalog.value[version.value]?.metrics || {})
const actions = computed(() => rules.value?.transitions.find(r => stateOf(r) === state.value)?.actions[version.value] || {})
const metrics = computed(() => {
    const spec = definitions.value[version.value]
    return [...new Set([...Object.keys(actions.value), ...(spec?.metric_order || []).filter(key => !spec?.base_metrics?.includes(key))])]
})
const metric = ref('')
function setValue(key: string, value: string) {
    if (!rules.value || !key || !version.value) return
    const draft: Rules = JSON.parse(json.value)
    draft.metric_rules ??= definitions.value
    let rule = draft.transitions.find(r => stateOf(r) === state.value)
    if (!rule) {
        rule = { trigger: { state: state.value }, actions: {} }
        draft.transitions.push(rule)
    }
    const values = rule.actions[version.value] ??= {}
    if (value) values[key] = value
    else delete values[key]
    json.value = JSON.stringify(draft, null, 2)
    metric.value = ''
}
const label = (key: string) => fields.value[key] ? fields.value[key].name + ' (' + key + ')' : key
const options = (key: string) => fields.value[key]?.values || {}
</script>

<template>
    <div v-if="rules" class="space-y-4">
        <div class="flex flex-wrap items-end gap-4">
            <label>{{ t('settings.panels.whenState') }}
                <select :aria-label="t('settings.panels.whenState')" v-model="state" @change="metric = ''"><option v-for="s in states" :key="s" :value="s">{{ s.replaceAll('_', ' ').toLowerCase() }}</option></select>
            </label>
            <label>{{ t('settings.panels.cvssVersion') }}
                <select :aria-label="t('settings.panels.cvssVersion')" :value="version" @change="versionChoice = ($event.target as HTMLSelectElement).value; metric = ''"><option v-for="v in versions" :key="v">{{ v }}</option></select>
            </label>
        </div>
        <p v-if="failed" role="alert">{{ t('settings.panels.catalogFailed') }} <button type="button" @click="load">{{ t('common.retry') }}</button></p>
        <div class="rounded-lg border border-gray-700 p-3">
            <p v-if="!Object.keys(actions).length" class="text-sm text-gray-400">{{ t('settings.panels.noOverrides') }}</p>
            <div v-for="key in Object.keys(actions)" :key="key" class="rule-row">
                <label>{{ label(key) }}
                    <select :aria-label="label(key)" v-if="fields[key]" :value="actions[key]" @change="setValue(key, ($event.target as HTMLSelectElement).value)">
                        <option v-if="!(actions[key]! in options(key))" :value="actions[key]">{{ actions[key] }}</option>
                        <option v-for="(name, code) in options(key)" :key="code" :value="code">{{ name }} ({{ code }})</option>
                    </select>
                    <input v-else :aria-label="label(key)" :value="actions[key]" @change="setValue(key, ($event.target as HTMLInputElement).value)" />
                </label>
                <button type="button" :aria-label="t('settings.panels.removeMember', { name: label(key) })" @click="setValue(key, '')">×</button>
            </div>
        </div>
        <div class="flex flex-wrap gap-4">
            <label>{{ t('settings.panels.addMetric') }}
                <select :aria-label="t('settings.panels.addMetric')" v-model="metric"><option value="">—</option><option v-for="key in metrics.filter(k => !(k in actions))" :key="key" :value="key">{{ label(key) }}</option></select>
            </label>
            <label v-if="metric" :key="metric">{{ t('settings.panels.metricValue') }}
                <select :aria-label="t('settings.panels.metricValue')" v-if="fields[metric]" value="" @change="setValue(metric, ($event.target as HTMLSelectElement).value)">
                    <option value="" disabled>—</option><option v-for="(name, code) in options(metric)" :key="code" :value="code">{{ name }} ({{ code }})</option>
                </select>
                <input v-else @change="setValue(metric, ($event.target as HTMLInputElement).value)" />
            </label>
        </div>
    </div>
</template>

<style scoped>
label { display: grid; gap: .25rem; font-size: .85rem }
select, input { color: var(--mosa-strong-text); background: var(--mosa-surface); border: 1px solid var(--mosa-line, #64748b); border-radius: .375rem; padding: .4rem; max-width: 100% }
.rule-row { display: flex; align-items: center; gap: .75rem; padding: .4rem 0 }
.rule-row label { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; flex: 1; gap: .75rem }
.rule-row button { padding: .25rem .65rem; font-size: 1.2rem }
</style>
