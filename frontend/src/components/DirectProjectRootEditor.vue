<script setup lang="ts">
// Edits a root mosa created for an upload without a single root: its name,
// its version and the components it depends on (ADR 0023, decision 14).
// The parent mounts one editor per root (keyed by the upload key) and
// reloads the version on `saved` and `reset`.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
    resetDirectProjectRoot,
    updateDirectProjectRoot,
    type DirectProjectComponent,
    type DirectProjectRoot,
} from '../lib/api'
import { apiErrorDetail } from '../lib/apiError'

const props = defineProps<{
    project: string
    version: string
    root: DirectProjectRoot
    /** The label the uploader gave the upload; the messages name the root by it. */
    sourceLabel: string
    /** The components of the version: the choices for what the root depends on. */
    components: DirectProjectComponent[]
}>()
const emit = defineEmits<{ saved: []; reset: []; cancel: [] }>()
const { t } = useI18n()

const MAX_CHOICES = 200

const name = ref(props.root.name)
const version = ref(props.root.version)
const children = ref([...props.root.children])
const filter = ref('')
const busy = ref(false)
const error = ref('')

// A root may depend on every component but itself.
const choices = computed(() => props.components
    .filter((component): component is DirectProjectComponent & { 'bom-ref': string } =>
        Boolean(component['bom-ref']) && component['bom-ref'] !== props.root.key)
    .map((component) => ({
        key: component['bom-ref'],
        label: component.version ? `${component.name}@${component.version}` : component.name,
    })))
const matches = computed(() => {
    const needle = filter.value.trim().toLowerCase()
    return choices.value.filter((choice) =>
        !needle || choice.key.toLowerCase().includes(needle) || choice.label.toLowerCase().includes(needle))
})

function toggleChild(key: string, checked: boolean) {
    const others = children.value.filter((child) => child !== key)
    children.value = checked ? [...others, key] : others
}

async function save() {
    if (busy.value) return
    busy.value = true
    error.value = ''
    try {
        await updateDirectProjectRoot(props.project, props.version, props.root.uploadKey, {
            name: name.value.trim(),
            version: version.value.trim(),
            children: children.value,
        })
        emit('saved')
    } catch (e) {
        error.value = apiErrorDetail(e, t('directProjects.rootFailed'))
    } finally {
        busy.value = false
    }
}

async function reset() {
    if (busy.value || !window.confirm(t('directProjects.confirmResetRoot', { source: props.sourceLabel }))) return
    busy.value = true
    error.value = ''
    try {
        await resetDirectProjectRoot(props.project, props.version, props.root.uploadKey)
        emit('reset')
    } catch (e) {
        error.value = apiErrorDetail(e, t('directProjects.rootFailed'))
    } finally {
        busy.value = false
    }
}
</script>

<template>
    <section class="space-y-3 rounded-xl border border-gray-700/60 bg-slate-950/35 p-4"
        aria-labelledby="root-editor-heading" data-testid="root-editor">
        <h3 id="root-editor-heading" class="text-xs font-semibold uppercase tracking-wider text-slate-200">
            {{ t('directProjects.rootHeading', { source: sourceLabel }) }}
        </h3>
        <p class="text-xs text-gray-400">{{ t('directProjects.rootIntro', { source: sourceLabel }) }}</p>
        <div class="grid gap-3 sm:grid-cols-2">
            <label class="flex flex-col gap-1 text-xs text-gray-400">
                {{ t('directProjects.rootName') }}
                <input v-model="name" type="text" maxlength="200" data-testid="root-name"
                    class="h-10 rounded-lg border border-gray-600/60 bg-slate-900/60 px-3 text-sm text-gray-100" />
            </label>
            <label class="flex flex-col gap-1 text-xs text-gray-400">
                {{ t('directProjects.rootVersion') }}
                <input v-model="version" type="text" maxlength="100" data-testid="root-version"
                    class="h-10 rounded-lg border border-gray-600/60 bg-slate-900/60 px-3 text-sm text-gray-100" />
            </label>
        </div>
        <label class="flex flex-col gap-1 text-xs text-gray-400">
            {{ t('directProjects.rootFilter') }}
            <input v-model="filter" type="search" data-testid="root-filter"
                class="h-10 rounded-lg border border-gray-600/60 bg-slate-900/60 px-3 text-sm text-gray-100" />
        </label>
        <p class="text-xs text-gray-400">{{ t('directProjects.rootChildren') }}: {{ t('directProjects.rootSelected', { count: children.length }) }}</p>
        <p v-if="choices.length === 0" class="text-sm text-gray-500">{{ t('directProjects.noComponents') }}</p>
        <ul v-else class="max-h-72 space-y-1 overflow-y-auto" data-testid="root-choices">
            <li v-for="choice in matches.slice(0, MAX_CHOICES)" :key="choice.key">
                <label class="flex items-center gap-2 font-mono text-xs text-gray-200">
                    <input type="checkbox" :checked="children.includes(choice.key)"
                        @change="toggleChild(choice.key, ($event.target as HTMLInputElement).checked)" />
                    {{ choice.label }}
                    <span class="text-gray-500">{{ choice.key }}</span>
                </label>
            </li>
        </ul>
        <p v-if="matches.length > MAX_CHOICES" class="text-xs text-gray-500">
            {{ t('directProjects.rootMore', { count: MAX_CHOICES }) }}
        </p>
        <p v-if="error" role="alert" class="text-sm text-red-300">{{ error }}</p>
        <div class="flex flex-wrap gap-3">
            <button type="button" data-testid="root-save" :disabled="busy || !name.trim() || !version.trim()"
                class="h-10 rounded-lg border border-gray-600/50 bg-slate-950/35 px-4 text-xs font-semibold uppercase tracking-wider text-slate-200 hover:bg-slate-900/55 disabled:opacity-50"
                @click="save">
                {{ t('directProjects.saveRoot') }}
            </button>
            <button v-if="root.edited" type="button" data-testid="root-reset" :disabled="busy"
                class="h-10 px-4 text-xs font-semibold uppercase tracking-wider text-red-300 hover:text-red-200 disabled:opacity-50"
                @click="reset">
                {{ t('directProjects.resetRoot') }}
            </button>
            <button type="button" data-testid="root-cancel" class="h-10 px-4 text-xs font-semibold uppercase tracking-wider text-gray-300 hover:text-gray-100"
                @click="emit('cancel')">
                {{ t('directProjects.cancel') }}
            </button>
        </div>
    </section>
</template>
