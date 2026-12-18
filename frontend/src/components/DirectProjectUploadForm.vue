<script setup lang="ts">
// Uploads one CycloneDX file as a source of a version of a direct project
// (ADR 0023). The version may be new: the upload creates it. The parent
// reloads on `uploaded`.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { uploadDirectProjectSbom } from '../lib/api'
import { apiErrorDetail } from '../lib/apiError'

const props = defineProps<{ project: string }>()
const emit = defineEmits<{ uploaded: [upload: { version: string; source: string }] }>()
const { t } = useI18n()

const version = ref('')
const source = ref('')
const file = ref<File | null>(null)
const busy = ref(false)
const error = ref('')

const complete = computed(() => Boolean(version.value.trim() && source.value.trim() && file.value))

function onFile(event: Event) {
    file.value = (event.target as HTMLInputElement).files?.[0] ?? null
}

async function upload() {
    if (!complete.value || busy.value) return
    const upload = { version: version.value.trim(), source: source.value.trim() }
    busy.value = true
    error.value = ''
    try {
        await uploadDirectProjectSbom(props.project, upload.version, upload.source, file.value!)
        // The version stays: the next upload usually goes to the same one.
        source.value = ''
        file.value = null
        emit('uploaded', upload)
    } catch (e) {
        error.value = apiErrorDetail(e, t('directProjects.uploadFailed'))
    } finally {
        busy.value = false
    }
}
</script>

<template>
    <section class="space-y-3 rounded-xl border border-gray-700/60 bg-slate-950/35 p-4" aria-labelledby="direct-upload-heading" data-testid="direct-upload-form">
        <h3 id="direct-upload-heading" class="text-xs font-semibold uppercase tracking-wider text-slate-200">
            {{ t('directProjects.uploadHeading') }}
        </h3>
        <form class="grid gap-3 sm:grid-cols-3" @submit.prevent="upload">
            <label class="flex flex-col gap-1 text-xs text-gray-400">
                {{ t('directProjects.versionLabel') }}
                <input v-model="version" type="text" maxlength="200" data-testid="direct-upload-version"
                    class="h-10 rounded-lg border border-gray-600/60 bg-slate-900/60 px-3 text-sm text-gray-100" />
            </label>
            <label class="flex flex-col gap-1 text-xs text-gray-400">
                {{ t('directProjects.sourceLabel') }}
                <input v-model="source" type="text" maxlength="100" data-testid="direct-upload-source"
                    :placeholder="t('directProjects.sourcePlaceholder')"
                    class="h-10 rounded-lg border border-gray-600/60 bg-slate-900/60 px-3 text-sm text-gray-100" />
            </label>
            <label class="flex flex-col gap-1 text-xs text-gray-400">
                {{ t('directProjects.fileLabel') }}
                <input type="file" accept=".json,application/json" data-testid="direct-upload-file" @change="onFile"
                    class="text-sm text-gray-300" />
            </label>
            <div class="sm:col-span-3">
                <button type="submit" data-testid="direct-upload-submit" :disabled="busy || !complete"
                    class="h-10 rounded-lg border border-gray-600/50 bg-slate-950/35 px-4 text-xs font-semibold uppercase tracking-wider text-slate-200 hover:bg-slate-900/55 disabled:opacity-50">
                    {{ t('directProjects.upload') }}
                </button>
            </div>
        </form>
        <p v-if="error" role="alert" class="text-sm text-red-300">{{ error }}</p>
    </section>
</template>
