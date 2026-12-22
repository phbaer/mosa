<script setup lang="ts">
import { computed, inject, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { createDirectProject } from '../lib/api'
import { apiErrorDetail } from '../lib/apiError'

// Creates a direct project (ADR 0038, sysadmin only). Direct projects are not
// listed here: they appear on the dashboard as ordinary project cards, and the
// card holds their configuration. The parent reloads on `created`. Everyone
// else reads who can create one, so the section is not a heading without a use.
const emit = defineEmits<{ created: [name: string] }>()
const { t } = useI18n()
const user = inject<any>('user', { role: 'ANALYST' })
const isAdmin = computed(() => (user?.value ?? user)?.sysadmin === true)

const error = ref('')
const notice = ref('')
const name = ref('')
const busy = ref(false)

async function create() {
    const value = name.value.trim()
    if (!value || busy.value) return
    busy.value = true
    error.value = ''
    notice.value = ''
    try {
        await createDirectProject(value)
        notice.value = t('directProjects.created', { name: value })
        name.value = ''
        emit('created', value)
    } catch (e) {
        error.value = apiErrorDetail(e, t('directProjects.createFailed'))
    } finally {
        busy.value = false
    }
}
</script>

<template>
    <section class="space-y-3" data-testid="direct-projects-panel" :aria-labelledby="'direct-projects-heading'">
        <h2 id="direct-projects-heading" class="text-xs font-bold uppercase tracking-wider text-gray-400">
            {{ t('directProjects.heading') }}
        </h2>
        <p class="text-sm text-gray-400">{{ t('directProjects.intro') }}</p>

        <form v-if="isAdmin" class="flex flex-wrap items-end gap-3" @submit.prevent="create">
            <label class="flex min-w-64 flex-1 flex-col gap-1 text-xs text-gray-400">
                {{ t('directProjects.nameLabel') }}
                <input v-model="name" type="text" maxlength="200" data-testid="direct-project-name"
                    :placeholder="t('directProjects.namePlaceholder')"
                    class="h-10 rounded-lg border border-gray-600/60 bg-slate-900/60 px-3 text-sm text-gray-100" />
            </label>
            <button type="submit" data-testid="direct-project-create" :disabled="busy || !name.trim()"
                class="h-10 rounded-lg border border-gray-600/50 bg-slate-950/35 px-4 text-xs font-semibold uppercase tracking-wider text-slate-200 hover:bg-slate-900/55 disabled:opacity-50">
                {{ t('directProjects.create') }}
            </button>
        </form>
        <p v-else class="text-sm text-gray-500" data-testid="direct-projects-admin-only">{{ t('directProjects.adminOnly') }}</p>

        <p v-if="notice" role="status" class="text-sm text-emerald-300">{{ notice }}</p>
        <p v-if="error" role="alert" class="text-sm text-red-300">{{ error }}</p>
    </section>
</template>
