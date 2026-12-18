<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { createAutomationToken, getDirectProjects } from '../lib/api'
import type { CreatedAutomationToken } from '../lib/api'
import { apiErrorDetail } from '../lib/apiError'
import MembershipPicker from './MembershipPicker.vue'

// The server accepts at most this many projects for one token.
const MAX_PROJECTS = 50

const props = defineProps<{
    /** The automation users a token can be created for. */
    users: string[]
    defaultExpiryDays: number
    maxExpiryDays: number
}>()
const emit = defineEmits<{ created: [token: CreatedAutomationToken] }>()
const { t } = useI18n()

const username = ref(props.users[0] ?? '')
const name = ref('')
const projects = ref<string[]>([])
const rootKey = ref('')
const expiresInDays = ref(props.defaultExpiryDays)
const creating = ref(false)
const createError = ref('')

// null until the list has been loaded.
const directProjects = ref<string[] | null>(null)
const projectsError = ref('')

const loadDirectProjects = async () => {
    projectsError.value = ''
    try {
        directProjects.value = await getDirectProjects()
    } catch (err) {
        projectsError.value = apiErrorDetail(err, t('automation.projectsFailed'))
    }
}

// The chosen user can leave the list when the panel is refreshed.
watch(() => props.users, users => {
    if (!users.includes(username.value)) username.value = users[0] ?? ''
})

const tooManyProjects = computed(() => projects.value.length > MAX_PROJECTS)
const expiryValid = computed(() =>
    Number.isInteger(expiresInDays.value) && expiresInDays.value >= 1 && expiresInDays.value <= props.maxExpiryDays)
const canCreate = computed(() =>
    Boolean(username.value) && name.value.trim().length > 0
    && rootKey.value.trim().length > 0
    && projects.value.length > 0 && !tooManyProjects.value && expiryValid.value)

const create = async () => {
    if (!canCreate.value || creating.value) return
    creating.value = true
    createError.value = ''
    try {
        const token = await createAutomationToken({
            username: username.value,
            name: name.value.trim(),
            projects: projects.value,
            root_key: rootKey.value.trim(),
            expires_in_days: expiresInDays.value,
        })
        name.value = ''
        projects.value = []
        rootKey.value = ''
        emit('created', token)
    } catch (err) {
        createError.value = apiErrorDetail(err, t('automation.createFailed'))
    } finally {
        creating.value = false
    }
}

onMounted(loadDirectProjects)
</script>

<template>
    <form class="rounded border border-gray-700 bg-gray-900/40 p-4" data-testid="automation-token-form" @submit.prevent="create">
        <h4 class="mb-3 text-xs font-bold uppercase text-gray-500">{{ t('automation.newToken') }}</h4>
        <div class="grid gap-4 md:grid-cols-2">
            <label class="block text-sm text-gray-300">
                {{ t('automation.user') }}
                <select
                    v-model="username"
                    class="mt-1 w-full rounded border border-gray-600 bg-gray-900 px-3 py-2 text-sm text-gray-100"
                    data-testid="automation-token-user"
                >
                    <option v-for="user in users" :key="user" :value="user">{{ user }}</option>
                </select>
            </label>
            <label class="block text-sm text-gray-300">
                {{ t('automation.name') }}
                <input
                    v-model="name"
                    type="text"
                    maxlength="100"
                    :placeholder="t('automation.nameExample')"
                    class="mt-1 w-full rounded border border-gray-600 bg-gray-900 px-3 py-2 text-sm text-gray-100"
                    data-testid="automation-token-name"
                />
            </label>
            <div class="text-sm text-gray-300" data-testid="automation-token-projects">
                {{ t('automation.projects') }}
                <p v-if="projectsError" role="alert" class="mt-1 text-sm text-red-400">
                    {{ projectsError }}
                    <button type="button" class="ml-2 underline" data-testid="automation-projects-retry" @click="loadDirectProjects">
                        {{ t('automation.refresh') }}
                    </button>
                </p>
                <p v-else-if="directProjects?.length === 0" class="mt-1 text-xs text-gray-400" data-testid="automation-no-projects">
                    {{ t('automation.noProjects') }}
                </p>
                <template v-else-if="directProjects">
                    <MembershipPicker v-model="projects" class="mt-1" hide-label :options="directProjects" :label="t('automation.projects')" />
                    <span class="mt-1 block text-xs text-gray-500" data-testid="automation-token-chosen">
                        {{ projects.length ? t('automation.projectsChosen', { projects: projects.join(', ') }) : t('automation.projectsHelp') }}
                    </span>
                    <span v-if="tooManyProjects" role="alert" class="mt-1 block text-xs text-red-400">
                        {{ t('automation.tooManyProjects', { count: MAX_PROJECTS }) }}
                    </span>
                </template>
            </div>
            <label class="block text-sm text-gray-300">
                {{ t('automation.rootKey') }}
                <input v-model="rootKey" type="text" maxlength="200" required
                    class="mt-1 w-full rounded border border-gray-600 bg-gray-900 px-3 py-2 text-sm text-gray-100"
                    data-testid="automation-token-root" />
                <span class="mt-1 block text-xs text-gray-500">{{ t('automation.rootKeyHelp') }}</span>
            </label>
            <label class="block text-sm text-gray-300">
                {{ t('automation.expiresAfter') }}
                <input
                    v-model.number="expiresInDays"
                    type="number"
                    min="1"
                    :max="maxExpiryDays"
                    class="mt-1 w-full rounded border border-gray-600 bg-gray-900 px-3 py-2 text-sm text-gray-100"
                    data-testid="automation-token-expiry"
                />
                <span class="mt-1 block text-xs text-gray-500">{{ t('automation.expiryRange', { days: maxExpiryDays }) }}</span>
            </label>
        </div>
        <p v-if="createError" role="alert" class="mt-4 text-sm text-red-400" data-testid="automation-token-error">{{ createError }}</p>
        <button
            type="submit"
            :disabled="!canCreate || creating"
            class="mt-4 rounded bg-blue-600 px-4 py-2 text-sm font-bold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
            data-testid="automation-token-create"
        >
            {{ t(creating ? 'automation.creating' : 'automation.create') }}
        </button>
    </form>
</template>
