<script setup lang="ts">
// Groups from the identity provider that grant access (ADR 0042 step 2).
// mosa reads the groups claim at sign-in; a granted group admits its
// members with its role, never as system administrators.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
    grantGroupAccess,
    removeGroupAccess,
    type AccessGroups,
    type AccessOverview,
    type AccessRole,
} from '../lib/api'

const props = defineProps<{ groups: AccessGroups; disabled?: boolean }>()
const emit = defineEmits<{ changed: [overview: AccessOverview] }>()
const { t, locale } = useI18n()

const ROLES: AccessRole[] = ['ANALYST', 'REVIEWER']
const busy = ref(false)
const error = ref('')
const newGroup = ref('')
const newRole = ref<AccessRole>('ANALYST')
const removing = ref<string | null>(null)
const format = computed(() => new Intl.DateTimeFormat(locale.value, { dateStyle: 'medium', timeStyle: 'short' }))
const roleLabel = (role: AccessRole) => t(role === 'REVIEWER' ? 'access.roleReviewer' : 'access.roleAnalyst')
// Seen groups without a grant, offered when naming a new one.
const suggestions = computed(() => {
    const granted = new Set(props.groups.grants.map((grant) => grant.group))
    return props.groups.seen.filter((seen) => !granted.has(seen.group))
})

async function run(action: () => Promise<AccessOverview>) {
    busy.value = true
    error.value = ''
    try {
        emit('changed', await action())
        return true
    } catch (err: any) {
        error.value = err?.response?.data?.detail || t('access.failed')
        return false
    } finally {
        busy.value = false
    }
}

async function grant() {
    const group = newGroup.value.trim()
    if (!group) return
    if (await run(() => grantGroupAccess(group, newRole.value))) newGroup.value = ''
}

const changeRole = (group: string, role: AccessRole) => run(() => grantGroupAccess(group, role))

async function confirmRemove(group: string) {
    if (await run(() => removeGroupAccess(group))) removing.value = null
}
</script>

<template>
    <section class="mb-6 rounded-lg border border-gray-700 p-3" data-testid="access-groups" :aria-label="t('access.groupsTitle')">
        <h4 class="mb-1 text-sm font-semibold">{{ t('access.groupsTitle') }}</h4>
        <p v-if="groups.claim" class="mb-3 text-sm text-gray-400">{{ t('access.groupsHelp', { claim: groups.claim }) }}</p>
        <p v-else class="mb-3 rounded border border-amber-400/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-100" data-testid="access-groups-off">
            {{ t('access.groupsOff') }}
        </p>
        <p v-if="error" role="alert" class="mb-2 text-sm text-red-300" data-testid="access-groups-error">{{ error }}</p>
        <p v-if="!groups.grants.length" class="mb-3 text-sm text-gray-400">{{ t('access.groupsNone') }}</p>
        <ul v-else class="mb-3 space-y-2">
            <li v-for="grant in groups.grants" :key="grant.group" class="flex flex-wrap items-center gap-2 text-sm" data-testid="access-group">
                <span class="min-w-0 break-all font-semibold">{{ grant.group }}</span>
                <select :value="grant.role" :aria-label="t('access.groupRole') + ' · ' + grant.group" class="rounded border px-1 py-0.5"
                    :disabled="busy || disabled" @change="changeRole(grant.group, ($event.target as HTMLSelectElement).value as AccessRole)">
                    <option v-for="role in ROLES" :key="role" :value="role">{{ roleLabel(role) }}</option>
                </select>
                <details class="text-xs text-gray-400">
                    <summary class="cursor-pointer">{{ t('access.groupMembers', grant.members.length) }}</summary>
                    <span class="break-all">{{ grant.members.join(', ') }}</span>
                </details>
                <span class="text-xs text-gray-400">{{ t('access.groupGrantedBy', { by: grant.granted_by, at: format.format(new Date(grant.granted_at)) }) }}</span>
                <span class="ml-auto">
                    <button v-if="removing !== grant.group" type="button" class="text-red-300 underline" :disabled="busy || disabled"
                        @click="removing = grant.group">{{ t('access.removeGroup') }}</button>
                </span>
                <div v-if="removing === grant.group" class="flex w-full flex-wrap items-center gap-2" role="group">
                    <span class="text-xs">{{ t('access.removeGroupConfirm', { group: grant.group }) }}</span>
                    <button type="button" class="rounded bg-red-800 px-2 py-0.5" :disabled="busy" @click="confirmRemove(grant.group)">{{ t('access.removeGroupButton') }}</button>
                    <button type="button" class="underline" @click="removing = null">{{ t('common.cancel') }}</button>
                </div>
            </li>
        </ul>
        <div class="flex flex-wrap items-end gap-2 text-sm" role="group" :aria-label="t('access.grantGroup')">
            <label class="flex flex-col gap-1">
                <span class="text-xs text-gray-400">{{ t('access.groupName') }}</span>
                <input v-model="newGroup" list="access-group-suggestions" maxlength="256" class="rounded border px-2 py-0.5" data-testid="access-group-name"
                    @keydown.enter.prevent="grant" />
            </label>
            <datalist id="access-group-suggestions">
                <option v-for="seen in suggestions" :key="seen.group" :value="seen.group">{{ t('access.groupMembers', seen.members) }}</option>
            </datalist>
            <label class="flex flex-col gap-1">
                <span class="text-xs text-gray-400">{{ t('access.groupRole') }}</span>
                <select v-model="newRole" class="rounded border px-1 py-0.5">
                    <option v-for="role in ROLES" :key="role" :value="role">{{ roleLabel(role) }}</option>
                </select>
            </label>
            <button type="button" class="rounded border px-2 py-0.5" :disabled="busy || disabled || !newGroup.trim()" @click="grant">{{ t('access.grantGroup') }}</button>
        </div>
    </section>
</template>
