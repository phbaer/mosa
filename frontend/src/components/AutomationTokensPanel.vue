<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Copy, KeyRound, RefreshCw } from '@lucide/vue'
import { useI18n } from 'vue-i18n'
import { listAutomationTokens, revokeAutomationToken } from '../lib/api'
import type { AccessTokenInfo, AutomationTokenListing, CreatedAutomationToken } from '../lib/api'
import { apiErrorDetail } from '../lib/apiError'
import AutomationTokenForm from './AutomationTokenForm.vue'
import AutomationUserTokens from './AutomationUserTokens.vue'

// Automation users are marked on the User Roles tab; the empty state leads there.
const emit = defineEmits<{ 'open-user-roles': [] }>()
const { t } = useI18n()

const listing = ref<AutomationTokenListing | null>(null)
const usernames = computed(() => listing.value?.users.map(user => user.username) ?? [])
const loading = ref(false)
const error = ref('')
// The token created last. Its plain value exists only here, until the panel is left.
const created = ref<CreatedAutomationToken | null>(null)
const copied = ref(false)
const revoking = ref('')

const load = async () => {
    loading.value = true
    error.value = ''
    try {
        listing.value = await listAutomationTokens()
    } catch (err) {
        error.value = apiErrorDetail(err, t('automation.loadFailed'))
    } finally {
        loading.value = false
    }
}

const showCreated = (token: CreatedAutomationToken) => {
    created.value = token
    copied.value = false
    void load()
}

const copyToken = async () => {
    if (!created.value) return
    try {
        await navigator.clipboard.writeText(created.value.token)
        copied.value = true
    } catch {
        error.value = t('automation.copyFailed')
    }
}

const revoke = async (username: string, token: AccessTokenInfo) => {
    if (!window.confirm(t('automation.confirmRevoke', { name: token.name, user: username }))) return
    revoking.value = token.id
    try {
        await revokeAutomationToken(token.id)
        await load()
    } catch (err) {
        error.value = apiErrorDetail(err, t('automation.revokeFailed'))
    } finally {
        revoking.value = ''
    }
}

onMounted(load)
</script>

<template>
    <div class="rounded-lg border border-gray-700 bg-gray-800 p-6 shadow-lg" data-testid="automation-tokens-panel">
        <div class="mb-4 flex items-start justify-between gap-4">
            <div>
                <h3 class="flex items-center gap-2 text-xl font-bold text-gray-200">
                    <KeyRound :size="18" aria-hidden="true" />
                    {{ t('automation.title') }}
                </h3>
                <p class="mt-1 text-sm text-gray-400">{{ t('automation.intro') }}</p>
            </div>
            <button
                type="button"
                class="inline-flex items-center gap-2 rounded border border-gray-600 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-700 disabled:opacity-50"
                :disabled="loading"
                data-testid="automation-refresh"
                @click="load"
            >
                <RefreshCw :size="14" :class="{ 'animate-spin': loading }" aria-hidden="true" />
                {{ t('automation.refresh') }}
            </button>
        </div>

        <div v-if="error" role="alert" class="mb-4 rounded border border-red-800 bg-red-900/30 p-3 text-sm text-red-400">
            {{ error }}
        </div>

        <p v-if="loading && !listing" class="text-sm text-gray-400" data-testid="automation-loading">{{ t('automation.loading') }}</p>

        <div
            v-else-if="listing && !listing.enabled"
            class="rounded border border-gray-700 bg-gray-900/40 p-4 text-sm text-gray-300"
            data-testid="automation-tokens-disabled"
        >
            {{ t('automation.disabled') }}
            <code class="text-blue-300">MOSA_ACCESS_TOKENS_ENABLED=true</code>.
        </div>

        <div
            v-else-if="listing && listing.users.length === 0"
            class="rounded border border-gray-700 bg-gray-900/40 p-4 text-sm text-gray-300"
            data-testid="automation-no-users"
        >
            {{ t('automation.noUsers') }}
            <button type="button" class="ml-2 text-blue-300 underline" data-testid="automation-open-user-roles" @click="emit('open-user-roles')">
                {{ t('automation.openUserRoles') }}
            </button>
        </div>

        <div v-else-if="listing" class="space-y-6">
            <section v-if="created" class="rounded border border-green-800 bg-green-900/20 p-4" data-testid="automation-created-token">
                <h4 class="text-sm font-semibold text-green-300">
                    {{ t('automation.created', { name: created.name, user: created.username }) }}
                </h4>
                <p class="mt-1 text-xs text-gray-300">{{ t('automation.copyNow') }}</p>
                <div class="mt-3 flex items-center gap-2">
                    <code class="flex-1 break-all rounded bg-gray-900 p-2 text-xs text-green-200" data-testid="automation-created-value">{{ created.token }}</code>
                    <button
                        type="button"
                        class="inline-flex items-center gap-1 rounded bg-green-700 px-3 py-2 text-xs font-semibold text-white hover:bg-green-600"
                        data-testid="automation-copy-token"
                        @click="copyToken"
                    >
                        <Copy :size="14" aria-hidden="true" />
                        {{ t(copied ? 'automation.copied' : 'automation.copy') }}
                    </button>
                </div>
            </section>

            <AutomationTokenForm
                :users="usernames"
                :default-expiry-days="listing.default_expiry_days"
                :max-expiry-days="listing.max_expiry_days"
                @created="showCreated"
            />

            <AutomationUserTokens
                v-for="user in listing.users"
                :key="user.username"
                :user="user"
                :revoking="revoking"
                @revoke="token => revoke(user.username, token)"
            />
        </div>
    </div>
</template>
