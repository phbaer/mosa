<script setup lang="ts">
import { projectLabelOfId } from '../lib/projectNames'
import { computed, onMounted, ref } from 'vue'
import { Copy, KeyRound, RefreshCw, Trash2 } from '@lucide/vue'
import { useI18n } from 'vue-i18n'
import {
    createAccessToken,
    getMcpEndpointUrl,
    listAccessTokenAudit,
    listAccessTokens,
    revokeAccessToken,
} from '../lib/api'
import type { AccessTokenAuditEntry, AccessTokenInfo, AccessTokenListing } from '../lib/api'
import { tokenStatus } from '../lib/accessTokens'

const props = defineProps<{ isReviewer: boolean }>()
const { t, locale } = useI18n()

const listing = ref<AccessTokenListing | null>(null)
const audit = ref<AccessTokenAuditEntry[]>([])
const loading = ref(false)
const error = ref('')

const name = ref('')
const allowWrite = ref(false)
const expiresInDays = ref(90)
const creating = ref(false)
const createdToken = ref('')
const createdName = ref('')
const copied = ref(false)
const revoking = ref('')

const mcpUrl = getMcpEndpointUrl()

const errorMessage = (err: any, fallback: string): string =>
    err?.response?.data?.detail || err?.message || fallback

const formatDate = (value: string | null): string =>
    value ? new Intl.DateTimeFormat(locale.value, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)) : t('tokens.never')

const canCreate = computed(() =>
    name.value.trim().length > 0
    && Number.isInteger(expiresInDays.value)
    && expiresInDays.value >= 1
    && expiresInDays.value <= (listing.value?.max_expiry_days ?? 365),
)

const load = async () => {
    loading.value = true
    error.value = ''
    try {
        listing.value = await listAccessTokens()
        audit.value = listing.value.enabled ? await listAccessTokenAudit() : []
    } catch (err: any) {
        error.value = errorMessage(err, t('tokens.loadFailed'))
    } finally {
        loading.value = false
    }
}

const create = async () => {
    if (!canCreate.value || creating.value) return
    creating.value = true
    error.value = ''
    createdToken.value = ''
    copied.value = false
    try {
        const created = await createAccessToken({
            name: name.value.trim(),
            scopes: allowWrite.value ? ['read', 'write'] : ['read'],
            expires_in_days: expiresInDays.value,
        })
        createdToken.value = created.token
        createdName.value = created.name
        name.value = ''
        allowWrite.value = false
        await load()
    } catch (err: any) {
        error.value = errorMessage(err, t('tokens.createFailed'))
    } finally {
        creating.value = false
    }
}

const copyToken = async () => {
    try {
        await navigator.clipboard.writeText(createdToken.value)
        copied.value = true
    } catch {
        error.value = t('tokens.copyFailed')
    }
}

const revoke = async (token: AccessTokenInfo) => {
    if (!window.confirm(t('tokens.confirmRevoke', { name: token.name }))) return
    revoking.value = token.id
    error.value = ''
    try {
        await revokeAccessToken(token.id)
        await load()
    } catch (err: any) {
        error.value = errorMessage(err, t('tokens.revokeFailed'))
    } finally {
        revoking.value = ''
    }
}

const auditTarget = (entry: AccessTokenAuditEntry): string => {
    const target = entry.target || {}
    // The entry names the project by its ID; the list shows its label.
    const project = typeof target.project === 'string' ? projectLabelOfId(target.project) : ''
    return [project, target.vulnerability, target.team]
        .filter((part) => typeof part === 'string' && part)
        .join(' · ')
}

onMounted(load)
</script>

<template>
    <div class="bg-gray-800 rounded-lg p-6 border border-gray-700 shadow-lg" data-testid="access-tokens-panel">
        <div class="mb-4 flex items-start justify-between gap-4">
            <div>
                <h3 class="text-xl font-bold text-gray-200 flex items-center gap-2">
                    <KeyRound :size="18" aria-hidden="true" />
                    {{ t('tokens.title') }}
                </h3>
                <p class="mt-1 text-sm text-gray-400">
                    {{ t('tokens.description') }}
                </p>
            </div>
            <button
                type="button"
                class="inline-flex items-center gap-2 rounded border border-gray-600 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-700 disabled:opacity-50"
                :disabled="loading"
                @click="load"
            >
                <RefreshCw :size="14" :class="{ 'animate-spin': loading }" aria-hidden="true" />
                {{ t('tokens.refresh') }}
            </button>
        </div>

        <div v-if="error" role="alert" class="mb-4 p-3 bg-red-900/30 border border-red-800 text-red-400 rounded text-sm">
            {{ error }}
        </div>

        <p v-if="loading && !listing" class="text-sm text-gray-400">{{ t('tokens.loading') }}</p>

        <div
            v-else-if="listing && !listing.enabled"
            class="p-4 rounded border border-gray-700 bg-gray-900/40 text-sm text-gray-300"
            data-testid="access-tokens-disabled"
        >
            {{ t('tokens.disabled') }}
            <code class="text-blue-300">MOSA_ACCESS_TOKENS_ENABLED=true</code>.
        </div>

        <template v-else-if="listing">
            <section class="mb-6 rounded border border-gray-700 bg-gray-900/40 p-4">
                <h4 class="text-xs font-bold uppercase text-gray-500 mb-2">{{ t('tokens.endpoint') }}</h4>
                <code class="block break-all text-sm text-blue-300" data-testid="mcp-url">{{ mcpUrl }}</code>
                <p class="mt-2 text-xs text-gray-400">
                    {{ t('tokens.endpointHelp') }}
                    <code>Authorization: Bearer &lt;token&gt;</code>.
                </p>
            </section>

            <section
                v-if="createdToken"
                class="mb-6 rounded border border-green-800 bg-green-900/20 p-4"
                data-testid="created-token"
            >
                <h4 class="text-sm font-semibold text-green-300">{{ t('tokens.tokenCreated', { name: createdName }) }}</h4>
                <p class="mt-1 text-xs text-gray-300">
                    {{ t('tokens.copyNow') }}
                </p>
                <div class="mt-3 flex items-center gap-2">
                    <code class="flex-1 break-all rounded bg-gray-900 p-2 text-xs text-green-200">{{ createdToken }}</code>
                    <button
                        type="button"
                        class="inline-flex items-center gap-1 rounded bg-green-700 px-3 py-2 text-xs font-semibold text-white hover:bg-green-600"
                        @click="copyToken"
                    >
                        <Copy :size="14" aria-hidden="true" />
                        {{ t(copied ? 'tokens.copied' : 'tokens.copy') }}
                    </button>
                </div>
            </section>

            <form class="mb-6 rounded border border-gray-700 bg-gray-900/40 p-4" @submit.prevent="create">
                <h4 class="text-xs font-bold uppercase text-gray-500 mb-3">{{ t('tokens.newToken') }}</h4>
                <div class="grid gap-4 md:grid-cols-[2fr_1fr]">
                    <label class="block text-sm text-gray-300">
                        {{ t('tokens.name') }}
                        <input
                            v-model="name"
                            type="text"
                            maxlength="100"
                            :placeholder="t('tokens.nameExample')"
                            class="mt-1 w-full rounded border border-gray-600 bg-gray-900 px-3 py-2 text-sm text-gray-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                            data-testid="token-name"
                        />
                        <span class="mt-1 block text-xs text-gray-500">
                            {{ t('tokens.nameHelp') }}
                        </span>
                    </label>
                    <label class="block text-sm text-gray-300">
                        {{ t('tokens.expiresAfter') }}
                        <input
                            v-model.number="expiresInDays"
                            type="number"
                            min="1"
                            :max="listing.max_expiry_days"
                            class="mt-1 w-full rounded border border-gray-600 bg-gray-900 px-3 py-2 text-sm text-gray-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                            data-testid="token-expiry"
                        />
                        <span class="mt-1 block text-xs text-gray-500">{{ t('tokens.expiryRange', { days: listing.max_expiry_days }) }}</span>
                    </label>
                </div>
                <label class="mt-4 flex items-start gap-2 text-sm text-gray-300">
                    <input v-model="allowWrite" type="checkbox" class="mt-1" data-testid="token-write" />
                    <span>
                        {{ t('tokens.allowWriting') }}
                        <span class="block text-xs text-gray-500">
                            {{ t('tokens.writeHelp') }}
                        </span>
                    </span>
                </label>
                <button
                    type="submit"
                    :disabled="!canCreate || creating"
                    class="mt-4 rounded bg-blue-600 px-4 py-2 text-sm font-bold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
                    data-testid="token-create"
                >
                    {{ t(creating ? 'tokens.creating' : 'tokens.create') }}
                </button>
            </form>

            <section class="mb-6">
                <h4 class="text-xs font-bold uppercase text-gray-500 mb-2">{{ t('tokens.yourTokens') }}</h4>
                <p v-if="listing.tokens.length === 0" class="text-sm text-gray-400" data-testid="tokens-empty">
                    {{ t('tokens.noTokens') }}
                </p>
                <div v-else class="overflow-x-auto">
                    <table class="w-full text-left text-sm text-gray-300">
                        <thead class="text-xs uppercase text-gray-500">
                            <tr>
                                <th class="py-2 pr-4">{{ t('tokens.name') }}</th>
                                <th class="py-2 pr-4">{{ t('tokens.access') }}</th>
                                <th class="py-2 pr-4">{{ t('tokens.status') }}</th>
                                <th class="py-2 pr-4">{{ t('tokens.lastUsed') }}</th>
                                <th class="py-2 pr-4">{{ t('tokens.expires') }}</th>
                                <th class="py-2"><span class="sr-only">{{ t('tokens.actions') }}</span></th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr
                                v-for="token in listing.tokens"
                                :key="token.id"
                                class="border-t border-gray-700"
                                data-testid="token-row"
                            >
                                <td class="py-2 pr-4 font-medium text-gray-100">{{ token.name }}</td>
                                <td class="py-2 pr-4">
                                    {{ t(token.scopes.includes('write') ? 'tokens.readAndDraft' : 'tokens.readOnly') }}
                                </td>
                                <td class="py-2 pr-4">
                                    <span
                                        :class="tokenStatus(token) === 'active' ? 'text-green-400' : 'text-gray-500'"
                                    >{{ t(`tokens.${tokenStatus(token)}`) }}</span>
                                </td>
                                <td class="py-2 pr-4">{{ formatDate(token.last_used_at) }}</td>
                                <td class="py-2 pr-4">{{ formatDate(token.expires_at) }}</td>
                                <td class="py-2 text-right">
                                    <button
                                        v-if="tokenStatus(token) === 'active'"
                                        type="button"
                                        class="inline-flex items-center gap-1 rounded border border-red-800 px-2 py-1 text-xs text-red-300 hover:bg-red-900/40 disabled:opacity-50"
                                        :disabled="revoking === token.id"
                                        :aria-label="t('tokens.revokeAria', { name: token.name })"
                                        data-testid="token-revoke"
                                        @click="revoke(token)"
                                    >
                                        <Trash2 :size="12" aria-hidden="true" />
                                        {{ t(revoking === token.id ? 'tokens.revoking' : 'tokens.revoke') }}
                                    </button>
                                </td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </section>

            <section>
                <h4 class="text-xs font-bold uppercase text-gray-500 mb-2">
                    {{ t(props.isReviewer ? 'tokens.recentAll' : 'tokens.recentMine') }}
                </h4>
                <p v-if="audit.length === 0" class="text-sm text-gray-400" data-testid="audit-empty">
                    {{ t('tokens.noAudit') }}
                </p>
                <div v-else class="overflow-x-auto">
                    <table class="w-full text-left text-sm text-gray-300">
                        <thead class="text-xs uppercase text-gray-500">
                            <tr>
                                <th class="py-2 pr-4">{{ t('tokens.when') }}</th>
                                <th class="py-2 pr-4">{{ t('tokens.user') }}</th>
                                <th class="py-2 pr-4">{{ t('tokens.token') }}</th>
                                <th class="py-2 pr-4">{{ t('tokens.change') }}</th>
                                <th class="py-2">{{ t('tokens.result') }}</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr
                                v-for="entry in audit"
                                :key="entry.id"
                                class="border-t border-gray-700"
                                data-testid="audit-row"
                            >
                                <td class="py-2 pr-4 whitespace-nowrap">{{ formatDate(entry.occurred_at) }}</td>
                                <td class="py-2 pr-4">{{ entry.username }}</td>
                                <td class="py-2 pr-4">{{ entry.agent }}</td>
                                <td class="py-2 pr-4">{{ auditTarget(entry) || entry.action }}</td>
                                <td class="py-2" :title="entry.detail">
                                    <span :class="entry.outcome === 'success' ? 'text-green-400' : 'text-amber-400'">
                                        {{ entry.outcome === 'success' ? t('tokens.success') : entry.outcome === 'failure' ? t('tokens.failure') : entry.outcome }}
                                    </span>
                                </td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </section>
        </template>
    </div>
</template>
