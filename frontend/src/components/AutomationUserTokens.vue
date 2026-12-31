<script setup lang="ts">
import { Trash2 } from '@lucide/vue'
import { useI18n } from 'vue-i18n'
import type { AccessTokenInfo, AutomationUserTokens } from '../lib/api'
import { tokenStatus, uploadProjects } from '../lib/accessTokens'
import { formatTimestamp } from '../lib/formatTimestamp'

defineProps<{
    user: AutomationUserTokens
    /** The id of the token that is being revoked, or ''. */
    revoking: string
}>()
const emit = defineEmits<{ revoke: [token: AccessTokenInfo] }>()
const { t, locale } = useI18n()

const lastUsed = (token: AccessTokenInfo) =>
    token.last_used_at ? formatTimestamp(token.last_used_at, locale.value) : t('automation.never')
</script>

<template>
    <section data-testid="automation-user">
        <h4 class="mb-2 text-xs font-bold uppercase text-gray-500">{{ t('automation.tokensOf', { user: user.username }) }}</h4>
        <p v-if="user.tokens.length === 0" class="text-sm text-gray-400" data-testid="automation-no-tokens">
            {{ t('automation.noTokens') }}
        </p>
        <div v-else class="overflow-x-auto">
            <table class="w-full text-left text-sm text-gray-300">
                <thead class="text-xs uppercase text-gray-500">
                    <tr>
                        <th class="py-2 pr-4">{{ t('automation.colName') }}</th>
                        <th class="py-2 pr-4">{{ t('automation.colProjects') }}</th>
                        <th class="py-2 pr-4">{{ t('automation.colStatus') }}</th>
                        <th class="py-2 pr-4">{{ t('automation.colCreated') }}</th>
                        <th class="py-2 pr-4">{{ t('automation.colExpires') }}</th>
                        <th class="py-2 pr-4">{{ t('automation.colLastUsed') }}</th>
                        <th class="py-2"><span class="sr-only">{{ t('automation.colActions') }}</span></th>
                    </tr>
                </thead>
                <tbody>
                    <tr v-for="token in user.tokens" :key="token.id" class="border-t border-gray-700 align-top" data-testid="automation-token-row">
                        <td class="py-2 pr-4 font-medium text-gray-100">{{ token.name }}</td>
                        <td class="py-2 pr-4" data-testid="automation-token-row-projects">
                            {{ uploadProjects(token).join(', ') }}
                            <code v-if="token.sbom_grants?.length" class="block break-all text-xs text-gray-400">
                                {{ [...new Set(token.sbom_grants.map(grant => grant.root ?? grant.root_key))].join(', ') }}
                            </code>
                            <span v-else class="block text-xs text-amber-300">{{ t('automation.legacyGrant') }}</span>
                        </td>
                        <td class="py-2 pr-4" data-testid="automation-token-status">
                            <span :class="tokenStatus(token) === 'active' ? 'text-green-400' : 'text-gray-500'">
                                {{ t(`automation.${tokenStatus(token)}`) }}
                            </span>
                        </td>
                        <td class="py-2 pr-4 whitespace-nowrap">{{ formatTimestamp(token.created_at, locale) }}</td>
                        <td class="py-2 pr-4 whitespace-nowrap">{{ formatTimestamp(token.expires_at, locale) }}</td>
                        <td class="py-2 pr-4 whitespace-nowrap">{{ lastUsed(token) }}</td>
                        <td class="py-2 text-right">
                            <button
                                v-if="tokenStatus(token) === 'active'"
                                type="button"
                                class="inline-flex items-center gap-1 rounded border border-red-800 px-2 py-1 text-xs text-red-300 hover:bg-red-900/40 disabled:opacity-50"
                                :disabled="revoking === token.id"
                                :aria-label="t('automation.revokeAria', { name: token.name })"
                                data-testid="automation-token-revoke"
                                @click="emit('revoke', token)"
                            >
                                <Trash2 :size="12" aria-hidden="true" />
                                {{ t(revoking === token.id ? 'automation.revoking' : 'automation.revoke') }}
                            </button>
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>
    </section>
</template>
