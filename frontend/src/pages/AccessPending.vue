<script setup lang="ts">
// Shown to a signed-in user who has no access to mosa (ADR 0042): who they
// are signed in as, whether they wait or are blocked, and sign-out.
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import { getUserInfo, logout, type AccessState } from '../lib/api'
import AppearanceToggle from '../components/AppearanceToggle.vue'
import LocaleSelector from '../components/LocaleSelector.vue'
import MosaWordmark from '../components/MosaWordmark.vue'

const { t } = useI18n()
const router = useRouter()
const username = ref('')
const state = ref<AccessState>('pending')

onMounted(async () => {
    try {
        const user = await getUserInfo()
        if (!user.access || user.access === 'granted') {
            await router.replace('/')
            return
        }
        username.value = user.username
        state.value = user.access
    } catch {
        await router.replace('/login')
    }
})
</script>

<template>
    <div class="min-h-screen flex items-center justify-center font-sans">
        <div class="fixed right-4 top-4 z-10 flex items-center gap-3">
            <LocaleSelector />
            <AppearanceToggle />
        </div>
        <main data-testid="access-pending" class="bg-gray-800 p-8 rounded-lg shadow-xl w-[440px] max-w-[calc(100vw-2rem)] border border-gray-700">
            <MosaWordmark class="mx-auto mb-6 block text-4xl text-[color:var(--mosa-ink)]" />
            <h1 class="mb-3 text-lg font-semibold text-gray-100">
                {{ state === 'blocked' ? t('access.blockedTitle') : t('access.pendingTitle') }}
            </h1>
            <template v-if="username">
                <p class="mb-2 text-sm text-gray-300" data-testid="access-pending-body">
                    {{ state === 'blocked' ? t('access.blockedBody', { username }) : t('access.pendingBody', { username }) }}
                </p>
                <p class="mb-6 text-sm text-gray-400">
                    {{ state === 'blocked' ? t('access.blockedHint') : t('access.pendingHint') }}
                </p>
            </template>
            <button
                type="button"
                class="w-full rounded bg-blue-600 px-4 py-2 font-semibold text-white hover:bg-blue-700"
                data-testid="access-pending-sign-out"
                @click="logout()"
            >
                {{ t('access.signOut') }}
            </button>
        </main>
    </div>
</template>
