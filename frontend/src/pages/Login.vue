<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { login } from '../lib/api'
import { useI18n } from 'vue-i18n'
import AppearanceToggle from '../components/AppearanceToggle.vue'
import LocaleSelector from '../components/LocaleSelector.vue'
import MosaWordmark from '../components/MosaWordmark.vue'
import meloImage from '../../../data/melo-mascot.svg'

const route = useRoute()
const { t } = useI18n()
const sessionExpired = computed(() => route.query.expired === '1')
</script>

<template>
    <div class="min-h-screen flex items-center justify-center font-sans">
        <div class="fixed right-4 top-4 z-10 flex items-center gap-3">
            <LocaleSelector />
            <AppearanceToggle />
        </div>
        <div data-testid="login-card" class="bg-gray-800 p-8 rounded-lg shadow-xl w-[400px] border border-gray-700">
            <div class="text-center mb-8">
                <h1>
                    <MosaWordmark class="mx-auto text-5xl text-[color:var(--mosa-ink)]" data-testid="login-logo" />
                </h1>
            </div>
            
            <div class="mb-6 flex items-center gap-3">
                <img
                    :src="meloImage"
                    alt="Melo, the mosa mosasaur companion"
                    class="h-24 w-24 shrink-0 object-contain"
                    data-testid="login-melo"
                />
                <div class="min-w-0 space-y-2">
                    <p class="text-sm font-semibold leading-5 text-gray-100">{{ t('login.welcome') }}</p>
                </div>
            </div>
            <div class="space-y-6">
                <p
                    v-if="sessionExpired"
                    class="rounded border border-amber-400/30 bg-amber-500/10 px-3 py-2 text-sm text-amber-100"
                    role="status"
                >
                    {{ t('login.sessionExpired') }}
                </p>
                <button 
                    @click="login()"
                    class="w-full bg-blue-600 hover:bg-blue-700 text-white font-semibold py-3 px-4 rounded transition-all duration-200 shadow-lg shadow-blue-900/20 active:scale-[0.98] cursor-pointer"
                >
                    {{ t('login.signIn') }}
                </button>

                <div class="mt-8 pt-8 border-t border-gray-700 text-center">
                    <p class="text-xs text-gray-500 italic">{{ t('login.connected') }}</p>
                </div>
            </div>
        </div>
    </div>
</template>
