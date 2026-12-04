<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { ExternalLink, Info, Waves, X } from '@lucide/vue'
import ecosystemImage from '../../../docs/images/mosa-ecosystem.svg'
import meloImage from '../../../data/melo-mascot.svg'
import MosaDialogHeader from './MosaDialogHeader.vue'
import MosaWordmark from './MosaWordmark.vue'
import WhatsNewDialog from './WhatsNewDialog.vue'
import type { Release } from '../lib/whatsNew'

const props = defineProps<{
    version: string
    build: string
    backendRuntime?: string
    author?: string
    email?: string
    homepage?: string
    mainRepository?: string
    github?: string
    sbomBaseUrl: string
    currentVersion: string
    releases: Release[]
    whatsNewMode: 'major' | 'compact' | 'browse'
    whatsNewShown: Release[]
    whatsNewPreviousVersion?: string | null
    initialTab?: 'about' | 'whats-new'
}>()

const emit = defineEmits<{ (event: 'close'): void }>()
const activeTab = ref(props.initialTab ?? 'about')
const tabClass = (tab: 'about' | 'whats-new') => [
    'inline-flex items-center whitespace-nowrap border-b-2 px-4 py-2.5 text-xs font-semibold uppercase tracking-wider transition-colors',
    activeTab.value === tab ? 'border-blue-400 text-white' : 'border-transparent text-slate-400 hover:text-gray-100',
]
const dialog = ref<HTMLElement | null>(null)
let restoreFocus: HTMLElement | null = null

const focusables = () => Array.from(
    dialog.value?.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])',
    ) ?? [],
).filter(element => element.offsetParent !== null)

const onKeydown = (event: KeyboardEvent) => {
    if (event.key === 'Escape') {
        event.preventDefault()
        emit('close')
        return
    }
    if (event.key !== 'Tab') return
    const items = focusables()
    if (!items.length) return
    const active = document.activeElement
    if (event.shiftKey && (active === items[0] || !dialog.value?.contains(active))) {
        event.preventDefault()
        items.at(-1)?.focus()
    } else if (!event.shiftKey && (active === items.at(-1) || !dialog.value?.contains(active))) {
        event.preventDefault()
        items[0]?.focus()
    }
}

onMounted(async () => {
    restoreFocus = document.activeElement as HTMLElement | null
    document.addEventListener('keydown', onKeydown)
    await nextTick()
    dialog.value?.querySelector<HTMLElement>('[data-autofocus]')?.focus()
})

onBeforeUnmount(() => {
    document.removeEventListener('keydown', onKeydown)
    restoreFocus?.focus?.()
})

</script>

<template>
    <div
        class="fixed inset-0 mosa-modal-overlay z-[10000] flex items-center justify-center p-3 sm:p-6"
        data-testid="about-backdrop"
        @click.self="emit('close')"
    >
        <section
            ref="dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="about-mosa-title"
            data-testid="about-dialog"
            class="flex h-[min(60rem,94vh)] w-full max-w-5xl flex-col overflow-hidden rounded-2xl border border-gray-600/50 bg-gray-800 text-gray-100 shadow-2xl"
        >
            <MosaDialogHeader
                :title="activeTab === 'about' ? 'About mosa' : 'What\'s new'"
                :step="activeTab === 'about' ? 'A clearer way through vulnerability findings' : `Release notes · mosa ${version || '—'}`"
                :subtitle="activeTab === 'about' ? 'Make sense of the stream.' : 'Recent changes, improvements, and fixes.'"
                title-id="about-mosa-title"
                title-test-id="about-title"
                :icon="activeTab === 'about' ? Info : Waves"
                tone="river"
            >
                <template #actions>
                    <button
                        type="button"
                        class="inline-flex h-9 w-9 items-center justify-center rounded-lg text-gray-300 transition hover:bg-gray-700 hover:text-white focus-visible:outline focus-visible:outline-2 focus-visible:outline-[var(--mosa-action)]"
                        aria-label="Close about mosa"
                        data-autofocus
                        data-testid="about-close"
                        @click="emit('close')"
                    >
                        <X :size="18" aria-hidden="true" />
                    </button>
                </template>
            </MosaDialogHeader>

            <div class="flex shrink-0 items-end border-b border-gray-700/70 px-4 sm:px-6" role="tablist" aria-label="About mosa">
                <button
                    type="button"
                    role="tab"
                    id="about-tab"
                    aria-controls="about-panel"
                    :aria-selected="activeTab === 'about'"
                    :tabindex="activeTab === 'about' ? 0 : -1"
                    data-testid="about-tab"
                    :class="tabClass('about')"
                    @click="activeTab = 'about'"
                >About</button>
                <button
                    type="button"
                    role="tab"
                    id="whats-new-tab"
                    aria-controls="whats-new-panel"
                    :aria-selected="activeTab === 'whats-new'"
                    :tabindex="activeTab === 'whats-new' ? 0 : -1"
                    data-testid="whats-new-tab"
                    :class="tabClass('whats-new')"
                    @click="activeTab = 'whats-new'"
                >What's new</button>
            </div>

            <div v-if="activeTab === 'about'" id="about-panel" role="tabpanel" aria-labelledby="about-tab" class="min-h-0 flex-1 space-y-5 overflow-y-auto p-4 sm:p-6">
                <section class="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-gray-700/70 bg-gray-900/35 p-4 sm:px-5">
                    <div>
                        <MosaWordmark class="text-4xl text-[color:var(--mosa-text)]" />
                        <p class="mt-3 max-w-2xl text-sm leading-6 text-gray-300">
                            mosa brings Dependency-Track findings, evidence, team assessments, and review history together so software teams can make clear, consistent decisions.
                        </p>
                    </div>
                    <div class="shrink-0 rounded-lg border border-gray-700 bg-gray-800/80 px-3 py-2 text-xs text-gray-300" data-testid="about-version">
                        <div class="font-semibold text-gray-100">mosa v{{ version || '—' }} (build {{ build || '—' }})</div>
                        <div v-if="backendRuntime" class="mt-1 text-micro text-gray-400" data-testid="backend-runtime-label">{{ backendRuntime }}</div>
                    </div>
                </section>

                <div class="grid gap-4 md:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
                    <section class="flex items-center gap-4 rounded-xl border border-gray-700/70 bg-gray-900/35 p-4" aria-labelledby="about-melo-title">
                        <img
                            :src="meloImage"
                            alt="Melo, the mosa mosasaur companion"
                            class="h-24 w-24 shrink-0 object-contain sm:h-28 sm:w-28"
                            data-testid="about-melo"
                        />
                        <div>
                            <h3 id="about-melo-title" class="text-base font-bold text-gray-100">Meet Melo</h3>
                            <p class="mt-1 text-sm leading-5 text-gray-300">
                                Melo is a friendly companion who helps you navigate the stream. Melo can make the journey more welcoming, but never makes assessment decisions.
                            </p>
                        </div>
                    </section>

                    <section class="rounded-xl border border-gray-700/70 bg-gray-900/35 p-4" aria-labelledby="about-details-title">
                        <h3 id="about-details-title" class="text-base font-bold text-gray-100">Open source, built for review</h3>
                        <p class="mt-1 text-sm leading-5 text-gray-300">
                            mosa is free and open source under the MIT Licence. Review findings across project versions, bring evidence into the discussion, and keep decisions and their context together.
                        </p>
                        <div class="mt-3 flex flex-wrap gap-x-4 gap-y-2 text-sm">
                            <a v-if="mainRepository" :href="mainRepository" target="_blank" rel="noopener noreferrer" class="inline-flex items-center gap-1.5 text-[var(--mosa-action)] hover:underline">
                                Source repository <ExternalLink :size="13" aria-hidden="true" />
                            </a>
                            <a v-if="github" :href="github" target="_blank" rel="noopener noreferrer" class="inline-flex items-center gap-1.5 text-[var(--mosa-action)] hover:underline">
                                GitHub mirror <ExternalLink :size="13" aria-hidden="true" />
                            </a>
                            <a v-if="homepage" :href="homepage" target="_blank" rel="noopener noreferrer" class="inline-flex items-center gap-1.5 text-[var(--mosa-action)] hover:underline">
                                Project homepage <ExternalLink :size="13" aria-hidden="true" />
                            </a>
                        </div>
                        <div class="mt-3 flex flex-nowrap items-center gap-4 whitespace-nowrap text-sm" data-testid="about-sbom-links">
                            <a :href="`${sbomBaseUrl}/backend`" target="_blank" rel="noopener noreferrer" class="inline-flex items-center gap-1.5 text-[var(--mosa-action)] hover:underline" data-testid="about-backend-sbom">
                                Backend SBOM <ExternalLink :size="13" aria-hidden="true" />
                            </a>
                            <a :href="`${sbomBaseUrl}/frontend`" target="_blank" rel="noopener noreferrer" class="inline-flex items-center gap-1.5 text-[var(--mosa-action)] hover:underline" data-testid="about-frontend-sbom">
                                Frontend SBOM <ExternalLink :size="13" aria-hidden="true" />
                            </a>
                        </div>
                        <p v-if="author" class="mt-3 text-xs text-gray-400">
                            Maintained by
                            <a v-if="email" :href="`mailto:${email}`" class="text-gray-300 hover:underline">{{ author }}</a>
                            <span v-else>{{ author }}</span>
                        </p>
                    </section>
                </div>

                <section class="overflow-hidden rounded-xl border border-gray-700/70 bg-gray-900/35" aria-labelledby="about-ecosystem-title">
                    <div class="flex flex-wrap items-baseline justify-between gap-2 px-4 pt-4 sm:px-5">
                        <h3 id="about-ecosystem-title" class="text-base font-bold text-gray-100">The mosa ecosystem</h3>
                        <p class="text-xs text-gray-400">A river journey from findings to informed action</p>
                    </div>
                    <img
                        :src="ecosystemImage"
                        alt="The mosa ecosystem: tributaries bring findings into the river and shared pond; Melo accompanies the journey, while ripples represent changes and downstream actions represent decisions."
                        class="mx-auto mt-3 block h-auto max-h-[52vh] w-full object-contain"
                        data-testid="about-ecosystem"
                    />
                </section>
            </div>
            <div v-else id="whats-new-panel" role="tabpanel" aria-labelledby="whats-new-tab" class="min-h-0 flex-1 overflow-hidden p-3 sm:p-5">
                <WhatsNewDialog
                    embedded
                    :mode="whatsNewMode"
                    :current-version="version"
                    :shown="whatsNewShown"
                    :releases="releases"
                    :previous-version="whatsNewPreviousVersion"
                />
            </div>
        </section>
    </div>
</template>
