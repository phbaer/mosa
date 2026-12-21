<script setup lang="ts">
import { computed, inject, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { BadgeCheck, Camera, Check, Copy, RotateCcw, ShieldUser, Trash2, UserRoundSearch, UsersRound } from '@lucide/vue'
import AccountAvatar from '../components/AccountAvatar.vue'
import MembershipPicker from '../components/MembershipPicker.vue'
import { deleteAccountPicture, getAccountProfile, setAccountPicture, setBacklogTeams, type AccountProfile } from '../lib/api'
import { BUILT_IN_SORT, SORT_OPTIONS, clearDefaultSort, loadDefaultSort, saveDefaultSort, type SortOrder, type SortPreference } from '../lib/projectVulnSort'

const { t } = useI18n()
const reloadAccount = inject<() => Promise<void>>('reloadCurrentUser')
const profile = ref<AccountProfile>()
const teams = ref<string[]>([])
const teamDraftChanged = computed(() => {
    const saved = profile.value?.backlog_teams ?? profile.value?.teams ?? []
    return teams.value.length !== saved.length || teams.value.some(team => !saved.includes(team))
})
const busy = ref(false)
const message = ref('')
const error = ref('')
async function load() {
    error.value = ''
    try {
        profile.value = await getAccountProfile()
        teams.value = [...(profile.value.backlog_teams ?? profile.value.teams ?? [])]
        const saved = loadDefaultSort(profile.value.username)
        sortSaved.value = saved
        sortDraft.value = { ...saved }
    } catch { error.value = 'profile.loadError' }
}
// The default project sort is kept in this browser, per username.
const sortSaved = ref<SortPreference>({ ...BUILT_IN_SORT })
const sortDraft = ref<SortPreference>({ ...BUILT_IN_SORT })
const sortChanged = computed(() => sortDraft.value.sortBy !== sortSaved.value.sortBy
    || sortDraft.value.sortOrder !== sortSaved.value.sortOrder)
const sortIsBuiltIn = computed(() => sortSaved.value.sortBy === BUILT_IN_SORT.sortBy
    && sortSaved.value.sortOrder === BUILT_IN_SORT.sortOrder)
function saveSortDefault() {
    if (!profile.value) return
    saveDefaultSort(profile.value.username, { ...sortDraft.value })
    sortSaved.value = { ...sortDraft.value }
    message.value = t('profile.sortSaved')
}
function resetSortDefault() {
    if (!profile.value) return
    clearDefaultSort(profile.value.username)
    sortSaved.value = { ...BUILT_IN_SORT }
    sortDraft.value = { ...BUILT_IN_SORT }
    message.value = t('profile.sortResetDone')
}
const sortOrders: SortOrder[] = ['desc', 'asc']
onMounted(load)

async function save(change: () => Promise<void>) {
    if (busy.value) return
    busy.value = true
    error.value = message.value = ''
    try {
        await change()
        await reloadAccount?.()
        message.value = 'profile.saved'
    } catch { error.value = 'profile.saveError' }
    finally { busy.value = false }
}
function saveTeams(selection: string[] | null) {
    return save(async () => {
        await setBacklogTeams(selection)
        profile.value!.backlog_teams = selection
        teams.value = [...(selection ?? profile.value!.teams ?? [])]
    })
}
async function upload(event: Event) {
    const input = event.target as HTMLInputElement
    const file = input.files?.[0]
    input.value = ''
    if (!file) return
    if (file.size > 5 * 1024 * 1024 || !['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
        error.value = 'profile.fileHelp'
        message.value = ''
        return
    }
    await save(async () => {
        const image = new Image()
        const url = URL.createObjectURL(file)
        try {
            image.src = url
            await image.decode()
            const canvas = document.createElement('canvas')
            canvas.width = canvas.height = 96
            const ctx = canvas.getContext('2d')!
            const side = Math.min(image.naturalWidth, image.naturalHeight)
            ctx.drawImage(image, (image.naturalWidth - side) / 2, (image.naturalHeight - side) / 2, side, side, 0, 0, 96, 96)
            const pixels = ctx.getImageData(0, 0, 96, 96).data
            profile.value!.picture_png = await setAccountPicture(pixels.buffer)
        } finally { URL.revokeObjectURL(url) }
    })
}
function removePicture() {
    return save(async () => {
        await deleteAccountPicture()
        profile.value!.picture_png = null
    })
}
async function copySubject() {
    error.value = message.value = ''
    try {
        await navigator.clipboard.writeText(profile.value!.username)
        message.value = 'profile.copied'
    } catch { error.value = 'profile.copyError' }
}
</script>
<template>
    <div class="profile-page mx-auto w-full max-w-3xl space-y-4 pb-8">
        <h1 class="text-2xl font-bold">{{ t('profile.title') }}</h1>
        <template v-if="profile">
            <section class="profile-panel" :aria-label="t('profile.identity')">
                <div class="identity-heading flex items-center gap-4 p-4 sm:p-5">
                    <div class="relative shrink-0">
                        <AccountAvatar :subject="profile.username" :picture="profile.picture_png" class="size-16 text-xl sm:size-20" />
                        <button v-if="profile.picture_png" type="button" class="remove-picture"
                            :aria-label="t('profile.remove')" :title="t('profile.remove')" :disabled="busy" @click="removePicture"><Trash2 :size="14" /></button>
                    </div>
                    <div class="min-w-0">
                        <h2 class="break-all text-lg font-bold">{{ profile.email || profile.username }}</h2>
                        <div class="mt-1 flex flex-wrap gap-1.5" :aria-label="t('profile.roles')">
                            <span class="role-badge"><component :is="profile.role === 'REVIEWER' ? BadgeCheck : UserRoundSearch" :size="14" />{{ t(profile.role === 'REVIEWER' ? 'nav.reviewerRole' : 'nav.analystRole') }}</span>
                            <span v-if="profile.sysadmin" class="role-badge"><ShieldUser :size="14" />{{ t('settings.panels.sysadmin') }}</span>
                        </div>
                    </div>
                </div>
                <div class="grid gap-4 p-4 sm:grid-cols-2 sm:p-5">
                    <div>
                        <h3 class="field-label">{{ t('settings.panels.userId') }}</h3>
                        <div class="flex items-start gap-2"><code class="min-w-0 break-all text-sm">{{ profile.username }}</code>
                            <button type="button" class="icon-action" :aria-label="t('profile.copy')" :title="t('profile.copy')" @click="copySubject"><Copy :size="15" /></button>
                        </div>
                    </div>
                    <div>
                        <h3 class="field-label">{{ t('profile.picture') }}</h3>
                        <label class="secondary-action cursor-pointer focus-within:outline-2">
                            <Camera :size="15" />{{ t(profile.picture_png ? 'profile.replacePicture' : 'profile.uploadPicture') }}
                            <input type="file" accept="image/png,image/jpeg,image/webp" class="sr-only" :aria-label="t('profile.picture')" :disabled="busy" @change="upload" />
                        </label>
                        <p class="mt-1 text-xs text-gray-400">{{ t('profile.fileHelp') }}</p>
                    </div>
                </div>
            </section>
            <section class="profile-panel p-4 sm:p-5">
                <h2 class="flex items-center gap-2 text-lg font-bold"><UsersRound :size="19" />{{ t('profile.teams') }}</h2>
                <p class="mt-1 text-sm text-gray-300">{{ t('profile.teamHelp') }}</p>
                <div class="my-4 grid gap-3 sm:grid-cols-2">
                    <div><h3 class="field-label">{{ t('profile.assigned') }}</h3>
                        <span class="break-words text-sm">{{ profile.teams?.join(', ') || '—' }}</span>
                    </div>
                    <fieldset :disabled="busy" class="min-w-0">
                        <legend class="field-label">{{ t('profile.selection') }}</legend>
                        <MembershipPicker v-model="teams" hide-label :options="profile.available_teams" :label="t('settings.panels.assignedTeams')" />
                    </fieldset>
                </div>
                <div class="flex flex-wrap items-center gap-2 border-t border-gray-700 pt-3">
                    <button class="primary-action" type="button" :disabled="busy || !teamDraftChanged" @click="saveTeams([...teams])">
                        <Check :size="15" />{{ t('settings.panels.saveChanges') }}
                    </button>
                    <button class="secondary-action" type="button" :disabled="busy || (profile.backlog_teams == null && !teamDraftChanged)" @click="saveTeams(null)">
                        <RotateCcw :size="14" />{{ t('profile.reset') }}
                    </button>
                </div>
            </section>
            <section class="profile-panel p-4 sm:p-5" data-testid="profile-sort-default">
                <h2 class="text-lg font-bold">{{ t('profile.sortTitle') }}</h2>
                <p class="mt-1 text-sm text-gray-300">{{ t('profile.sortHelp') }}</p>
                <div class="my-4 grid gap-3 sm:grid-cols-2">
                    <label class="min-w-0">
                        <span class="field-label">{{ t('profile.sortField') }}</span>
                        <select v-model="sortDraft.sortBy" :disabled="busy" data-testid="sort-default-field" class="mt-1 w-full">
                            <option v-for="option in SORT_OPTIONS" :key="option.value" :value="option.value">{{ option.label }}</option>
                        </select>
                    </label>
                    <label class="min-w-0">
                        <span class="field-label">{{ t('profile.sortDirection') }}</span>
                        <select v-model="sortDraft.sortOrder" :disabled="busy" data-testid="sort-default-order" class="mt-1 w-full">
                            <option v-for="order in sortOrders" :key="order" :value="order">{{ order === 'desc' ? t('profile.sortDescending') : t('profile.sortAscending') }}</option>
                        </select>
                    </label>
                </div>
                <div class="flex flex-wrap items-center gap-2 border-t border-gray-700 pt-3">
                    <button class="primary-action" type="button" :disabled="busy || !sortChanged" data-testid="sort-default-save" @click="saveSortDefault">
                        <Check :size="15" />{{ t('profile.sortSave') }}
                    </button>
                    <button class="secondary-action" type="button" :disabled="busy || (sortIsBuiltIn && !sortChanged)" data-testid="sort-default-reset" @click="resetSortDefault">
                        <RotateCcw :size="14" />{{ t('profile.sortReset') }}
                    </button>
                </div>
            </section>
        </template>
        <p v-else-if="!error" role="status">{{ t('profile.loading') }}</p>
        <p v-if="error" role="alert" class="rounded border border-red-400/50 px-3 py-2 text-sm">{{ t(error) }} <button v-if="!profile" class="underline" @click="load">{{ t('profile.retry') }}</button></p>
        <p v-if="message" role="status" class="flex items-center gap-2 text-sm"><Check :size="16" />{{ t(message) }}</p>
    </div>
</template>

<style scoped>
.profile-panel { border: 1px solid var(--mosa-glass-border); border-radius: .75rem; background: var(--mosa-surface); }
.identity-heading { border-radius: .75rem .75rem 0 0; border-bottom: 1px solid var(--mosa-glass-border); background: color-mix(in srgb, var(--mosa-action) 10%, var(--mosa-surface)); }
.field-label { margin-bottom: .375rem; font-size: .75rem; font-weight: 700; color: var(--mosa-muted); }
.role-badge, .primary-action, .secondary-action, .icon-action, .remove-picture { display: inline-flex; align-items: center; justify-content: center; gap: .375rem; }
.role-badge { border: 1px solid var(--mosa-glass-border); border-radius: 2rem; padding: .125rem .5rem; font-size: .75rem; }
.primary-action, .secondary-action, .icon-action, .remove-picture { border: 1px solid var(--mosa-glass-border); border-radius: .375rem; background: var(--mosa-surface); }
.primary-action, .secondary-action { padding: .4rem .7rem; font-size: .8125rem; font-weight: 600; }
.primary-action { background: var(--mosa-action); color: var(--app-bg); }
.icon-action { min-width: 1.65rem; min-height: 1.65rem; }
.remove-picture { position: absolute; bottom: -.125rem; right: -.125rem; width: 1.75rem; height: 1.75rem; border-radius: 50%; }
.remove-picture:hover { color: var(--color-red-400); }
button:enabled:hover, label:focus-within, .secondary-action:hover { border-color: var(--mosa-action); }
button:disabled { opacity: .5; }
</style>
