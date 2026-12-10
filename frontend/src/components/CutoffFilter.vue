<script setup lang="ts">
// The cutoff (ADR 0015): a date, or a number of days before today, on the
// published or the first-attributed date.
import { computed, onBeforeUnmount, onMounted, ref, useId, watch, nextTick } from 'vue'
import { CalendarClock, Check, ChevronLeft, ChevronRight, Info, X } from '@lucide/vue'
import CustomSelect from './CustomSelect.vue'
import { getCutoffPresetDays } from '../lib/cutoffPresets'
import {
    CUTOFF_BASIS_OPTIONS,
    CUTOFF_DISCLAIMER,
    CUTOFF_DOCS_URL,
    CUTOFF_NOTE,
    cutoffDate,
    isRelativeCutoff,
    normalizeCutoff,
    normalizeCutoffRangeDate,
    type CutoffBasis,
    type CutoffMode,
} from '../lib/cutoff'

const props = defineProps<{
    cutoff: string
    mode: CutoffMode
    basis?: CutoffBasis
    startDate?: string
    endDate?: string
    /** Vulnerabilities the cutoff keeps, with the other filters. */
    count?: number
    /** Listed vulnerabilities whose findings in scope have no first-seen date. */
    unknownCount?: number
}>()

const emit = defineEmits<{
    'update:basis': [value: CutoffBasis]
    'update:selection': [value: { cutoff: string; mode: CutoffMode; startDate: string; endDate: string }]
}>()

const emitSelection = (selection: Partial<{ cutoff: string; mode: CutoffMode; startDate: string; endDate: string }>) => {
    emit('update:selection', {
        cutoff: selection.cutoff ?? props.cutoff,
        mode: selection.mode ?? props.mode,
        startDate: selection.startDate ?? props.startDate ?? '',
        endDate: selection.endDate ?? props.endDate ?? '',
    })
}

const noteId = useId()
const helpId = useId()
const showHelp = ref(false)
const calendarOpen = ref(false)
const calendarTrigger = ref<HTMLButtonElement | null>(null)
const calendarMenu = ref<HTMLElement | null>(null)
const calendarMonth = ref(new Date().toISOString().slice(0, 7))
const calendarMenuStyle = ref<Record<string, string>>({})
const calendarOpensAbove = ref(false)
const calendarExtendsLeft = ref(false)
const basisOptions = CUTOFF_BASIS_OPTIONS.map(({ value, label, detail }) => ({ value, label, description: detail }))
const modeOptions = [
    { value: 'before', label: 'On or before' },
    { value: 'after', label: 'After' },
    { value: 'between', label: 'Between dates' },
]
const basisDetail = computed(() => CUTOFF_BASIS_OPTIONS.find(option => option.value === (props.basis || 'published'))?.detail || '')

const presets = getCutoffPresetDays()
const isActive = computed(() => props.mode === 'between'
    ? Boolean(props.startDate && props.endDate)
    : !!normalizeCutoff(props.cutoff))
const dateValue = computed(() => cutoffDate(props.cutoff))
const relativeDays = computed(() => isRelativeCutoff(props.cutoff) ? Number(props.cutoff.slice(0, -1)) : null)
const months = Array.from({ length: 12 }, (_, index) => ({
    value: String(index + 1).padStart(2, '0'),
    label: new Date(Date.UTC(2000, index, 1)).toLocaleDateString(undefined, { month: 'long', timeZone: 'UTC' }),
}))
const calendarYear = computed(() => Number(calendarMonth.value.slice(0, 4)))
const yearOptions = computed(() => {
    const current = new Date().getUTCFullYear()
    const first = Math.max(1, calendarYear.value - 10)
    const last = Math.min(9999, calendarYear.value + 10)
    // Keep the list short even when a manually entered year is centuries away.
    const years = new Set<number>()
    for (let year = 1900; year <= current + 20; year++) years.add(year)
    for (let year = first; year <= last; year++) years.add(year)
    return [...years].sort((a, b) => a - b)
})
const calendarCells = computed(() => {
    const first = new Date(`${calendarMonth.value}-01T00:00:00Z`)
    const offset = (first.getUTCDay() + 6) % 7
    first.setUTCMonth(first.getUTCMonth() + 1, 0)
    const days = first.getUTCDate()
    return Array.from({ length: 42 }, (_, index) => {
        const day = index - offset + 1
        return day > 0 && day <= days ? day : null
    })
})
const displayDate = (value: string) => value ? `${value.slice(8, 10)}/${value.slice(5, 7)}/${value.slice(0, 4)}` : ''
const dateDisplay = computed(() => props.mode === 'between'
    ? `${displayDate(props.startDate || '') || 'Start date'} – ${displayDate(props.endDate || '') || 'End date'}`
    : displayDate(dateValue.value) || 'dd/mm/yyyy')
const manualStart = ref('')
const manualEnd = ref('')
const startInput = ref<HTMLInputElement | null>(null)
const endInput = ref<HTMLInputElement | null>(null)

function syncManualDates() {
    manualStart.value = displayDate(props.mode === 'between' ? props.startDate || '' : dateValue.value)
    manualEnd.value = displayDate(props.endDate || '')
    startInput.value?.setCustomValidity('')
    endInput.value?.setCustomValidity('')
}

watch([dateValue, () => props.startDate, () => props.endDate, () => props.mode], syncManualDates)

function readManualDate(text: string, input: HTMLInputElement) {
    const match = /^(\d{1,2})\/(\d{1,2})\/(\d{4})$/.exec(text.trim())
    const iso = match ? `${match[3]}-${match[2].padStart(2, '0')}-${match[1].padStart(2, '0')}` : text.trim()
    const value = normalizeCutoffRangeDate(iso)
    if (!value || value.startsWith('0000-')) {
        input.setCustomValidity('Enter a valid date in DD/MM/YYYY or YYYY-MM-DD format.')
        input.reportValidity()
        return ''
    }
    return value
}

function applyManualDates() {
    if (!startInput.value) return
    const start = readManualDate(manualStart.value, startInput.value)
    if (!start) return
    if (props.mode === 'between' && endInput.value) {
        const end = readManualDate(manualEnd.value, endInput.value)
        if (!end) return
        const [startDate, endDate] = [start, end].sort()
        emitSelection({ startDate, endDate })
    } else {
        emitSelection({ cutoff: start })
    }
    closeCalendar()
    calendarTrigger.value?.focus({ preventScroll: true })
}
const selectedDay = computed(() => {
    const value = props.mode === 'between' ? props.startDate || '' : dateValue.value
    return value.startsWith(`${calendarMonth.value}-`) ? Number(value.slice(8, 10)) : null
})
const rangeStartDay = computed(() => props.startDate?.startsWith(`${calendarMonth.value}-`) ? Number(props.startDate.slice(8, 10)) : null)
const rangeEndDay = computed(() => props.endDate?.startsWith(`${calendarMonth.value}-`) ? Number(props.endDate.slice(8, 10)) : null)
const inSelectedRange = (day: number) => {
    if (props.mode !== 'between' || !props.startDate || !props.endDate) return false
    const value = `${calendarMonth.value}-${String(day).padStart(2, '0')}`
    return value >= props.startDate && value <= props.endDate
}
const todayValue = new Date().toISOString().slice(0, 10)

watch(dateValue, value => {
    if (value) calendarMonth.value = value.slice(0, 7)
})

const updateCalendarPosition = () => {
    const trigger = calendarTrigger.value
    if (!trigger) return
    const rect = trigger.getBoundingClientRect()
    const width = Math.min(272, window.innerWidth - 16)
    const margin = 8
    const below = Math.max(0, window.innerHeight - rect.bottom - margin)
    const above = Math.max(0, rect.top - margin)
    const opensAbove = below < (calendarMenu.value?.scrollHeight || 390) && above > below
    calendarOpensAbove.value = opensAbove
    calendarExtendsLeft.value = width > rect.width + 1
    const left = Math.max(margin, Math.min(rect.right - width, window.innerWidth - width - margin))
    calendarMenuStyle.value = {
        position: 'fixed',
        left: `${left}px`,
        width: `${width}px`,
        maxHeight: `${Math.max(80, opensAbove ? above : below)}px`,
        zIndex: '11000',
        '--mosa-dropdown-trigger-width': `${rect.width}px`,
        ...(opensAbove ? { bottom: `${window.innerHeight - rect.top}px` } : { top: `${rect.bottom}px` }),
    }
}

const closeCalendar = () => {
    calendarOpen.value = false
    window.removeEventListener('resize', updateCalendarPosition)
    document.removeEventListener('scroll', updateCalendarPosition, true)
}

const toggleCalendar = async () => {
    if (calendarOpen.value) {
        closeCalendar()
        return
    }
    const anchorDate = props.mode === 'between' ? props.startDate || props.endDate : dateValue.value
    if (anchorDate) calendarMonth.value = anchorDate.slice(0, 7)
    syncManualDates()
    calendarOpen.value = true
    await nextTick()
    updateCalendarPosition()
    calendarMenu.value?.focus({ preventScroll: true })
    window.addEventListener('resize', updateCalendarPosition)
    document.addEventListener('scroll', updateCalendarPosition, true)
}

const handleCalendarPointerDown = (event: PointerEvent) => {
    const target = event.target as Node
    if (calendarOpen.value && !calendarTrigger.value?.contains(target) && !calendarMenu.value?.contains(target)) closeCalendar()
}
const handleCalendarKeydown = (event: KeyboardEvent) => {
    if (calendarOpen.value && event.key === 'Escape') {
        closeCalendar()
        calendarTrigger.value?.focus({ preventScroll: true })
    }
}
onMounted(() => {
    document.addEventListener('pointerdown', handleCalendarPointerDown)
    document.addEventListener('keydown', handleCalendarKeydown)
})
onBeforeUnmount(() => {
    document.removeEventListener('pointerdown', handleCalendarPointerDown)
    document.removeEventListener('keydown', handleCalendarKeydown)
    closeCalendar()
})

const moveCalendarMonth = (delta: number) => {
    const date = new Date(`${calendarMonth.value}-01T00:00:00Z`)
    date.setUTCMonth(date.getUTCMonth() + delta)
    if (date.getUTCFullYear() >= 1 && date.getUTCFullYear() <= 9999) calendarMonth.value = date.toISOString().slice(0, 7)
}

const chooseCalendarDay = (day: number) => {
    const value = `${calendarMonth.value}-${String(day).padStart(2, '0')}`
    if (props.mode !== 'between') {
        emitSelection({ cutoff: value })
        closeCalendar()
        return
    }
    if (!props.startDate || props.endDate) {
        emitSelection({ startDate: value, endDate: '' })
        return
    }
    if (value < props.startDate) {
        emitSelection({ startDate: value, endDate: props.startDate })
    } else {
        emitSelection({ endDate: value })
    }
    closeCalendar()
}

const selectToday = () => {
    calendarMonth.value = todayValue.slice(0, 7)
    chooseCalendarDay(Number(todayValue.slice(8, 10)))
}

const changeMode = (value: string) => {
    const mode = value === 'between' ? 'between' : value === 'after' ? 'after' : 'before'
    if (mode === 'between') {
        emitSelection({ mode, cutoff: '', startDate: '', endDate: '' })
    } else if (props.mode === 'between') {
        emitSelection({ mode, cutoff: props.endDate || props.startDate || '', startDate: '', endDate: '' })
    } else {
        emitSelection({ mode })
    }
}

const presetClass = (active: boolean) => [
    'px-2.5 py-0.5 rounded-full text-micro font-medium transition-all border focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-400 active:scale-95',
    active ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/20' : 'bg-gray-700/30 text-gray-400 border-gray-600/50 hover:bg-gray-700/60 hover:text-gray-100',
]
</script>

<template>
    <div class="space-y-1.5" data-testid="cutoff-filter" :aria-describedby="noteId">
        <div class="flex items-center gap-1.5">
            <div class="min-w-0 flex-1">
                <CustomSelect
                    :model-value="basis || 'published'"
                    :options="basisOptions"
                    :searchable="false"
                    data-testid="cutoff-basis"
                    aria-label="Cutoff basis"
                    :title="basisDetail"
                    btn-class="h-10 w-full"
                    @update:model-value="emit('update:basis', $event === 'attributed' ? 'attributed' : 'published')"
                />
            </div>
            <button
                type="button"
                data-testid="cutoff-help-toggle"
                class="inline-flex h-7 w-7 items-center justify-center rounded-full text-gray-400 hover:bg-gray-700/60 hover:text-gray-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-400"
                :aria-expanded="showHelp"
                :aria-controls="helpId"
                :title="`${CUTOFF_BASIS_OPTIONS.map(option => option.help).join(' ')} ${CUTOFF_NOTE}`"
                @click="showHelp = !showHelp"
            >
                <Info :size="13" />
                <span class="sr-only">Which date to use</span>
            </button>
        </div>
        <div
            v-if="showHelp"
            :id="helpId"
            role="note"
            data-testid="cutoff-help"
            class="space-y-1.5 rounded-lg border border-gray-600/50 bg-gray-700/20 p-2 text-micro leading-snug text-gray-300"
        >
            <p v-for="option in CUTOFF_BASIS_OPTIONS" :key="option.value" :data-testid="`cutoff-help-${option.value}`">
                <span class="font-semibold text-gray-100">{{ option.label }}.</span> {{ option.help }}
            </p>
            <p class="text-amber-200/90">{{ CUTOFF_NOTE }}</p>
            <p class="text-gray-500">{{ CUTOFF_DISCLAIMER }} <a :href="CUTOFF_DOCS_URL" target="_blank" rel="noopener" class="text-blue-300 hover:text-blue-200" data-testid="cutoff-help-docs">Learn more</a></p>
        </div>
        <div class="space-y-1.5">
            <div class="w-full">
                <CustomSelect
                    :model-value="mode"
                    :options="modeOptions"
                    :searchable="false"
                    data-testid="cutoff-mode"
                    aria-label="Cutoff mode"
                    btn-class="h-10 w-full"
                    @update:model-value="changeMode($event)"
                />
            </div>
            <div class="relative min-w-0">
                <button
                    ref="calendarTrigger"
                    type="button"
                    data-testid="cutoff-date"
                    aria-label="Cutoff date"
                    aria-haspopup="dialog"
                    :aria-expanded="calendarOpen"
                    :data-connected-dropdown-trigger="calendarOpen ? (calendarOpensAbove ? 'above' : 'below') : undefined"
                    class="flex h-10 w-full min-w-0 items-center gap-2 rounded-lg border border-gray-600/50 bg-gray-950/30 px-2 text-sm text-gray-200 transition-colors hover:bg-gray-950/40 focus:outline-none"
                    :class="isActive ? 'border-cyan-500/30' : ''"
                    @click="toggleCalendar"
                >
                    <CalendarClock :size="14" class="shrink-0 text-gray-500" aria-hidden="true" />
                    <span class="min-w-0 flex-1 truncate text-left" :class="(dateValue || startDate || endDate) ? 'text-gray-200' : 'text-gray-500'">{{ dateDisplay }}</span>
                    <svg class="h-3.5 w-3.5 shrink-0 text-gray-400 transition-transform" :class="calendarOpen ? 'rotate-180' : ''" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="m4 6 4 4 4-4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" /></svg>
                </button>
                <Teleport to="body">
                <div
                    v-if="calendarOpen"
                    ref="calendarMenu"
                    role="dialog"
                    tabindex="-1"
                    aria-label="Choose cutoff date"
                    data-testid="cutoff-calendar"
                    :data-calendar-month="calendarMonth"
                    :data-connected-dropdown-panel="calendarOpensAbove ? 'above' : 'below'"
                    :data-connected-dropdown-extend="calendarExtendsLeft ? 'left' : undefined"
                    :style="calendarMenuStyle"
                    class="mosa-dropdown-surface overflow-y-auto rounded-lg border border-gray-600/50 bg-gray-900/90 p-3 text-gray-200 shadow-xl"
                >
                    <form class="mb-2 flex items-end gap-1" @submit.prevent="applyManualDates">
                        <label class="min-w-0 flex-1 text-xs text-gray-400">
                            {{ mode === 'between' ? 'Start date' : 'Date' }}
                            <input ref="startInput" v-model="manualStart" type="text" required placeholder="dd/mm/yyyy"
                                class="block h-8 w-full rounded border border-gray-600 bg-gray-900 px-1.5 text-sm text-gray-200"
                                @input="startInput?.setCustomValidity('')" />
                        </label>
                        <label v-if="mode === 'between'" class="min-w-0 flex-1 text-xs text-gray-400">
                            End date
                            <input ref="endInput" v-model="manualEnd" type="text" required placeholder="dd/mm/yyyy"
                                class="block h-8 w-full rounded border border-gray-600 bg-gray-900 px-1.5 text-sm text-gray-200"
                                @input="endInput?.setCustomValidity('')" />
                        </label>
                        <button type="submit" class="inline-flex h-8 w-8 items-center justify-center rounded text-cyan-300 hover:bg-gray-700/50"
                            aria-label="Apply typed dates" title="Apply typed dates"><Check :size="16" /></button>
                    </form>
                    <div class="mb-2 flex items-center justify-between gap-2">
                        <button type="button" data-testid="cutoff-calendar-previous" class="inline-flex h-7 w-7 items-center justify-center rounded text-gray-400 hover:bg-gray-700/50 hover:text-gray-100" aria-label="Previous month" @click="moveCalendarMonth(-1)">
                            <ChevronLeft :size="15" />
                        </button>
                        <select aria-label="Month" :value="calendarMonth.slice(5)" class="h-7 min-w-0 flex-1 rounded bg-gray-900 text-sm"
                            @change="calendarMonth = calendarMonth.slice(0, 5) + ($event.target as HTMLSelectElement).value">
                            <option v-for="month in months" :key="month.value" :value="month.value">{{ month.label }}</option>
                        </select>
                        <select aria-label="Year" :value="calendarYear" class="h-7 rounded bg-gray-900 text-sm"
                            @change="calendarMonth = ($event.target as HTMLSelectElement).value.padStart(4, '0') + calendarMonth.slice(4)">
                            <option v-for="year in yearOptions" :key="year" :value="year">{{ year }}</option>
                        </select>
                        <button type="button" data-testid="cutoff-calendar-next" class="inline-flex h-7 w-7 items-center justify-center rounded text-gray-400 hover:bg-gray-700/50 hover:text-gray-100" aria-label="Next month" @click="moveCalendarMonth(1)">
                            <ChevronRight :size="15" />
                        </button>
                    </div>
                    <div class="mb-1 grid grid-cols-7 text-center text-xs font-medium text-gray-500">
                        <span v-for="day in ['Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa', 'Su']" :key="day" class="py-1">{{ day }}</span>
                    </div>
                    <div class="grid grid-cols-7 gap-1">
                        <span v-for="(day, index) in calendarCells" :key="`calendar-cell-${index}`" class="flex h-8 items-center justify-center">
                            <button
                                v-if="day"
                                type="button"
                                :data-testid="`cutoff-calendar-day-${calendarMonth}-${String(day).padStart(2, '0')}`"
                                :aria-pressed="selectedDay === day"
                                :class="[
                                    'h-8 w-8 rounded text-sm transition-colors hover:bg-gray-700/60',
                                    (rangeStartDay === day || rangeEndDay === day || selectedDay === day) ? 'bg-cyan-500/20 font-semibold text-cyan-200 ring-1 ring-cyan-500/40' : inSelectedRange(day) ? 'rounded-none bg-cyan-500/10 text-cyan-100' : 'text-gray-200',
                                    todayValue === `${calendarMonth}-${String(day).padStart(2, '0')}` ? 'underline decoration-cyan-400 decoration-2 underline-offset-4' : '',
                                ]"
                                @click="chooseCalendarDay(day)"
                            >{{ day }}</button>
                        </span>
                    </div>
                    <div class="mt-2 flex justify-between border-t border-gray-700/60 pt-2">
                        <button type="button" class="text-xs text-gray-400 hover:text-gray-100" @click="emitSelection({ cutoff: '', startDate: '', endDate: '' }); closeCalendar()">Clear dates</button>
                        <button type="button" class="text-xs text-cyan-300 hover:text-cyan-200" @click="selectToday">Today</button>
                    </div>
                </div>
                </Teleport>
            </div>
        </div>
        <div v-if="mode !== 'between'" class="flex flex-wrap items-center gap-1.5">
            <span class="text-micro text-gray-500">Rolling:</span>
            <button
                v-for="preset in presets"
                :key="preset"
                type="button"
                :data-testid="`cutoff-preset-${preset}d`"
                :aria-pressed="relativeDays === preset"
                :class="presetClass(relativeDays === preset)"
                :title="`${preset} days before today, moving with the date`"
                @click="emitSelection({ cutoff: `${preset}d`, startDate: '', endDate: '' })"
            >{{ preset }} days ago</button>
        </div>
        <div v-if="isActive && (count != null || mode === 'between')" class="flex items-center justify-end gap-1.5">
            <span
                v-if="count != null"
                class="rounded-md bg-gray-950/20 px-1.5 py-0.5 text-micro text-white"
                data-testid="cutoff-count"
                title="Vulnerabilities the cutoff keeps with the other filters"
            >{{ count }}</span>
            <button
                type="button"
                data-testid="cutoff-clear"
                class="inline-flex h-7 w-7 items-center justify-center rounded-full text-gray-400 hover:bg-gray-700/60 hover:text-gray-100"
                :title="mode === 'between' ? 'Clear the date range' : 'Clear the cutoff'"
                @click="emitSelection({ cutoff: '', startDate: '', endDate: '' })"
            >
                <X :size="12" />
                <span class="sr-only">Clear the cutoff</span>
            </button>
        </div>
        <p v-if="relativeDays != null" class="text-micro text-gray-500">{{ relativeDays }} days before today, moving with the date.</p>
        <p
            v-if="isActive && unknownCount"
            class="text-micro text-amber-300/90"
            data-testid="cutoff-unknown"
        >{{ unknownCount }} listed without a {{ (basis || 'published') === 'attributed' ? 'first-attributed' : 'published' }} date</p>
        <p v-if="isActive" class="text-micro text-gray-500">{{ basisDetail }}.</p>
        <p :id="noteId" class="text-micro text-gray-500" :class="isActive && !showHelp ? '' : 'sr-only'" data-testid="cutoff-note">{{ CUTOFF_NOTE }}</p>
    </div>
</template>
