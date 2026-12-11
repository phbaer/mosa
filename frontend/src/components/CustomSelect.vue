<script setup lang="ts">
import { ref, computed, watch, nextTick, useAttrs, useId } from 'vue'
import { Check, ChevronDown } from '@lucide/vue'

defineOptions({
    inheritAttrs: false,
})

export interface SelectOption {
    value: string
    label: string
    description?: string
    suffix?: string
}

const props = withDefaults(defineProps<{
    modelValue?: string
    checkedValues?: readonly string[]
    emptyResultsLabel?: string
    options: SelectOption[]
    placeholder?: string
    size?: 'sm' | 'md'
    leadingCheck?: boolean
    menuMaxHeight?: number
    searchable?: boolean
    searchPlaceholder?: string
}>(), {
    placeholder: 'Select...',
    size: 'md',
    searchable: true,
    searchPlaceholder: 'Search...',
})

const emit = defineEmits<{
    'update:modelValue': [value: string]
    toggleOption: [value: string]
}>()

const attrs = useAttrs()
const menuId = useId()
const showFilter = computed(() => props.searchable && props.options.length > 5)
const opensAbove = ref(false)
const anchorButton = ref<HTMLButtonElement | null>(null)
const active = ref(-1)
const optionId = (index: number) => menuId + '-option-' + index
const registerTrigger = (element: unknown) => {
    anchorButton.value = element instanceof HTMLButtonElement ? element : null
}
let prefix = ''
let lastTyped = 0

const isOpen = ref(false)
const searchQuery = ref('')
const triggerRef = ref<HTMLElement | null>(null)
const menuRef = ref<HTMLElement | null>(null)
const searchInputRef = ref<HTMLInputElement | null>(null)
const overlayHost = () => triggerRef.value?.closest('dialog[open]') ?? document.body
const menuStyle = ref<Record<string, string>>({})
const VIEWPORT_MARGIN = 8
const MENU_Z_INDEX = '11000'

const updateMenuPosition = () => {
    const trigger = triggerRef.value
    if (!trigger) return

    const rect = trigger.getBoundingClientRect()
    const viewport = window.visualViewport
    const leftEdge = viewport?.offsetLeft ?? 0
    const topEdge = viewport?.offsetTop ?? 0
    const viewportWidth = viewport?.width ?? window.innerWidth
    const viewportHeight = viewport?.height ?? window.innerHeight
    const availableBelow = Math.max(0, topEdge + viewportHeight - rect.bottom - VIEWPORT_MARGIN)
    const availableAbove = Math.max(0, rect.top - topEdge - VIEWPORT_MARGIN)
    const placeAbove = availableBelow < (props.menuMaxHeight ?? 140) && availableAbove > availableBelow
    opensAbove.value = placeAbove
    const maxHeight = Math.min(props.menuMaxHeight ?? 208, placeAbove ? availableAbove : availableBelow)
    const width = Math.min(rect.width, viewportWidth - VIEWPORT_MARGIN * 2)
    const left = Math.min(Math.max(leftEdge + VIEWPORT_MARGIN, rect.left), leftEdge + viewportWidth - width - VIEWPORT_MARGIN)

    if (placeAbove) {
        menuStyle.value = {
            position: 'fixed',
            left: `${left}px`,
            bottom: `${window.innerHeight - rect.top}px`,
            width: `${width}px`,
            maxHeight: `${maxHeight}px`,
            zIndex: MENU_Z_INDEX,
        }
        return
    }

    menuStyle.value = {
        position: 'fixed',
        left: `${left}px`,
        top: `${rect.bottom}px`,
        width: `${width}px`,
        maxHeight: `${maxHeight}px`,
        zIndex: MENU_Z_INDEX,
    }
}

const toggle = () => {
    isOpen.value = !isOpen.value
}

const close = () => {
    isOpen.value = false
    prefix = ''
}

const open = () => {
    if (!isOpen.value) {
        isOpen.value = true
    }
}

const selectOption = (value: string) => {
    if (props.checkedValues) {
        emit('toggleOption', value)
        return
    }
    emit('update:modelValue', value)
    close()
    anchorButton.value?.focus({ preventScroll: true })
}

const currentLabel = computed(() => {
    if (props.checkedValues) return props.placeholder
    return props.options.find(o => o.value === props.modelValue)?.label ?? props.placeholder
})

const filteredOptions = computed(() => {
    const query = showFilter.value ? searchQuery.value.trim().toLowerCase() : ''
    if (!query) return props.options
    return props.options.filter(option =>
        option.value.toLowerCase().includes(query)
        || option.label.toLowerCase().includes(query)
    )
})

const revealActive = () => {
    const row = document.getElementById(optionId(active.value))
    const list = row?.parentElement
    if (!row || !list) return
    const bounds = list.getBoundingClientRect()
    const item = row.getBoundingClientRect()
    if (item.top < bounds.top) list.scrollTop += item.top - bounds.top
    else if (item.bottom > bounds.bottom) list.scrollTop += item.bottom - bounds.bottom
}

const resetActive = () => {
    const index = filteredOptions.value.findIndex(o => props.checkedValues ? props.checkedValues.includes(o.value) : o.value === props.modelValue)
    active.value = filteredOptions.value.length ? Math.max(0, index) : -1
    nextTick(revealActive)
}

const navigate = (event: KeyboardEvent) => {
    if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey) return
    if (event.key === 'Tab' && isOpen.value) {
        close()
        anchorButton.value?.focus({ preventScroll: true })
        return
    }
    const typing = event.target === searchInputRef.value
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp'
        || (!typing && isOpen.value && (event.key === 'Home' || event.key === 'End'))) {
        event.preventDefault()
        if (!isOpen.value) { open(); return }
        const last = filteredOptions.value.length - 1
        if (event.key === 'Home') active.value = 0
        else if (event.key === 'End') active.value = last
        else active.value = Math.min(last, Math.max(0, active.value + (event.key === 'ArrowDown' ? 1 : -1)))
        document.getElementById(optionId(active.value))?.focus({ preventScroll: true })
        revealActive()
    } else if (isOpen.value && (event.key === 'Enter' || (event.key === ' ' && !typing))) {
        event.preventDefault()
        const option = filteredOptions.value[active.value]
        if (option) selectOption(option.value)
    } else if (!typing && event.key.length === 1 && event.key !== ' ') {
        event.preventDefault()
        open()
        if (showFilter.value) {
            searchQuery.value += event.key
            nextTick(() => searchInputRef.value?.focus({ preventScroll: true }))
        } else {
            const now = Date.now()
            prefix = (now - lastTyped < 750 ? prefix : '') + event.key.toLowerCase()
            lastTyped = now
            nextTick(() => {
                if (!isOpen.value) return
                const index = props.options.findIndex(o => o.label.toLowerCase().startsWith(prefix))
                if (index >= 0) {
                    active.value = index
                    document.getElementById(optionId(index))?.focus({ preventScroll: true })
                    revealActive()
                }
            })
        }
    }
}

watch(filteredOptions, (options, previous) => {
    if (!isOpen.value) return
    const focusedValue = previous[active.value]?.value
    if (props.checkedValues && options[active.value]?.value === focusedValue && focusedValue !== undefined) return
    resetActive()
})
watch(showFilter, visible => {
    if (!visible) {
        searchQuery.value = ''
        if (document.activeElement === searchInputRef.value) anchorButton.value?.focus({ preventScroll: true })
    }
})

const btnClass = computed(() =>
    props.size === 'sm'
        ? 'px-2.5 min-h-8 text-xs'
        : 'px-3 min-h-10 text-sm'
)
const shouldKeepMenuOpen = (target: Node | null) => {
    return Boolean(target && (triggerRef.value?.contains(target) || menuRef.value?.contains(target)))
}

const handleDocumentPointerDown = (event: MouseEvent) => {
    const target = event.target as Node | null
    if (shouldKeepMenuOpen(target)) {
        return
    }
    close()
}

const handleDocumentFocusIn = handleDocumentPointerDown as (event: FocusEvent) => void

const handleDocumentKeydown = (event: KeyboardEvent) => {
    if (event.key === 'Escape' && isOpen.value && !event.defaultPrevented) {
        event.preventDefault()
        close()
        anchorButton.value?.focus({ preventScroll: true })
    }
}

watch(isOpen, async (opened, _, onCleanup) => {
    if (!opened) { searchQuery.value = ''; return }
    await nextTick()
    if (!isOpen.value || !triggerRef.value) return
    updateMenuPosition()
    resetActive()
    searchInputRef.value?.focus({ preventScroll: true })
    const observer = typeof ResizeObserver === 'undefined' ? undefined : new ResizeObserver(updateMenuPosition)
    observer?.observe(triggerRef.value)
    document.addEventListener('pointerdown', handleDocumentPointerDown)
    document.addEventListener('focusin', handleDocumentFocusIn)
    document.addEventListener('keydown', handleDocumentKeydown, true)
    window.visualViewport?.addEventListener('resize', updateMenuPosition)
    window.visualViewport?.addEventListener('scroll', updateMenuPosition)
    window.addEventListener('resize', updateMenuPosition)
    window.addEventListener('scroll', updateMenuPosition, true)
    onCleanup(() => {
        observer?.disconnect()
        document.removeEventListener('pointerdown', handleDocumentPointerDown)
        document.removeEventListener('focusin', handleDocumentFocusIn)
        document.removeEventListener('keydown', handleDocumentKeydown, true)
        window.visualViewport?.removeEventListener('resize', updateMenuPosition)
        window.visualViewport?.removeEventListener('scroll', updateMenuPosition)
        window.removeEventListener('resize', updateMenuPosition)
        window.removeEventListener('scroll', updateMenuPosition, true)
    })
})
</script>

<template>
    <div ref="triggerRef" class="select-anchor relative min-w-0" tabindex="-1" :data-opens="isOpen ? (opensAbove ? 'above' : 'below') : undefined">
        <slot name="trigger" :toggle="toggle" :open="open" :isOpen="isOpen" :opensAbove="opensAbove" :menuId="menuId" :registerTrigger="registerTrigger">
            <button
                ref="anchorButton"
                v-bind="attrs"
                :aria-controls="isOpen ? menuId : undefined"
                :data-connected-dropdown-trigger="isOpen ? (opensAbove ? 'above' : 'below') : undefined"
                @keydown="navigate"
                type="button"
                @click="toggle"
                :aria-expanded="isOpen"
                :class="[
                    'flex items-center justify-between w-full bg-gray-950/30 border border-gray-600/50 rounded-lg font-medium text-gray-200',
                    'hover:border-gray-600/60 hover:bg-gray-950/40 focus:border-blue-500/50 focus:border-[var(--mosa-action)]',
                    'outline-none transition-all cursor-pointer',
                    btnClass,
                ]"
            >
                <span class="min-w-0 text-left" :class="checkedValues ? 'truncate' : 'whitespace-normal [overflow-wrap:anywhere]'">{{ currentLabel }}</span>
                <ChevronDown :size="14" class="text-gray-400 ml-2 shrink-0 transition-transform" :class="isOpen && 'rotate-180'" />
            </button>
        </slot>
        <Teleport v-if="isOpen" :to="overlayHost()">
            <div
                :id="menuId"
                :data-opens="opensAbove ? 'above' : 'below'"
                :data-connected-dropdown-panel="opensAbove ? 'above' : 'below'"
                ref="menuRef"
                data-testid="custom-select-menu"
                :style="menuStyle"
                class="mosa-dropdown-surface select-popup rounded-lg border"
            >
                <slot name="menu">
                    <input v-if="showFilter" ref="searchInputRef" v-model="searchQuery" type="search"
                        :aria-label="searchPlaceholder" :placeholder="searchPlaceholder" class="select-filter" @keydown="navigate" />
                    <div class="select-options" :class="{ 'leading-check': leadingCheck }" @keydown="navigate">
                        <button v-for="(opt, index) in filteredOptions" :id="optionId(index)" :key="opt.value"
                            type="button" class="select-option"
                            :role="checkedValues ? 'checkbox' : undefined"
                            :aria-checked="checkedValues ? checkedValues.includes(opt.value) : undefined" :class="[size === 'sm' ? 'text-xs' : 'text-sm', { active: index === active }]"
                            :title="opt.description" @pointermove="active = index" @focus="active = index"
                            @mousedown.prevent @click="selectOption(opt.value)">
                            <Check v-if="leadingCheck" :size="14" aria-hidden="true" :class="{ invisible: checkedValues ? !checkedValues.includes(opt.value) : modelValue !== opt.value }" />
                            <span class="min-w-0 whitespace-normal [overflow-wrap:anywhere]">
                                {{ opt.label }}
                                <span v-if="opt.suffix" class="block text-xs">{{ opt.suffix }}</span>
                            </span>
                            <span v-if="!leadingCheck && modelValue === opt.value" aria-hidden="true">✓</span>
                        </button>
                        <div v-if="filteredOptions.length === 0" class="px-3 py-2 text-sm text-gray-400">{{ emptyResultsLabel || 'No matches' }}</div>
                    </div>
                </slot>
            </div>
        </Teleport>
    </div>
</template>

<style scoped>
.select-anchor[data-opens="below"] > :deep(:first-child), .select-popup[data-opens="above"] {
    border-bottom-left-radius: 0;
    border-bottom-right-radius: 0;
    border-bottom-color: transparent;
}
.select-anchor[data-opens="above"] > :deep(:first-child), .select-popup[data-opens="below"] {
    border-top-left-radius: 0;
    border-top-right-radius: 0;
    border-top-color: transparent;
}
.select-popup.mosa-dropdown-surface {
    display: flex;
    flex-direction: column;
    overflow: auto;
    background-color: var(--mosa-surface) !important;
    border-color: var(--mosa-glass-border) !important;
    box-shadow: 0 4px 8px -2px rgb(0 0 0 / 22%), 0 14px 28px -6px rgb(0 0 0 / 35%);
}
.select-filter {
    flex: none;
    width: 100%;
    padding: .5rem .75rem;
    border: 0;
    border-radius: 0;
    outline: none;
    background: var(--mosa-raised);
    color: var(--mosa-text);
}
.select-filter:focus {
    background: color-mix(in srgb, var(--mosa-action) 22%, var(--mosa-surface));
    box-shadow: none;
}
.select-options { min-height: 0; overflow-y: auto; overscroll-behavior: contain; }
.select-option {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 1em;
    align-items: center;
    gap: .5rem;
    width: 100%;
    min-height: 2rem;
    padding: .35rem .75rem;
    text-align: left;
    color: var(--mosa-text);
    cursor: pointer;
}
.leading-check .select-option { grid-template-columns: 14px minmax(0, 1fr); }
.select-option.active {
    outline: none;
    background: var(--mosa-action);
    color: var(--color-gray-900);
}
@media (forced-colors: active) {
    .select-option.active { forced-color-adjust: none; background: Highlight; color: HighlightText; }
    .select-filter:focus { outline: 1px solid Highlight; outline-offset: -1px; }
}
</style>
