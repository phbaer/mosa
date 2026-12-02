import { computed, nextTick, onUnmounted, ref, watch, type ComputedRef, type Ref } from 'vue'

interface VisibleGroupWindowOptions<T> {
    items: ComputedRef<T[]>
    isActive: Ref<boolean> | ComputedRef<boolean>
    batchSize?: number
    estimatedItemHeight?: number
    overscan?: number
    itemGap?: number
    getItemKey?: (item: T) => unknown
}

const getBrowserWindow = (): (Window & typeof globalThis) | undefined => {
    return globalThis.window as (Window & typeof globalThis) | undefined
}

export function useVisibleGroupWindow<T>({
    items,
    isActive,
    batchSize = 20,
    estimatedItemHeight = 84,
    overscan = 6,
    itemGap = 0,
    getItemKey = (item: T) => item,
}: VisibleGroupWindowOptions<T>) {
    const scrollContainer = ref<HTMLElement | null>(null)
    const scrollTop = ref(0)
    const viewportHeight = ref(0)

    let activeScrollElement: HTMLElement | null = null
    let resizeObserver: ResizeObserver | null = null
    let itemResizeObserver: ResizeObserver | null = null
    const itemElements = new Map<HTMLElement, unknown>()
    const measuredHeights = new Map<unknown, number>()
    const measurementVersion = ref(0)
    let measurementPending = false

    const measureViewport = () => {
        const element = scrollContainer.value
        if (!element) {
            viewportHeight.value = 0
            return
        }

        const measured = element.clientHeight || element.getBoundingClientRect().height || 0
        viewportHeight.value = Math.max(0, Math.floor(measured))
    }

    const handleScroll = () => {
        const element = scrollContainer.value
        scrollTop.value = element?.scrollTop || 0
        measureViewport()
    }

    const detachScrollListeners = () => {
        if (activeScrollElement) {
            activeScrollElement.removeEventListener('scroll', handleScroll)
            activeScrollElement = null
        }
        if (resizeObserver) {
            resizeObserver.disconnect()
            resizeObserver = null
        }
        getBrowserWindow()?.removeEventListener('resize', measureViewport)
    }

    const attachScrollListeners = () => {
        detachScrollListeners()
        const element = scrollContainer.value
        if (!element || !isActive.value) return

        activeScrollElement = element
        activeScrollElement.addEventListener('scroll', handleScroll, { passive: true })

        if (typeof ResizeObserver !== 'undefined') {
            resizeObserver = new ResizeObserver(measureViewport)
            resizeObserver.observe(element)
        } else {
            getBrowserWindow()?.addEventListener('resize', measureViewport)
        }

        handleScroll()
    }

    const effectiveItemHeight = computed(() => Math.max(1, estimatedItemHeight))
    const gap = Math.max(0, itemGap)
    // Prefix offsets retain measured heights across virtual-window changes.
    // Rows can wrap when the inspector opens, so a fixed pitch is insufficient.
    const itemOffsets = computed(() => {
        void measurementVersion.value
        const offsets = [0]
        for (const item of items.value) {
            offsets.push(offsets[offsets.length - 1]! + (measuredHeights.get(getItemKey(item)) ?? effectiveItemHeight.value) + gap)
        }
        return offsets
    })
    const indexAtOffset = (offset: number) => {
        let low = 0
        let high = items.value.length
        while (low < high) {
            const mid = Math.floor((low + high + 1) / 2)
            if (itemOffsets.value[mid]! <= offset) low = mid
            else high = mid - 1
        }
        return Math.min(low, Math.max(0, items.value.length - 1))
    }
    const visibleStartIndex = computed(() => {
        if (!isActive.value || items.value.length === 0) return 0
        return Math.max(0, indexAtOffset(scrollTop.value) - overscan)
    })
    const visibleEndIndex = computed(() => {
        if (!isActive.value) return Math.min(items.value.length, batchSize)
        const viewportEnd = indexAtOffset(scrollTop.value + viewportHeight.value) + 1 + overscan
        return Math.min(items.value.length, Math.max(
            visibleStartIndex.value + batchSize + overscan * 2,
            viewportEnd,
        ))
    })
    const visibleItems = computed(() => items.value.slice(visibleStartIndex.value, visibleEndIndex.value))
    const virtualPaddingTop = computed(() => itemOffsets.value[visibleStartIndex.value] || 0)
    const virtualPaddingBottom = computed(() => Math.max(0,
        itemOffsets.value[items.value.length]! - itemOffsets.value[visibleEndIndex.value]!,
    ))

    const measureItems = () => {
        measurementPending = false
        if (!itemElements.size) return
        const element = scrollContainer.value
        const previousScrollTop = scrollTop.value
        const wasAtBottom = !!element && element.scrollHeight > element.clientHeight
            && element.scrollHeight - element.clientHeight - element.scrollTop <= 1
        const anchorIndex = indexAtOffset(scrollTop.value)
        const oldAnchorOffset = itemOffsets.value[anchorIndex] || 0
        let changed = false
        for (const [element, key] of itemElements) {
            const height = element.getBoundingClientRect().height
            if (height > 0 && measuredHeights.get(key) !== height) {
                measuredHeights.set(key, height)
                changed = true
            }
        }
        if (!changed) return
        measurementVersion.value++
        const adjustment = (itemOffsets.value[anchorIndex] || 0) - oldAnchorOffset
        // Wait for spacer geometry before setting scrollTop, or browsers clamp
        // the correction against the old scroll height near the list's end.
        void nextTick(() => {
            if (!element || scrollContainer.value !== element || scrollTop.value !== previousScrollTop) return
            if (wasAtBottom) element.scrollTop = element.scrollHeight
            else if (adjustment) element.scrollTop = previousScrollTop + adjustment
            handleScroll()
        })
    }
    const scheduleItemMeasurement = () => {
        if (measurementPending) return
        measurementPending = true
        void nextTick(measureItems)
    }
    const setItemElement = (item: T, element: HTMLElement | null) => {
        const key = getItemKey(item)
        for (const [previous, previousKey] of itemElements) {
            if (previousKey === key && previous !== element) {
                itemResizeObserver?.unobserve(previous)
                itemElements.delete(previous)
            }
        }
        if (!element || itemElements.has(element)) return
        itemElements.set(element, key)
        if (!itemResizeObserver && typeof ResizeObserver !== 'undefined') {
            itemResizeObserver = new ResizeObserver(scheduleItemMeasurement)
        }
        itemResizeObserver?.observe(element)
        scheduleItemMeasurement()
    }

    const hasMoreItems = computed(() => visibleEndIndex.value < items.value.length)
    const visibleItemCount = computed(() => visibleItems.value.length)

    const resetVisibleItems = () => {
        scrollTop.value = 0
        if (scrollContainer.value) {
            scrollContainer.value.scrollTop = 0
            measureViewport()
        }
    }

    watch([
        () => scrollContainer.value,
        () => isActive.value,
    ], ([, active]) => {
        if (!active) {
            detachScrollListeners()
            return
        }

        void nextTick(() => {
            attachScrollListeners()
        })
    }, { immediate: true })

    watch(items, (currentItems) => {
        const keys = new Set(currentItems.map(getItemKey))
        for (const key of measuredHeights.keys()) {
            if (!keys.has(key)) measuredHeights.delete(key)
        }
        if (!currentItems.length) resetVisibleItems()
    })

    onUnmounted(() => {
        detachScrollListeners()
        itemResizeObserver?.disconnect()
        itemElements.clear()
    })

    return {
        setItemElement,
        getItemOffset: (index: number) => itemOffsets.value[Math.max(0, Math.min(index, items.value.length))] || 0,
        visibleItems,
        hasMoreItems,
        visibleItemCount,
        visibleStartIndex,
        visibleEndIndex,
        virtualPaddingTop,
        virtualPaddingBottom,
        scrollContainer,
        resetVisibleItems,
        /** Puts the list at ``top`` and updates the rendered window at once. */
        scrollToTop: (top: number) => {
            const element = scrollContainer.value
            if (!element) return
            element.scrollTop = Math.max(0, top)
            handleScroll()
        },
        estimatedItemHeight: effectiveItemHeight,
    }
}
