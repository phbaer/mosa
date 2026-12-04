import { computed, onMounted, onUnmounted, ref, type ComputedRef, type Ref } from 'vue'

const FILTER_RAIL_MIN_VIEWPORT = 1280

export function useProjectViewLayout(
    viewMode: Ref<string>,
    detailOpen: ComputedRef<boolean>,
) {
    const viewportWidth = ref(typeof window === 'undefined' ? FILTER_RAIL_MIN_VIEWPORT : window.innerWidth)
    const showReviewBacklog = computed(() => detailOpen.value && viewportWidth.value >= 1200)
    const showStatisticsRail = computed(() => viewMode.value === 'analysis'
        && viewportWidth.value >= 1440)
    const isFilterRailVisible = computed(() => viewMode.value === 'analysis' && !detailOpen.value
        && viewportWidth.value >= FILTER_RAIL_MIN_VIEWPORT)

    const updateViewportWidth = () => {
        if (typeof window === 'undefined') return
        viewportWidth.value = window.innerWidth
    }

    onMounted(() => {
        updateViewportWidth()
        window.addEventListener('resize', updateViewportWidth)
    })

    onUnmounted(() => {
        if (typeof window === 'undefined') return
        window.removeEventListener('resize', updateViewportWidth)
    })

    return { showReviewBacklog, showStatisticsRail, isFilterRailVisible }
}
