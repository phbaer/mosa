import { computed, nextTick, ref, useTemplateRef, watch } from 'vue'

/** Only open cards measure the page. The modal owns its own scrolling. */
export function useVulnCardViewport(inModal: () => boolean, scrollTabsOnly: () => boolean) {
    const expanded = ref(inModal())
    const headerEl = useTemplateRef<HTMLElement>('headerEl')
    const detailsEl = ref<HTMLElement | null>(null)
    const detailsMaxHeight = ref('calc(100vh - 8rem)')
    const shortPhone = () => globalThis.innerWidth < 768 && globalThis.innerHeight < 680
    const shortViewport = ref(shortPhone())
    const fixedCardHeader = computed(() => scrollTabsOnly() && !shortViewport.value)

    function measure() {
        shortViewport.value = shortPhone()
        if (inModal() || !detailsEl.value) return
        const height = globalThis.innerHeight || document.documentElement.clientHeight
        const top = detailsEl.value.getBoundingClientRect().top
        const footer = document.querySelector('footer.fixed.bottom-0')?.getBoundingClientRect().height ?? 0
        detailsMaxHeight.value = `${Math.max(220, Math.floor(height - top - Math.round(footer) - 16))}px`
    }

    watch(expanded, async (open, _, onCleanup) => {
        if (!open || typeof window === 'undefined') return
        let current = true
        window.addEventListener('resize', measure)
        onCleanup(() => {
            current = false
            window.removeEventListener('resize', measure)
        })
        await nextTick()
        if (!current) return
        if (!inModal() && headerEl.value) {
            const sticky = document.querySelector('header.sticky.top-0')?.getBoundingClientRect().height ?? 0
            const top = window.scrollY + headerEl.value.getBoundingClientRect().top - Math.round(sticky) - 12
            window.scrollTo({ top: Math.max(0, top), behavior: 'auto' })
        }
        measure()
    }, { immediate: true, flush: 'post' })

    return { expanded, detailsEl, detailsMaxHeight, fixedCardHeader }
}
