import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

/**
 * Whether the card keeps its header and tabs in place and scrolls only the
 * content of the tab. The host asks for it with `scrollTabsOnly`; a short
 * phone screen has no room for a fixed header, so there the whole card scrolls.
 */
export function useVulnCardViewport(scrollTabsOnly: () => boolean) {
    const shortPhone = () => globalThis.innerWidth < 768 && globalThis.innerHeight < 680
    const shortViewport = ref(shortPhone())
    const measure = () => { shortViewport.value = shortPhone() }

    onMounted(() => window.addEventListener('resize', measure))
    onBeforeUnmount(() => window.removeEventListener('resize', measure))

    return { fixedCardHeader: computed(() => scrollTabsOnly() && !shortViewport.value) }
}
