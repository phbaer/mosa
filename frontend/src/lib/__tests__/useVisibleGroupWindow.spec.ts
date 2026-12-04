// @vitest-environment jsdom
import { flushPromises, mount } from '@vue/test-utils'
import { computed, defineComponent, nextTick, ref } from 'vue'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { useVisibleGroupWindow } from '../useVisibleGroupWindow'

const setClientHeight = (element: Element, height: number) => {
    Object.defineProperty(element, 'clientHeight', {
        configurable: true,
        value: height,
    })
}

describe('useVisibleGroupWindow', () => {
    afterEach(() => {
        vi.unstubAllGlobals()
    })

    it('exposes the initial fallback window before a scroll container is measured', () => {
        const Harness = defineComponent({
            setup() {
                const items = ref([1, 2, 3, 4, 5])
                const isActive = ref(true)
                return useVisibleGroupWindow({
                    items: computed(() => items.value),
                    isActive,
                    batchSize: 2,
                    estimatedItemHeight: 10,
                    overscan: 1,
                })
            },
            template: `
                <div>
                    <span data-testid="visible-count">{{ visibleItems.length }}</span>
                    <span data-testid="first-item">{{ visibleItems[0] }}</span>
                </div>
            `,
        })

        const wrapper = mount(Harness)

        expect(wrapper.get('[data-testid="visible-count"]').text()).toBe('4')
        expect(wrapper.get('[data-testid="first-item"]').text()).toBe('1')
    })

    it('renders only the viewport window plus overscan as the container scrolls', async () => {
        vi.stubGlobal('ResizeObserver', undefined)
        const items = Array.from({ length: 20 }, (_, index) => index + 1)

        const Harness = defineComponent({
            setup() {
                const isActive = ref(true)
                return useVisibleGroupWindow({
                    items: computed(() => items),
                    isActive,
                    batchSize: 2,
                    estimatedItemHeight: 10,
                    overscan: 1,
                })
            },
            template: `
                <div ref="scrollContainer" data-testid="scroll">
                    <span data-testid="visible-count">{{ visibleItems.length }}</span>
                    <span data-testid="first-item">{{ visibleItems[0] }}</span>
                    <span data-testid="start-index">{{ visibleStartIndex }}</span>
                    <span data-testid="top-pad">{{ virtualPaddingTop }}</span>
                    <span data-testid="bottom-pad">{{ virtualPaddingBottom }}</span>
                </div>
            `,
        })

        const wrapper = mount(Harness)
        await nextTick()

        const scroll = wrapper.get('[data-testid="scroll"]').element as HTMLElement
        setClientHeight(scroll, 50)
        scroll.dispatchEvent(new Event('scroll'))
        await nextTick()

        expect(wrapper.get('[data-testid="visible-count"]').text()).toBe('7')
        expect(wrapper.get('[data-testid="first-item"]').text()).toBe('1')
        expect(wrapper.get('[data-testid="bottom-pad"]').text()).toBe('130')

        scroll.scrollTop = 80
        scroll.dispatchEvent(new Event('scroll'))
        await nextTick()

        expect(wrapper.get('[data-testid="start-index"]').text()).toBe('7')
        expect(wrapper.get('[data-testid="first-item"]').text()).toBe('8')
        expect(wrapper.get('[data-testid="top-pad"]').text()).toBe('70')
    })

    it('resets to the top of the virtual list', async () => {
        vi.stubGlobal('ResizeObserver', undefined)
        const sourceItems = ref(Array.from({ length: 20 }, (_, index) => index + 1))

        const Harness = defineComponent({
            setup() {
                const isActive = ref(true)
                return {
                    ...useVisibleGroupWindow({
                        items: computed(() => sourceItems.value),
                        isActive,
                        batchSize: 2,
                        estimatedItemHeight: 10,
                        overscan: 1,
                    }),
                }
            },
            template: `
                <div ref="scrollContainer" data-testid="scroll">
                    <span data-testid="first-item">{{ visibleItems[0] }}</span>
                    <button data-testid="reset" @click="resetVisibleItems">Reset</button>
                </div>
            `,
        })

        const wrapper = mount(Harness)
        await nextTick()

        const scroll = wrapper.get('[data-testid="scroll"]').element as HTMLElement
        setClientHeight(scroll, 50)
        scroll.scrollTop = 80
        scroll.dispatchEvent(new Event('scroll'))
        await nextTick()

        expect(wrapper.get('[data-testid="first-item"]').text()).toBe('8')

        await wrapper.get('[data-testid="reset"]').trigger('click')
        await nextTick()

        expect(scroll.scrollTop).toBe(0)
        expect(wrapper.get('[data-testid="first-item"]').text()).toBe('1')
    })
    it('keeps the final rows rendered when a stale estimate puts scrolling beyond the estimated total', async () => {
        const source = Array.from({ length: 100 }, (_, index) => index)
        const Harness = defineComponent({
            setup: () => useVisibleGroupWindow({
                items: computed(() => source), isActive: ref(true), batchSize: 40,
                estimatedItemHeight: 88, overscan: 8,
            }),
            template: '<div ref="scrollContainer"><span data-testid="first">{{ visibleItems[0] }}</span><span data-testid="last">{{ visibleItems.at(-1) }}</span></div>',
        })
        const wrapper = mount(Harness)
        await nextTick()
        const scroll = wrapper.element as HTMLElement
        setClientHeight(scroll, 500)
        // 56 rendered cards at 200px plus the remaining estimated spacer:
        // the previous implementation starts at index154 and renders no rows.
        scroll.scrollTop = 56 * 200 + 44 * 88 - 500
        scroll.dispatchEvent(new Event('scroll'))
        await nextTick()
        expect(wrapper.get('[data-testid="first"]').text()).toBe('91')
        expect(wrapper.get('[data-testid="last"]').text()).toBe('99')
        wrapper.unmount()
    })

    it('uses measured varying heights and gaps, updating offsets after responsive reflow', async () => {
        const observers: { callback: ResizeObserverCallback; elements: Set<Element> }[] = []
        vi.stubGlobal('ResizeObserver', class {
            callback: ResizeObserverCallback
            elements = new Set<Element>()
            constructor(callback: ResizeObserverCallback) { this.callback = callback; observers.push(this) }
            observe(element: Element) { this.elements.add(element) }
            unobserve(element: Element) { this.elements.delete(element) }
            disconnect() { this.elements.clear() }
        })
        const heights = new Map<number, number>(Array.from({ length: 100 }, (_, index) => [index, index % 2 ? 240 : 160]))
        const rect = vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
            return { height: heights.get(Number(this.dataset.index)) || 0 } as DOMRect
        })
        let api: ReturnType<typeof useVisibleGroupWindow<{ id: number }>>
        const Harness = defineComponent({
            setup() {
                api = useVisibleGroupWindow({
                    items: computed(() => Array.from({ length: 100 }, (_, id) => ({ id }))),
                    getItemKey: item => item.id, itemGap: 8, isActive: ref(true), batchSize: 4,
                    estimatedItemHeight: 88, overscan: 1,
                })
                return api
            },
            template: `<div ref="scrollContainer"><div v-for="item in visibleItems" :key="item.id" :data-index="item.id" :ref="element => setItemElement(item, element)"></div></div>`,
        })
        const wrapper = mount(Harness)
        await flushPromises()
        expect(api!.getItemOffset(2)).toBe(160 + 8 + 240 + 8)
        expect(api!.virtualPaddingBottom.value).toBe(94 * 96)
        const scroll = wrapper.element as HTMLElement
        setClientHeight(scroll, 500)
        scroll.scrollTop = api!.getItemOffset(4) + 10
        scroll.dispatchEvent(new Event('scroll'))
        await flushPromises()
        expect(api!.visibleStartIndex.value).toBe(3)
        // A rendered row above the viewport grows when the list narrows.
        heights.set(3, 300)
        for (const observer of observers) observer.callback([], observer as unknown as ResizeObserver)
        await flushPromises()
        expect(api!.getItemOffset(4)).toBe(160 + 8 + 240 + 8 + 160 + 8 + 300 + 8)
        expect(scroll.scrollTop).toBe(api!.getItemOffset(4) + 10)
        // Model the browser's scroll clamp while deferred measurements grow
        // the final window; reaching the end must not require another scroll.
        let browserScrollTop = scroll.scrollTop
        Object.defineProperty(scroll, 'scrollHeight', {
            configurable: true, get: () => api!.getItemOffset(100) - 8,
        })
        Object.defineProperty(scroll, 'scrollTop', {
            configurable: true, get: () => browserScrollTop,
            set: value => { browserScrollTop = Math.max(0, Math.min(value, scroll.scrollHeight - scroll.clientHeight)) },
        })
        scroll.scrollTop = scroll.scrollHeight
        scroll.dispatchEvent(new Event('scroll'))
        await flushPromises()
        expect(api!.visibleItems.value.at(-1)?.id).toBe(99)
        expect(scroll.scrollTop).toBe(scroll.scrollHeight - scroll.clientHeight)
        heights.set(99, 400)
        for (const observer of observers) observer.callback([], observer as unknown as ResizeObserver)
        await flushPromises()
        expect(scroll.scrollTop).toBe(scroll.scrollHeight - scroll.clientHeight)
        wrapper.unmount()
        expect(observers.every(observer => observer.elements.size === 0)).toBe(true)
        rect.mockRestore()
    })

})
