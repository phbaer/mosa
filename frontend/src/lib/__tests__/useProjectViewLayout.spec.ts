// @vitest-environment jsdom
import { mount } from '@vue/test-utils'
import { computed, defineComponent, ref } from 'vue'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { useProjectViewLayout } from '../useProjectViewLayout'

const setViewportWidth = (width: number) => {
    Object.defineProperty(window, 'innerWidth', {
        configurable: true,
        writable: true,
        value: width,
    })
}

describe('project review layout', () => {
    afterEach(() => vi.restoreAllMocks())

    it.each([
        [390, false, false, false, false],
        [1280, false, false, true, false],
        [1600, false, false, true, true],
        [1280, true, true, false, false],
        [1439, true, true, false, false],
        [1440, true, true, false, true],
    ] as const)('chooses rails at %ipx with detail open %s', (width, detail, backlog, filters, stats) => {
        setViewportWidth(width)
        let layout!: ReturnType<typeof useProjectViewLayout>
        const wrapper = mount(defineComponent({
            setup() {
                layout = useProjectViewLayout(ref('analysis'), computed(() => detail))
                return () => null
            },
        }))
        expect(layout.showReviewBacklog.value).toBe(backlog)
        expect(layout.isFilterRailVisible.value).toBe(filters)
        expect(layout.showStatisticsRail.value).toBe(stats)
        setViewportWidth(390)
        window.dispatchEvent(new Event('resize'))
        expect(layout.showStatisticsRail.value).toBe(false)
        expect(layout.showReviewBacklog.value).toBe(false)
        wrapper.unmount()
    })
})
