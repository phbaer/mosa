// @vitest-environment jsdom
import { mount } from '@vue/test-utils'
import { computed, defineComponent, nextTick, reactive, ref } from 'vue'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { BUILT_IN_SORT, clearDefaultSort, loadDefaultSort, saveDefaultSort } from '../projectVulnSort'
import { useProjectVulnFilters } from '../useProjectVulnFilters'

describe('per-user default sort', () => {
    beforeEach(() => localStorage.clear())

    it('falls back to the built-in order when nothing is saved', () => {
        expect(loadDefaultSort('alice')).toEqual({ sortBy: 'exploitation', sortOrder: 'desc' })
        expect(loadDefaultSort('')).toEqual(BUILT_IN_SORT)
    })

    it('keeps a choice per username and clears it back to the built-in order', () => {
        saveDefaultSort('alice', { sortBy: 'id', sortOrder: 'asc' })
        saveDefaultSort('bob', { sortBy: 'rescored', sortOrder: 'desc' })
        expect(loadDefaultSort('alice')).toEqual({ sortBy: 'id', sortOrder: 'asc' })
        expect(loadDefaultSort('bob')).toEqual({ sortBy: 'rescored', sortOrder: 'desc' })
        clearDefaultSort('alice')
        expect(loadDefaultSort('alice')).toEqual(BUILT_IN_SORT)
        expect(loadDefaultSort('bob').sortBy).toBe('rescored')
    })

    it('ignores unknown sort keys, bad orders and unreadable storage', () => {
        localStorage.setItem('mosa_default_sort:carol', JSON.stringify({ sortBy: 'not-a-sort', sortOrder: 'desc' }))
        expect(loadDefaultSort('carol')).toEqual(BUILT_IN_SORT)
        localStorage.setItem('mosa_default_sort:carol', JSON.stringify({ sortBy: 'id', sortOrder: 'sideways' }))
        expect(loadDefaultSort('carol')).toEqual(BUILT_IN_SORT)
        localStorage.setItem('mosa_default_sort:carol', '{not json')
        expect(loadDefaultSort('carol')).toEqual(BUILT_IN_SORT)
        saveDefaultSort('carol', { sortBy: 'not-a-sort', sortOrder: 'asc' })
        expect(localStorage.getItem('mosa_default_sort:carol')).toBe('{not json')
    })
})

describe('project filters follow the user default sort', () => {
    beforeEach(() => localStorage.clear())

    const mountWith = (defaultSort: { sortBy: string; sortOrder: 'asc' | 'desc' }) => {
        const route = reactive({ path: '/projects/p1/Project', query: {} as Record<string, unknown> })
        const router = { replace: vi.fn((location: unknown) => Promise.resolve(location)) }
        const sort = ref(defaultSort)
        let filters!: ReturnType<typeof useProjectVulnFilters>
        const Harness = defineComponent({
            setup() {
                filters = useProjectVulnFilters({
                    route,
                    router: router as any,
                    currentUserRole: computed(() => 'ANALYST'),
                    defaultSort: computed(() => sort.value),
                })
                return {}
            },
            template: '<div />',
        })
        mount(Harness)
        return { filters, sort }
    }

    it('opens with the default and resets to it, not to the built-in order', async () => {
        const { filters, sort } = mountWith({ sortBy: 'id', sortOrder: 'asc' })
        await nextTick()
        expect(filters.sortBy.value).toBe('id')
        expect(filters.sortOrder.value).toBe('asc')
        filters.sortBy.value = 'score'
        filters.sortOrder.value = 'desc'
        filters.resetFilters()
        expect(filters.sortBy.value).toBe('id')
        expect(filters.sortOrder.value).toBe('asc')
        sort.value = { sortBy: 'rescored', sortOrder: 'desc' }
        filters.resetFilters()
        expect(filters.sortBy.value).toBe('rescored')
    })

    it('keeps the built-in order when no default is given', async () => {
        const route = reactive({ path: '/projects/p1/Project', query: {} as Record<string, unknown> })
        const router = { replace: vi.fn((location: unknown) => Promise.resolve(location)) }
        let filters!: ReturnType<typeof useProjectVulnFilters>
        const Harness = defineComponent({
            setup() {
                filters = useProjectVulnFilters({ route, router: router as any, currentUserRole: computed(() => 'ANALYST') })
                return {}
            },
            template: '<div />',
        })
        mount(Harness)
        await nextTick()
        expect(filters.sortBy.value).toBe('exploitation')
        expect(filters.sortOrder.value).toBe('desc')
    })
})
