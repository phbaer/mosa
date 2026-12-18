import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import AdvisoryFeedsPanel from '../AdvisoryFeedsPanel.vue'
import * as api from '../../lib/api'

vi.mock('../../lib/api', () => ({
    getAdvisoryFeeds: vi.fn(),
    runAdvisoryFeeds: vi.fn(),
    recheckUploadedProjects: vi.fn(),
}))

const feed = (overrides: Partial<api.AdvisoryFeedStatus>): api.AdvisoryFeedStatus => ({
    key: 'osv:PyPI', name: 'osv:PyPI', role: 'matching', licence: 'CC-BY-4.0', attribution: 'OSV',
    enabled: true, delta: true, records: 5, status: 'ok', mode: 'delta',
    last_attempt: '2026-12-13T10:00:00+00:00', last_success: '2026-12-13T10:00:00+00:00',
    last_error: null, note: null, stored: 1, rejected: 0, ...overrides,
})

const state = (overrides: Partial<api.AdvisoryFeeds> = {}): api.AdvisoryFeeds => ({
    feeds: [
        feed({}),
        feed({ key: 'csaf:bsi-wid-white', name: 'csaf:bsi-wid-white', enabled: false, delta: false, status: 'never', mode: null, last_success: null, records: 0 }),
    ],
    running: false,
    interval_hours: 24,
    ...overrides,
})

describe('AdvisoryFeedsPanel', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(api.getAdvisoryFeeds).mockResolvedValue(state())
        vi.mocked(api.runAdvisoryFeeds).mockResolvedValue(undefined)
    })

    it('lists each feed with its state, licence and the disabled marker', async () => {
        const wrapper = mount(AdvisoryFeedsPanel)
        await flushPromises()
        const pypi = wrapper.find('[data-testid="advisory-feed-osv:PyPI"]').text()
        expect(pypi).toContain('Up to date')
        expect(pypi).toContain('Changes only')
        // The licence is stated once, in the card of the source.
        expect(wrapper.find('[data-testid="advisory-family-osv"]').text()).toContain('CC-BY-4.0')
        const csaf = wrapper.find('[data-testid="advisory-feed-csaf:bsi-wid-white"]').text()
        expect(csaf).toContain('Disabled')
        expect(wrapper.find('[data-testid="advisory-run-csaf:bsi-wid-white"]').attributes('disabled')).toBeDefined()
        expect(wrapper.find('[data-testid="advisory-run-osv:PyPI"]').attributes('disabled')).toBeUndefined()
    })

    it('starts one feed and reloads its state', async () => {
        const wrapper = mount(AdvisoryFeedsPanel)
        await flushPromises()
        await wrapper.find('[data-testid="advisory-run-osv:PyPI"]').trigger('click')
        await flushPromises()
        expect(api.runAdvisoryFeeds).toHaveBeenCalledWith('osv:PyPI')
        expect(api.getAdvisoryFeeds).toHaveBeenCalledTimes(2)
    })

    it('starts every feed from the run-all button', async () => {
        const wrapper = mount(AdvisoryFeedsPanel)
        await flushPromises()
        await wrapper.find('[data-testid="advisory-run-all"]').trigger('click')
        await flushPromises()
        expect(api.runAdvisoryFeeds).toHaveBeenCalledWith(undefined)
    })

    it('disables the run buttons while a sync is running', async () => {
        vi.mocked(api.getAdvisoryFeeds).mockResolvedValue(state({ running: true }))
        const wrapper = mount(AdvisoryFeedsPanel)
        await flushPromises()
        const runAll = wrapper.find('[data-testid="advisory-run-all"]')
        expect(runAll.text()).toContain('Syncing')
        expect(runAll.attributes('disabled')).toBeDefined()
        expect(wrapper.find('[data-testid="advisory-run-osv:PyPI"]').attributes('disabled')).toBeDefined()
        wrapper.unmount()
    })

    const alerts = (wrapper: ReturnType<typeof mount>) => wrapper.findAll('[role="alert"]').map(alert => alert.text())

    it('reports a failed load and a refused start', async () => {
        vi.mocked(api.getAdvisoryFeeds).mockRejectedValueOnce(new Error('down'))
        const wrapper = mount(AdvisoryFeedsPanel)
        await flushPromises()
        expect(alerts(wrapper)).toEqual(['Could not load the feeds.'])

        vi.mocked(api.getAdvisoryFeeds).mockResolvedValue(state())
        vi.mocked(api.runAdvisoryFeeds).mockRejectedValueOnce({ response: { data: { detail: 'already running' } } })
        await wrapper.find('[data-testid="advisory-run-all"]').trigger('click')
        await flushPromises()
        // The state is read again after a refused start, and this time it loads.
        expect(api.getAdvisoryFeeds).toHaveBeenCalledTimes(2)
        expect(alerts(wrapper)).toEqual(['Could not start the sync: already running'])
    })

    it('does not show a validation error list as the reason of a refused start', async () => {
        const wrapper = mount(AdvisoryFeedsPanel)
        await flushPromises()
        vi.mocked(api.runAdvisoryFeeds).mockRejectedValueOnce(Object.assign(new Error('Request failed with status code 422'), {
            response: { status: 422, data: { detail: [{ loc: ['path', 'key'], msg: 'invalid' }] } },
        }))
        await wrapper.find('[data-testid="advisory-run-all"]').trigger('click')
        await flushPromises()
        expect(alerts(wrapper)).toEqual(['Could not start the sync: Request failed with status code 422'])
    })

    describe('the check of all projects', () => {
        const check = async (wrapper: ReturnType<typeof mount>) => {
            await wrapper.find('[data-testid="advisory-recheck"]').trigger('click')
            await flushPromises()
        }
        const message = (wrapper: ReturnType<typeof mount>) => wrapper.find('[data-testid="advisory-recheck-message"]')

        it('asks for it and says how many versions are checked', async () => {
            vi.mocked(api.recheckUploadedProjects).mockResolvedValue({ requested: 3, already_requested: 1 })
            const wrapper = mount(AdvisoryFeedsPanel)
            await flushPromises()
            await check(wrapper)
            expect(api.recheckUploadedProjects).toHaveBeenCalledTimes(1)
            expect(message(wrapper).text()).toBe('Checking 3 version(s) again.')
            // It reads no feed.
            expect(api.runAdvisoryFeeds).not.toHaveBeenCalled()
        })

        it('says when the check was already waiting and when there is nothing to check', async () => {
            const wrapper = mount(AdvisoryFeedsPanel)
            await flushPromises()
            vi.mocked(api.recheckUploadedProjects).mockResolvedValueOnce({ requested: 0, already_requested: 2 })
            await check(wrapper)
            expect(message(wrapper).text()).toBe('The check is already requested.')
            vi.mocked(api.recheckUploadedProjects).mockResolvedValueOnce({ requested: 0, already_requested: 0 })
            await check(wrapper)
            expect(message(wrapper).text()).toBe('There is no project from uploaded SBOMs to check.')
        })

        it('can be asked for while a sync runs', async () => {
            vi.mocked(api.getAdvisoryFeeds).mockResolvedValue(state({ running: true }))
            vi.mocked(api.recheckUploadedProjects).mockResolvedValue({ requested: 1, already_requested: 0 })
            const wrapper = mount(AdvisoryFeedsPanel)
            await flushPromises()
            expect(wrapper.find('[data-testid="advisory-recheck"]').attributes('disabled')).toBeUndefined()
            await check(wrapper)
            expect(message(wrapper).exists()).toBe(true)
            wrapper.unmount()
        })

        it('reports a refused check with its reason', async () => {
            vi.mocked(api.recheckUploadedProjects).mockRejectedValueOnce({
                response: { status: 503, data: { detail: 'The sync scheduler is not running' } },
            })
            const wrapper = mount(AdvisoryFeedsPanel)
            await flushPromises()
            await check(wrapper)
            expect(alerts(wrapper)).toEqual(['Could not start the check: The sync scheduler is not running'])
            expect(message(wrapper).exists()).toBe(false)
        })
    })

    describe('while a sync runs', () => {
        beforeEach(() => vi.useFakeTimers())
        afterEach(() => vi.useRealTimers())

        const loads = () => vi.mocked(api.getAdvisoryFeeds).mock.calls.length

        it('keeps a refused start on screen when the next refresh succeeds', async () => {
            const wrapper = mount(AdvisoryFeedsPanel)
            await flushPromises()
            // Someone else started a sync after this panel loaded: the start is refused.
            vi.mocked(api.runAdvisoryFeeds).mockRejectedValueOnce({ response: { data: { detail: 'already running' } } })
            vi.mocked(api.getAdvisoryFeeds).mockResolvedValue(state({ running: true }))
            await wrapper.find('[data-testid="advisory-run-osv:PyPI"]').trigger('click')
            await flushPromises()

            await vi.advanceTimersByTimeAsync(3000)
            expect(loads()).toBe(3)
            expect(alerts(wrapper)).toEqual(['Could not start the sync: already running'])
            wrapper.unmount()
        })

        it('refreshes every three seconds and stops when the sync has finished', async () => {
            vi.mocked(api.getAdvisoryFeeds).mockResolvedValue(state({ running: true }))
            const wrapper = mount(AdvisoryFeedsPanel)
            await flushPromises()
            expect(loads()).toBe(1)

            await vi.advanceTimersByTimeAsync(3000)
            expect(loads()).toBe(2)
            vi.mocked(api.getAdvisoryFeeds).mockResolvedValue(state({ running: false }))
            await vi.advanceTimersByTimeAsync(3000)
            expect(loads()).toBe(3)
            await vi.advanceTimersByTimeAsync(60_000)
            expect(loads()).toBe(3)
            wrapper.unmount()
        })

        it('waits twice as long after each failed refresh, and keeps the last known state', async () => {
            vi.mocked(api.getAdvisoryFeeds).mockResolvedValue(state({ running: true }))
            const wrapper = mount(AdvisoryFeedsPanel)
            await flushPromises()
            vi.mocked(api.getAdvisoryFeeds).mockRejectedValue(new Error('401'))

            await vi.advanceTimersByTimeAsync(3000)
            expect(loads()).toBe(2)
            // The next tries come after 6 s and then 12 s, not every 3 s.
            await vi.advanceTimersByTimeAsync(5000)
            expect(loads()).toBe(2)
            await vi.advanceTimersByTimeAsync(1000)
            expect(loads()).toBe(3)
            await vi.advanceTimersByTimeAsync(11_000)
            expect(loads()).toBe(3)
            await vi.advanceTimersByTimeAsync(1000)
            expect(loads()).toBe(4)
            expect(alerts(wrapper)).toEqual(['Could not load the feeds.'])
            expect(wrapper.find('[data-testid="advisory-feed-osv:PyPI"]').exists()).toBe(true)

            // A refresh that works again returns to three seconds.
            vi.mocked(api.getAdvisoryFeeds).mockResolvedValue(state({ running: true }))
            await vi.advanceTimersByTimeAsync(24_000)
            expect(loads()).toBe(5)
            await vi.advanceTimersByTimeAsync(3000)
            expect(loads()).toBe(6)
            expect(alerts(wrapper)).toEqual([])
            wrapper.unmount()
        })

        it('stops refreshing when the panel is closed', async () => {
            vi.mocked(api.getAdvisoryFeeds).mockResolvedValue(state({ running: true }))
            const wrapper = mount(AdvisoryFeedsPanel)
            await flushPromises()
            wrapper.unmount()
            await vi.advanceTimersByTimeAsync(60_000)
            expect(loads()).toBe(1)
        })
    })
})

describe('AdvisoryFeedsPanel grouping', () => {
    it('counts a store once: NVD year feeds share one count, shown once for the source', async () => {
        vi.mocked(api.getAdvisoryFeeds).mockResolvedValue(state({
            feeds: [
                feed({ key: 'nvd:2023', name: 'nvd:2023', store: 'nvd', records: 1000, attribution: 'NVD' }),
                feed({ key: 'nvd:2024', name: 'nvd:2024', store: 'nvd', records: 1000, attribution: 'NVD' }),
                feed({ key: 'nvd:modified', name: 'nvd:modified', store: 'nvd', records: 1000, attribution: 'NVD' }),
            ],
        }))
        const wrapper = mount(AdvisoryFeedsPanel)
        await flushPromises()

        expect(wrapper.find('[data-testid="advisory-family-records-nvd"]').text()).toContain('1000')
        expect(wrapper.find('[data-testid="advisory-family-records-nvd"]').text()).not.toContain('2000')
        // One pill per year (and the modified feed), not one row each.
        expect(wrapper.findAll('[data-testid^="advisory-run-nvd:"]').map(pill => pill.text())).toEqual(['2023', '2024', 'modified'])
    })

    it('sums separate stores: each OSV ecosystem has its own count', async () => {
        vi.mocked(api.getAdvisoryFeeds).mockResolvedValue(state({
            feeds: [
                feed({ key: 'osv:PyPI', store: 'osv:PyPI', records: 300 }),
                feed({ key: 'osv:npm', name: 'osv:npm', store: 'osv:npm', records: 200 }),
            ],
        }))
        const wrapper = mount(AdvisoryFeedsPanel)
        await flushPromises()

        expect(wrapper.find('[data-testid="advisory-family-records-osv"]').text()).toContain('500')
    })
})
