import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import SystemPanel from '../SystemPanel.vue'
import * as api from '../../lib/api'

vi.mock('../../lib/api', () => ({
    getSystemOverview: vi.fn(),
    saveVacuumPolicy: vi.fn(),
    setTimerInterval: vi.fn(),
    vacuumDatabase: vi.fn(),
}))

const timer = (overrides: Record<string, unknown> = {}) => ({
    name: 'grouped_task_cleanup',
    label: 'Grouped task cleanup',
    description: 'Removes finished tasks.',
    owner: 'main',
    minimum_seconds: 10,
    maximum_seconds: 3600,
    default_seconds: 60,
    override_seconds: null,
    effective_seconds: 60,
    configurable: true,
    runs: 4,
    failures: 0,
    last_status: 'ok',
    last_error: null,
    last_started_at: '2026-12-20T08:00:00+00:00',
    last_finished_at: '2026-12-20T08:00:01+00:00',
    last_duration_ms: 3,
    next_due_at: '2026-12-20T08:01:01+00:00',
    ...overrides,
})

const database = (overrides: Record<string, unknown> = {}) => ({
    key: 'main',
    label: 'Main database',
    file: 'mosa.sqlite3',
    exists: true,
    size_bytes: 2 * 1024 * 1024,
    wal_bytes: 0,
    shm_bytes: 0,
    page_size: 4096,
    page_count: 512,
    free_pages: 128,
    reclaimable_bytes: 512 * 1024,
    free_ratio: 0.25,
    journal_mode: 'wal',
    auto_vacuum: 'none',
    tables: [{ name: 'items', rows: 4000 }],
    entries: 4000,
    error: null,
    state: null,
    ...overrides,
})

const overview = (overrides: Record<string, unknown> = {}) => ({
    process: { version: '1.2.3', python: '3.15.2', pid: 42, started_at: '2026-12-20T07:00:00Z', uptime_seconds: 3600 },
    timers: [timer()],
    databases: [database()],
    unmanaged_files: [{ path: 'data/dt_cache/advisory_index.sqlite3', size_bytes: 2_200_000_000, modified_at: '2026-01-01T00:00:00Z' }],
    vacuum_policy: { enabled: true, interval_hours: 168, min_free_ratio: 0.2, max_size_mb: 1024 },
    ...overrides,
})

const mountPanel = async () => {
    const wrapper = mount(SystemPanel)
    await flushPromises()
    return wrapper
}

describe('SystemPanel', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(api.getSystemOverview).mockResolvedValue(overview() as any)
    })

    it('shows the process, timers, databases, policy and unmanaged files', async () => {
        const wrapper = await mountPanel()

        expect(wrapper.text()).toContain('1.2.3')
        expect(wrapper.find('[data-testid="timer-grouped_task_cleanup"]').text()).toContain('Grouped task cleanup')
        expect(wrapper.find('[data-testid="database-main"]').text()).toContain('Main database')
        expect(wrapper.find('[data-testid="database-main"]').text()).toContain('25%')
        expect(wrapper.find('[data-testid="system-unmanaged"]').text()).toContain('advisory_index.sqlite3')
        expect(wrapper.find('[data-testid="system-vacuum-policy"]').exists()).toBe(true)
    })

    it('saves a changed interval and reports the stored value', async () => {
        const wrapper = await mountPanel()
        vi.mocked(api.setTimerInterval).mockResolvedValue(
            timer({ override_seconds: 120, effective_seconds: 120 }) as any,
        )

        await wrapper.find('#interval-grouped_task_cleanup').setValue(120)
        await wrapper.find('[data-testid="timer-grouped_task_cleanup"] form').trigger('submit')
        await flushPromises()

        expect(api.setTimerInterval).toHaveBeenCalledWith('grouped_task_cleanup', 120)
        expect(wrapper.text()).toContain('Saved')
        expect(wrapper.find('[data-testid="timer-grouped_task_cleanup"]').text()).toContain('changed')
    })

    it('clears an override with the use-default button', async () => {
        vi.mocked(api.getSystemOverview).mockResolvedValue(
            overview({ timers: [timer({ override_seconds: 120, effective_seconds: 120 })] }) as any,
        )
        const wrapper = await mountPanel()
        vi.mocked(api.setTimerInterval).mockResolvedValue(timer() as any)

        const button = wrapper.findAll('button').find((item) => item.text() === 'Use default')!
        await button.trigger('click')
        await flushPromises()

        expect(api.setTimerInterval).toHaveBeenCalledWith('grouped_task_cleanup', null)
    })

    it('shows the server reason when a timer change is refused', async () => {
        const wrapper = await mountPanel()
        vi.mocked(api.setTimerInterval).mockRejectedValue({
            response: { data: { detail: 'The interval must be between 10 and 3600 seconds' } },
        })

        await wrapper.find('[data-testid="timer-grouped_task_cleanup"] form').trigger('submit')
        await flushPromises()

        expect(wrapper.find('[role="alert"]').text()).toBe('The interval must be between 10 and 3600 seconds')
    })

    it('rebuilds one database on request and refreshes the overview', async () => {
        const wrapper = await mountPanel()
        vi.mocked(api.vacuumDatabase).mockResolvedValue({
            key: 'main',
            status: 'ok',
            reason: 'manual by admin',
            error: null,
            started_at: '2026-12-20T08:00:00Z',
            finished_at: '2026-12-20T08:00:02Z',
            bytes_before: 2 * 1024 * 1024,
            bytes_after: 1024 * 1024,
        } as any)

        const button = wrapper.findAll('button').find((item) => item.text() === 'Rebuild now')!
        await button.trigger('click')
        await flushPromises()

        expect(api.vacuumDatabase).toHaveBeenCalledWith('main')
        expect(api.getSystemOverview).toHaveBeenCalledTimes(2)
        expect(wrapper.text()).toContain('2.0 MB → 1.0 MB')
    })

    it('saves the policy with the free-page share as a ratio', async () => {
        const wrapper = await mountPanel()
        vi.mocked(api.saveVacuumPolicy).mockResolvedValue({
            enabled: false, interval_hours: 48, min_free_ratio: 0.35, max_size_mb: 512,
        })

        const form = wrapper.find('[data-testid="system-vacuum-policy"]')
        await form.find('input[type="checkbox"]').setValue(false)
        const numbers = form.findAll('input[type="number"]')
        await numbers[0].setValue(48)
        await numbers[1].setValue(35)
        await numbers[2].setValue(512)
        await form.trigger('submit')
        await flushPromises()

        expect(api.saveVacuumPolicy).toHaveBeenCalledWith({
            enabled: false,
            interval_hours: 48,
            min_free_ratio: 0.35,
            max_size_mb: 512,
        })
    })

    it('shows the failure when the overview cannot be loaded', async () => {
        vi.mocked(api.getSystemOverview).mockRejectedValue(new Error('offline'))
        const wrapper = await mountPanel()

        expect(wrapper.find('[role="alert"]').exists()).toBe(true)
    })
})
