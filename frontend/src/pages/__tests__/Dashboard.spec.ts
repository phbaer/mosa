import { describe, it, expect, vi, beforeEach } from 'vitest'
import { ref } from 'vue'
import { mount, flushPromises } from '@vue/test-utils'
import Dashboard from '../Dashboard.vue'
import { deleteDirectProject, getDirectProjects, getProjects, startProjectArchiveExport } from '../../lib/api'
import { projectSupports } from '../../lib/projectCapabilities'

vi.mock('../../lib/api', () => ({
    getProjects: vi.fn(),
    getDirectProjects: vi.fn().mockResolvedValue([]),
    createDirectProject: vi.fn(),
    deleteDirectProject: vi.fn(),
    // Never answers: the tests only look at the request.
    startProjectArchiveExport: vi.fn(() => new Promise(() => {})),
    waitForProjectArchiveTask: vi.fn(),
    getProjectArchiveTaskDownloadUrl: vi.fn(() => ''),
}))

// What a card shows of its project: the label and the type of its icon.
const shown = (card: { get: (selector: string) => { text: () => string; attributes: (name: string) => string | undefined } }) => [
    card.get('[data-testid="project-label"]').text(),
    card.get('[data-testid="project-type"]').attributes('data-project-type'),
]

describe('Dashboard.vue', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(getDirectProjects).mockResolvedValue([])
    })

    // A direct project as the project list states it: full name, namespace, local name and flags.
    const DIRECT_SHOP = {
        uuid: 'd1', name: 'direct:shop', version: '1.0', classifier: 'APPLICATION', active: true,
        mosaNamespace: 'direct', mosaLocalName: 'shop',
        mosaCapabilities: { sync: true, assessments: true, sbomUpload: true, archive: false },
    }
    const mockProjects = [
        { uuid: '1', name: 'App A', version: '1.0', classifier: 'APPLICATION' },
        { uuid: '2', name: 'App A', version: '1.1', classifier: 'APPLICATION' },
        { uuid: '3', name: 'Lib B', version: '2.0', classifier: 'LIBRARY' },
        { uuid: '4', name: 'Other C', version: '1.0', classifier: null } // Test missing classifier
    ]

    it('shows a direct project with no versions as a card with its configuration', async () => {
        vi.mocked(getProjects).mockResolvedValue([{ ...DIRECT_SHOP, uuid: '9' }] as any)
        // The registry lists local names; the cards show them, with the type.
        vi.mocked(getDirectProjects).mockResolvedValue(['shop', 'emptied'])

        const wrapper = mount(Dashboard, {
            global: {
                provide: { user: ref({ sysadmin: true }), realRole: ref('ANALYST') },
                stubs: { RouterLink: { template: '<a :href="to"><slot /></a>', props: ['to'] } },
            },
        })
        await flushPromises()

        expect(wrapper.findAll('article').map(shown)).toEqual([['emptied', 'direct'], ['shop', 'direct']])
        const cards = wrapper.findAll('article').filter((card) => card.text().includes('emptied'))
        expect(cards).toHaveLength(1)
        expect(cards[0]!.text()).toContain('No SBOM uploaded yet')
        expect(cards[0]!.find('[data-testid="manage-sboms"]').attributes('href')).toBe('/direct-projects/emptied')
        expect(cards[0]!.find('[data-testid="delete-direct-project"]').exists()).toBe(true)
        expect(wrapper.find('[data-testid="direct-project-list"]').exists()).toBe(false)
    })

    it('deletes a direct project after confirmation and reloads the list', async () => {
        vi.mocked(getProjects).mockResolvedValue([] as any)
        vi.mocked(getDirectProjects).mockResolvedValue(['emptied'])
        vi.mocked(deleteDirectProject).mockResolvedValue({ name: 'emptied', uploads_removed: 0 })
        vi.spyOn(window, 'confirm').mockReturnValue(true)

        const wrapper = mount(Dashboard, {
            global: {
                provide: { user: ref({ sysadmin: true }), realRole: ref('ANALYST') },
                stubs: { RouterLink: { template: '<a :href="to"><slot /></a>', props: ['to'] } },
            },
        })
        await flushPromises()
        await wrapper.find('[data-testid="delete-direct-project"]').trigger('click')
        await flushPromises()

        // The question names the project as its card does, by its label.
        expect(window.confirm).toHaveBeenCalledWith('Delete emptied and all its SBOMs? This cannot be undone.')
        expect(deleteDirectProject).toHaveBeenCalledWith('emptied')
        expect(getProjects).toHaveBeenCalledTimes(2)
    })

    it('keeps the project list visible when a delete fails', async () => {
        vi.mocked(getProjects).mockResolvedValue([] as any)
        vi.mocked(getDirectProjects).mockResolvedValue(['emptied'])
        vi.mocked(deleteDirectProject).mockRejectedValue(new Error('gone'))
        vi.spyOn(window, 'confirm').mockReturnValue(true)

        const wrapper = mount(Dashboard, {
            global: {
                provide: { user: ref({ sysadmin: true }), realRole: ref('ANALYST') },
                stubs: { RouterLink: { template: '<a :href="to"><slot /></a>', props: ['to'] } },
            },
        })
        await flushPromises()
        await wrapper.find('[data-testid="delete-direct-project"]').trigger('click')
        await flushPromises()

        expect(wrapper.find('[role="alert"]').exists()).toBe(true)
        // The error is shown above the list, not instead of it.
        expect(wrapper.find('[data-testid="delete-direct-project"]').exists()).toBe(true)
    })

    it('does not offer delete to a non-sysadmin', async () => {
        vi.mocked(getProjects).mockResolvedValue([] as any)
        vi.mocked(getDirectProjects).mockResolvedValue(['emptied'])

        const wrapper = mount(Dashboard, {
            global: {
                provide: { user: ref({ sysadmin: false }), realRole: ref('REVIEWER') },
                stubs: { RouterLink: { template: '<a :href="to"><slot /></a>', props: ['to'] } },
            },
        })
        await flushPromises()

        expect(wrapper.find('[data-testid="delete-direct-project"]').exists()).toBe(false)
        expect(wrapper.find('[data-testid="manage-sboms"]').exists()).toBe(true)
    })

    it('fetches projects on mount', async () => {
        vi.mocked(getProjects).mockResolvedValue(mockProjects as any)

        const wrapper = mount(Dashboard, {
            global: { stubs: { RouterLink: { template: '<a :href="to"><slot /></a>', props: ['to'] } } }
        })

        // Initial loading state might be visible briefly
        expect(getProjects).toHaveBeenCalledWith('')

        await flushPromises()

        expect(wrapper.text()).not.toContain('Loading projects...')
        expect(wrapper.text()).toContain('APPLICATION')
        expect(wrapper.text()).toContain('LIBRARY')
        expect(wrapper.text()).toContain('Unclassified')
    })

    it('groups projects by classifier and name', async () => {
        vi.mocked(getProjects).mockResolvedValue(mockProjects as any)
        const wrapper = mount(Dashboard, {
            global: { stubs: { RouterLink: { template: '<a :href="to"><slot /></a>', props: ['to'] } } }
        })
        await flushPromises()

        // Check headers
        const headers = wrapper.findAll('section > h2').map(h => h.text())
        expect(headers).toContain('APPLICATION')
        expect(headers).toContain('LIBRARY')

        // App A should appear once as a card
        expect(wrapper.text()).toContain('App A')

        // Project Name should be a link
        const appALink = wrapper.findAll('a').find(a => a.find('[data-testid="project-label"]').exists() && a.get('[data-testid="project-label"]').text() === 'App A')
        expect(appALink).toBeDefined()
        expect(appALink?.attributes('href')).toBe('[object Object]') // Stub handles to as object now

        // Versions should be present but not links (our valid stub makes links <a>, so we check they are NOT <a> if we weren't stubbing router-link, 
        // but here we just check text presence and structure)
        // With RouterLink stubbed as <a>, the versions are now <span> so they won't be found as <a>
        const versionLinks = wrapper.findAll('a').filter(a => a.text().startsWith('v'))
        expect(versionLinks.length).toBe(0)

        expect(wrapper.text()).toContain('v1.0')
        expect(wrapper.text()).toContain('v1.1')
    })

    it('omits the retired Threat Model link', async () => {
        vi.mocked(getProjects).mockResolvedValue(mockProjects as any)

        const wrapper = mount(Dashboard, {
            global: {
                provide: {
                    realRole: ref('REVIEWER')
                },
                stubs: { RouterLink: { template: '<a :href="to"><slot /></a>', props: ['to'] } }
            }
        })

        await flushPromises()

        const threatModelLink = wrapper.findAll('a').find(a => a.text() === 'Threat Model')
        expect(threatModelLink).toBeUndefined()
    })

    it('hides Threat Model button for analysts', async () => {
        vi.mocked(getProjects).mockResolvedValue(mockProjects as any)

        const wrapper = mount(Dashboard, {
            global: {
                provide: {
                    realRole: ref('ANALYST')
                },
                stubs: { RouterLink: { template: '<a :href="to"><slot /></a>', props: ['to'] } }
            }
        })

        await flushPromises()

        const threatModelLink = wrapper.findAll('a').find(a => a.text() === 'Threat Model')
        expect(threatModelLink).toBeUndefined()
    })

    it('filters projects via search input', async () => {
        vi.mocked(getProjects).mockResolvedValue(mockProjects as any)
        const wrapper = mount(Dashboard, {
            global: { stubs: { RouterLink: { template: '<a :href="to"><slot /></a>', props: ['to'] } } }
        })
        await flushPromises()

        const input = wrapper.find('input')
        await input.setValue('Lib')
        // The search reloads the list, which is hidden while it loads.
        await flushPromises()

        expect(wrapper.text()).toContain('Lib B')
        expect(wrapper.text()).not.toContain('App A')
    })

    it('applies default project filter from runtime config', async () => {
        // Emulate runtime config injection
        const originalEnv = (window as any).__env__
        ;(window as any).__env__ = { ...originalEnv, MOSA_DEFAULT_PROJECT_FILTER: 'App' }

        vi.mocked(getProjects).mockResolvedValue(mockProjects as any)
        const wrapper = mount(Dashboard, {
            global: { stubs: { RouterLink: { template: '<a :href="to"><slot /></a>', props: ['to'] } } }
        })
        await flushPromises()

        // Should only render projects matching "App" (case-insensitive)
        expect(wrapper.text()).toContain('App A')
        expect(wrapper.text()).not.toContain('Lib B')
        expect(wrapper.text()).not.toContain('Other C')

        // Restore original env
        ;(window as any).__env__ = originalEnv
    })

    it('displays empty state when no results from filter', async () => {
        vi.mocked(getProjects).mockResolvedValue(mockProjects as any)
        const wrapper = mount(Dashboard, {
            global: { stubs: { RouterLink: { template: '<a :href="to"><slot /></a>', props: ['to'] } } }
        })
        await flushPromises()

        await wrapper.find('input').setValue('NonExistent')
        await flushPromises()

        expect(wrapper.text()).toContain('No projects found matching your filter')
    })

    it('handles fetch error', async () => {
        vi.mocked(getProjects).mockRejectedValue(new Error('Fetch error'))
        const consoleError = vi.spyOn(console, 'error').mockImplementation(() => { })
        const alertMock = vi.spyOn(window, 'alert').mockImplementation(() => { })

        mount(Dashboard, {
            global: { stubs: { RouterLink: { template: '<a><slot /></a>' } } }
        })
        await flushPromises()

        expect(consoleError).toHaveBeenCalled()
        expect(alertMock).toHaveBeenCalledWith('Failed to fetch projects')
    })

    // The link target is a path, or a location with a path and a query.
    const linkStub = { template: '<a :href="to.path ?? to"><slot /></a>', props: ['to'] }
    const mountDashboard = async (provide: Record<string, unknown>) => {
        const wrapper = mount(Dashboard, { global: { provide, stubs: { RouterLink: linkStub } } })
        await flushPromises()
        return wrapper
    }
    // A card is found by what it shows: the label and the type.
    const cardOf = (wrapper: Awaited<ReturnType<typeof mountDashboard>>, label: string, type = 'managed') =>
        wrapper.findAll('article').find((article) => shown(article).join() === [label, type].join())!

    it('opens a direct project by its ID and manages its SBOMs by its local name', async () => {
        vi.mocked(getProjects).mockResolvedValue([DIRECT_SHOP, ...mockProjects] as any)

        const wrapper = await mountDashboard({ realRole: ref('REVIEWER') })

        const card = cardOf(wrapper, 'shop', 'direct')
        // The ID is in the address only; the card never prints it.
        expect(card.get('h3 a').attributes('href')).toBe('/project/direct%3Ashop')
        expect(card.text()).not.toContain('direct:')
        expect(card.get('[data-testid="manage-sboms"]').attributes('href')).toBe('/direct-projects/shop')
        expect(cardOf(wrapper, 'App A').find('[data-testid="manage-sboms"]').exists()).toBe(false)
    })

    it('lists a Dependency-Track project and a direct project of the same local name as two projects', async () => {
        vi.mocked(getProjects).mockResolvedValue([
            { uuid: 'r1', name: 'shop', version: '1.0', classifier: 'APPLICATION', mosaNamespace: 'dt', mosaLocalName: 'shop' },
            DIRECT_SHOP,
        ] as any)

        const wrapper = await mountDashboard({ realRole: ref('ANALYST') })

        // One label, two cards next to each other: the type tells them apart.
        expect(wrapper.findAll('article').map(shown)).toEqual([['shop', 'direct'], ['shop', 'managed']])
        expect(wrapper.find('[data-testid="project-name-conflict"]').exists()).toBe(false)
        expect(cardOf(wrapper, 'shop').find('[data-testid="manage-sboms"]').exists()).toBe(false)
        expect(cardOf(wrapper, 'shop', 'direct').find('[data-testid="manage-sboms"]').exists()).toBe(true)
    })

    it('offers the archive export of a direct project when its flag says so', async () => {
        const exportButton = (wrapper: Awaited<ReturnType<typeof mountDashboard>>, label: string, type = 'managed') =>
            cardOf(wrapper, label, type).find('button[title="Export project archive"]')
        const remote = { uuid: 'r1', name: 'legacy', version: '1.0', classifier: 'APPLICATION', active: true }

        vi.mocked(getProjects).mockResolvedValue([DIRECT_SHOP, remote] as any)
        const withoutArchive = await mountDashboard({ realRole: ref('REVIEWER') })
        expect(exportButton(withoutArchive, 'shop', 'direct').exists()).toBe(false)
        expect(exportButton(withoutArchive, 'legacy').exists()).toBe(true)

        const archived = { ...DIRECT_SHOP, mosaCapabilities: { ...DIRECT_SHOP.mosaCapabilities, archive: true } }
        vi.mocked(getProjects).mockResolvedValue([archived, remote] as any)
        const withArchive = await mountDashboard({ realRole: ref('REVIEWER') })
        expect(exportButton(withArchive, 'shop', 'direct').exists()).toBe(true)
        // The archive routes take the ID.
        await exportButton(withArchive, 'shop', 'direct').trigger('click')
        expect(startProjectArchiveExport).toHaveBeenCalledWith({ project_name: 'direct:shop', refresh: true })
    })

    it('warns on the card when a Dependency-Track project has the ID of a direct project', async () => {
        vi.mocked(getProjects).mockResolvedValue([
            { uuid: '1', name: 'direct:shop', version: '1.0', classifier: 'APPLICATION', mosaNamespace: 'dt', mosaLocalName: 'direct:shop', mosaNameConflict: true },
            { ...DIRECT_SHOP, version: '2.0', mosaNameConflict: true },
            { uuid: '2', name: 'billing', version: '1.0', classifier: 'APPLICATION', mosaNamespace: 'dt', mosaLocalName: 'billing' },
        ] as any)
        const wrapper = await mountDashboard({ user: ref({ sysadmin: false }), realRole: ref('ANALYST') })

        const card = cardOf(wrapper, 'shop', 'direct')
        const notice = card.get('[data-testid="project-name-conflict"]')
        expect(notice.text()).toContain('Ambiguous project')
        expect(notice.text()).toContain('A project in Dependency-Track has a name that mosa uses internally to identify a direct project.')
        expect(card.findAll('[data-testid="project-name-conflict"]')).toHaveLength(1)
        // The SBOMs are those of the direct project, whichever entry comes first.
        expect(card.get('[data-testid="manage-sboms"]').attributes('href')).toBe('/direct-projects/shop')
        expect(cardOf(wrapper, 'billing').find('[data-testid="project-name-conflict"]').exists()).toBe(false)
    })

    it('reads remote defaults for a version without capability flags', () => {
        expect(projectSupports({}, 'sync')).toBe(true)
        expect(projectSupports({}, 'archive')).toBe(true)
        expect(projectSupports({}, 'sbomUpload')).toBe(false)
        expect(projectSupports({ mosaCapabilities: { sync: false } }, 'sync')).toBe(false)
    })
})
