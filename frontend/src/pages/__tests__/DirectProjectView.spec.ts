import { describe, it, expect, vi, beforeEach } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { ref } from 'vue'
import DirectProjectView from '../DirectProjectView.vue'
import * as api from '../../lib/api'

const routeState = { params: { name: 'shop-api' } as Record<string, string> }

vi.mock('vue-router', () => ({
    useRoute: () => routeState,
}))

vi.mock('../../lib/api', () => ({
    getDirectProjectVersions: vi.fn(),
    getDirectProjectSources: vi.fn(),
    getDirectProjectAssembly: vi.fn(),
    uploadDirectProjectSbom: vi.fn(),
    deleteDirectProjectSource: vi.fn(),
    deleteDirectProjectVersion: vi.fn(),
    updateDirectProjectRoot: vi.fn(),
    resetDirectProjectRoot: vi.fn(),
    getNamedCycloneDxDownloadUrl: (name: string, version: string, variant: string) =>
        `/api/cyclonedx?name=${encodeURIComponent(name)}&version=${version}&variant=${variant}&download=true`,
}))

const mountPage = (role = 'ANALYST', sysadmin = false) => {
    const user = ref({ role, sysadmin })
    return mount(DirectProjectView, {
        global: {
            provide: { user },
            stubs: { 'router-link': { template: '<a :href="to"><slot /></a>', props: ['to'] } },
        },
    })
}

const ROOT_REF = 'mosa-project:shop-api@2.0'
// The upload key is the root of its SBOM; the source label is only a hint.
const UPLOAD_KEY = 'sha256:abc'
const CREATED = `mosa-root:${UPLOAD_KEY}`

function assembly(parts: Partial<{
    components: Array<Record<string, unknown>>
    dependencies: Array<{ ref: string; dependsOn: string[] }>
    roots: Array<Record<string, unknown>>
    conflicts: Array<{ component: string; field: string; sources: Record<string, unknown> }>
    skipped: Array<{ source: string; reason: string }>
}> = {}) {
    return {
        project: 'shop-api',
        version: '2.0',
        sources: 1,
        bom: {
            metadata: { component: { 'bom-ref': ROOT_REF, name: 'shop-api', version: '2.0' } },
            components: parts.components ?? [],
            dependencies: parts.dependencies ?? [],
        },
        conflicts: parts.conflicts ?? [],
        skipped: parts.skipped ?? [],
        unresolved_refs: 0,
        roots: parts.roots ?? [],
    }
}

const createdRoot = {
    uploadKey: UPLOAD_KEY, key: CREATED, created: true, name: 'ci/app', version: '2.0',
    children: ['x@1'], default_children: ['x@1', 'y@1'], edited: false, dropped_children: [],
}

const X = { 'bom-ref': 'x@1', name: 'x', version: '1', properties: [{ name: 'mosa:source', value: UPLOAD_KEY }] }
const Y = { 'bom-ref': 'y@1', name: 'y', version: '1' }
const CREATED_COMPONENT = { 'bom-ref': CREATED, name: 'ci/app', version: '2.0', properties: [{ name: 'mosa:created-root', value: 'true' }] }

const version = { version: '2.0', sources: 1, last_uploaded_at: '2026-12-13T10:00:00+00:00' }
const source = {
    key: UPLOAD_KEY, source: 'ci/app', upload_id: 'u1', digest: 'sha256:abc', size_bytes: 10,
    components: 4, uploaded_at: '2026-12-13T10:00:00+00:00', uploader: 'ci',
}

/** A request that answers only when the test says so. */
function deferred<T>() {
    let resolve!: (value: T) => void
    const promise = new Promise<T>((res) => { resolve = res })
    return { promise, resolve }
}

function mockVersionData() {
    vi.mocked(api.getDirectProjectVersions).mockResolvedValue([version])
    vi.mocked(api.getDirectProjectSources).mockResolvedValue([source])
    vi.mocked(api.getDirectProjectAssembly).mockResolvedValue(assembly({ components: [X] }) as any)
}

const versionDataRequests = () => [api.getDirectProjectSources, api.getDirectProjectAssembly]
    .map((request) => vi.mocked(request).mock.calls.length)

describe('DirectProjectView.vue', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        routeState.params = { name: 'shop-api' }
        mockVersionData()
    })

    it('shows the uploads of the selected version and the versions on one page', async () => {
        const wrapper = mountPage()
        await flushPromises()

        expect(wrapper.find('[data-testid="direct-project-sources"]').text()).toContain('ci/app')
        const row = wrapper.find('[data-testid="direct-project-versions"] tbody tr')
        expect(row.text()).toContain('2.0')
        expect(row.text()).toContain('1')
        expect(wrapper.find('[data-testid="direct-origin"]').text()).toContain('owned by mosa')
        expect(wrapper.find('[role="tab"]').exists()).toBe(false)
    })

    it('downloads the inventory through the export every project uses, by the full name', async () => {
        const wrapper = mountPage()
        await flushPromises()

        const expected = '/api/cyclonedx?name=direct%3Ashop-api&version=2.0&variant=inventory&download=true'
        expect(wrapper.get('[data-testid="direct-inventory"]').attributes('href')).toBe(expected)
        expect(wrapper.get('[data-testid="direct-project-versions"] tbody tr a').attributes('href')).toBe(expected)
    })

    it('links to the SBOM tree of the selected version on the general SBOM page', async () => {
        vi.mocked(api.getDirectProjectVersions).mockResolvedValue([version, { ...version, version: '1.0 rc' }])
        const wrapper = mountPage()
        await flushPromises()

        const link = () => wrapper.get('[data-testid="direct-open-sbom-tree"]').attributes('href')
        expect(link()).toBe('/project/direct%3Ashop-api/sbom?version=2.0')
        await wrapper.find('[data-testid="direct-version-select"]').setValue('1.0 rc')
        expect(link()).toBe('/project/direct%3Ashop-api/sbom?version=1.0%20rc')
    })

    it('has no components, dependency tree or vulnerability check of its own', async () => {
        const wrapper = mountPage()
        await flushPromises()

        for (const gone of ['direct-overview', 'direct-components', 'direct-dependencies', 'vulnerability-check-report']) {
            expect(wrapper.find(`[data-testid="${gone}"]`).exists()).toBe(false)
        }
    })

    it('links to the findings of the project by its full name, and calls the direct API by its local name', async () => {
        const wrapper = mountPage()
        await flushPromises()

        expect(wrapper.get('[data-testid="direct-open-findings"]').attributes('href')).toBe('/project/direct%3Ashop-api')
        expect(api.getDirectProjectVersions).toHaveBeenCalledWith('shop-api')
        expect(wrapper.get('h1').text()).toBe('shop-api')
    })

    it('offers no findings, tree or inventory while the project has no version', async () => {
        vi.mocked(api.getDirectProjectVersions).mockResolvedValue([])
        const wrapper = mountPage()
        await flushPromises()

        for (const link of ['direct-open-findings', 'direct-open-sbom-tree', 'direct-inventory']) {
            expect(wrapper.find(`[data-testid="${link}"]`).exists()).toBe(false)
        }
    })

    it('says so when the name is not a direct project', async () => {
        vi.mocked(api.getDirectProjectVersions).mockRejectedValue({ response: { status: 404 } })
        const wrapper = mountPage()
        await flushPromises()

        expect(wrapper.find('[role="alert"]').text()).toContain('No direct project')
        expect(wrapper.find('[data-testid="direct-sbom"]').exists()).toBe(false)
    })

})

describe('DirectProjectView.vue loading, empty and failed', () => {
    const OTHER = { ...version, version: '1.0' }
    const pending = () => new Promise<never>(() => {})

    beforeEach(() => {
        vi.clearAllMocks()
        routeState.params = { name: 'shop-api' }
        mockVersionData()
    })

    it('says that the data is loading, not that the version is empty', async () => {
        for (const request of [api.getDirectProjectSources, api.getDirectProjectAssembly]) {
            vi.mocked(request).mockReturnValue(pending())
        }
        const wrapper = mountPage('REVIEWER')
        await flushPromises()

        expect(wrapper.find('[data-testid="direct-project-sources"] [data-testid="direct-load-pending"]').exists()).toBe(true)
        expect(wrapper.find('[data-testid="direct-conflicts"] [data-testid="direct-load-pending"]').exists()).toBe(true)
        expect(wrapper.text()).not.toContain('No SBOM sources')
    })

    it('says that loading failed, next to the data that failed, and loads again on request', async () => {
        vi.mocked(api.getDirectProjectAssembly).mockRejectedValueOnce(new Error('down'))
        const wrapper = mountPage()
        await flushPromises()

        // The sources loaded; the conflicts need the assembly.
        expect(wrapper.find('[data-testid="direct-project-sources"]').text()).toContain('ci/app')
        const failed = wrapper.find('[data-testid="direct-conflicts"] [data-testid="direct-load-failed"]')
        expect(failed.text()).toContain('This could not be loaded.')
        expect(wrapper.text()).not.toContain('No conflicts.')

        await failed.find('button').trigger('click')
        await flushPromises()
        expect(wrapper.find('[data-testid="direct-load-failed"]').exists()).toBe(false)
        expect(wrapper.find('[data-testid="direct-conflicts"]').text()).toContain('No conflicts.')
    })

    it('says so when a loaded version is empty', async () => {
        vi.mocked(api.getDirectProjectSources).mockResolvedValue([])
        vi.mocked(api.getDirectProjectAssembly).mockResolvedValue(assembly() as any)
        const wrapper = mountPage()
        await flushPromises()

        expect(wrapper.find('[data-testid="direct-project-sources"]').text()).toContain('No SBOM sources for this version.')
        expect(wrapper.find('[data-testid="direct-conflicts"]').text()).toContain('Nothing was skipped.')
    })

    it('shows that there is no version instead of loading for ever', async () => {
        vi.mocked(api.getDirectProjectVersions).mockResolvedValue([])
        const wrapper = mountPage()
        await flushPromises()

        expect(wrapper.find('[data-testid="direct-no-version"]').text()).toContain('No SBOM has been uploaded')
        expect(wrapper.find('[data-testid="direct-load-pending"]').exists()).toBe(false)
        expect(wrapper.find('[data-testid="direct-project-versions"]').exists()).toBe(false)
        expect(versionDataRequests()).toEqual([0, 0])
    })

    it('ignores the answer for a version the user has left', async () => {
        vi.mocked(api.getDirectProjectVersions).mockResolvedValue([version, OTHER])
        const slow = deferred<any>()
        const other = { ...source, source: 'ci/old' }
        vi.mocked(api.getDirectProjectSources).mockImplementation((_name, requested) => (
            requested === '2.0' ? slow.promise : Promise.resolve([other] as any)
        ))
        const wrapper = mountPage()
        await flushPromises()

        await wrapper.find('[data-testid="direct-version-select"]').setValue('1.0')
        await flushPromises()
        const shown = () => wrapper.find('[data-testid="direct-project-sources"] tbody').text()
        expect(shown()).toContain('ci/old')

        slow.resolve([source])
        await flushPromises()
        expect(shown()).toContain('ci/old')
        expect(shown()).not.toContain('ci/app')
    })

    it('shows a timestamp that is not a date as it is', async () => {
        vi.mocked(api.getDirectProjectVersions).mockResolvedValue([{ ...version, last_uploaded_at: 'yesterday' }])
        const wrapper = mountPage()
        await flushPromises()

        expect(wrapper.find('[data-testid="direct-project-versions"] tbody tr').text()).toContain('yesterday')
    })

    it('marks as created by mosa only the roots the server says it created', async () => {
        const uploaded = { ...source, key: 'sha256:def', source: 'ci/web', upload_id: 'u2' }
        const uploadedRoot = { ...createdRoot, uploadKey: 'sha256:def', key: 'web@1', created: false }
        vi.mocked(api.getDirectProjectSources).mockResolvedValue([source, uploaded] as any)
        vi.mocked(api.getDirectProjectAssembly).mockResolvedValue(
            assembly({ components: [X, CREATED_COMPONENT], roots: [createdRoot, uploadedRoot] }) as any,
        )
        const wrapper = mountPage('REVIEWER')
        await flushPromises()

        const badged = wrapper.findAll('[data-testid="direct-project-sources"] tbody tr')
            .map((row) => row.find('[data-testid="created-root-badge"]').exists())
        expect(badged).toEqual([true, false])
        expect(wrapper.findAll('[data-testid="edit-root"]')).toHaveLength(1)
    })

    it('selects the version whose name is clicked in the list', async () => {
        vi.mocked(api.getDirectProjectVersions).mockResolvedValue([version, OTHER])
        const wrapper = mountPage()
        await flushPromises()

        await wrapper.findAll('[data-testid="direct-project-versions"] tbody tr')[1].find('button').trigger('click')
        await flushPromises()

        expect((wrapper.find('[data-testid="direct-version-select"]').element as HTMLSelectElement).value).toBe('1.0')
        expect(api.getDirectProjectSources).toHaveBeenLastCalledWith('shop-api', '1.0')
    })

})

describe('DirectProjectView.vue management', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        routeState.params = { name: 'shop-api' }
        mockVersionData()
    })

    it('hides upload, removal and root editing from analysts', async () => {
        vi.mocked(api.getDirectProjectAssembly).mockResolvedValue(
            assembly({ components: [X, CREATED_COMPONENT], roots: [createdRoot] }) as any,
        )
        const wrapper = mountPage('ANALYST')
        await flushPromises()

        expect(wrapper.find('[data-testid="direct-upload-submit"]').exists()).toBe(false)
        expect(wrapper.find('[data-testid="edit-root"]').exists()).toBe(false)
        expect(wrapper.find('[data-testid="direct-project-sources"]').text()).toContain('ci/app')
        expect(wrapper.text()).not.toContain('Remove version')
    })

    it('lets a reviewer upload an SBOM to a version', async () => {
        vi.mocked(api.uploadDirectProjectSbom).mockResolvedValue(source as any)
        const wrapper = mountPage('REVIEWER')
        await flushPromises()

        await wrapper.find('[data-testid="direct-upload-version"]').setValue('2.1')
        await wrapper.find('[data-testid="direct-upload-source"]').setValue('manual/app')
        const file = new File(['{}'], 'sbom.json', { type: 'application/json' })
        const input = wrapper.find('[data-testid="direct-upload-file"]').element as HTMLInputElement
        Object.defineProperty(input, 'files', { value: [file] })
        await wrapper.find('[data-testid="direct-upload-file"]').trigger('change')
        await wrapper.find('[data-testid="direct-upload-submit"]').trigger('submit')
        await flushPromises()

        expect(api.uploadDirectProjectSbom).toHaveBeenCalledWith('shop-api', '2.1', 'manual/app', file)
        expect(wrapper.find('[role="status"]').text()).toBe('SBOM manual/app uploaded to 2.1.')
    })

    it('loads the version once after an upload, and keeps the page on screen meanwhile', async () => {
        vi.mocked(api.uploadDirectProjectSbom).mockResolvedValue(source as any)
        const wrapper = mountPage('REVIEWER')
        await flushPromises()
        expect(versionDataRequests()).toEqual([1, 1])

        // The upload goes to the version on screen; the list of versions answers late.
        const versions = deferred<any>()
        vi.mocked(api.getDirectProjectVersions).mockReturnValue(versions.promise)
        await wrapper.find('[data-testid="direct-upload-version"]').setValue('2.0')
        await wrapper.find('[data-testid="direct-upload-source"]').setValue('manual/app')
        const input = wrapper.find('[data-testid="direct-upload-file"]').element as HTMLInputElement
        Object.defineProperty(input, 'files', { value: [new File(['{}'], 'sbom.json')] })
        await wrapper.find('[data-testid="direct-upload-file"]').trigger('change')
        await wrapper.find('[data-testid="direct-upload-submit"]').trigger('submit')
        await flushPromises()
        expect(wrapper.find('[data-testid="direct-project-sources"]').text()).toContain('ci/app')
        expect(wrapper.find('[data-testid="direct-upload-form"]').exists()).toBe(true)

        versions.resolve([version])
        await flushPromises()
        expect(versionDataRequests()).toEqual([2, 2])
    })

    it('loads a new version once when an upload creates it', async () => {
        vi.mocked(api.uploadDirectProjectSbom).mockResolvedValue(source as any)
        const wrapper = mountPage('REVIEWER')
        await flushPromises()

        vi.mocked(api.getDirectProjectVersions).mockResolvedValue([{ ...version, version: '2.1' }, version])
        await wrapper.find('[data-testid="direct-upload-version"]').setValue('2.1')
        await wrapper.find('[data-testid="direct-upload-source"]').setValue('manual/app')
        const input = wrapper.find('[data-testid="direct-upload-file"]').element as HTMLInputElement
        Object.defineProperty(input, 'files', { value: [new File(['{}'], 'sbom.json')] })
        await wrapper.find('[data-testid="direct-upload-file"]').trigger('change')
        await wrapper.find('[data-testid="direct-upload-submit"]').trigger('submit')
        await flushPromises()

        expect((wrapper.find('[data-testid="direct-version-select"]').element as HTMLSelectElement).value).toBe('2.1')
        expect(versionDataRequests()).toEqual([2, 2])
        expect(api.getDirectProjectSources).toHaveBeenLastCalledWith('shop-api', '2.1')
    })

    it('removes a source after confirmation', async () => {
        vi.spyOn(window, 'confirm').mockReturnValue(true)
        vi.mocked(api.deleteDirectProjectSource).mockResolvedValue({ removed: 1 })
        const wrapper = mountPage('REVIEWER')
        await flushPromises()

        await wrapper.find('[data-testid="remove-source"]').trigger('click')
        await flushPromises()

        // The question names the source by its label; the request uses its key.
        expect(window.confirm).toHaveBeenCalledWith(expect.stringContaining('ci/app'))
        expect(api.deleteDirectProjectSource).toHaveBeenCalledWith('shop-api', '2.0', UPLOAD_KEY)
        expect(versionDataRequests()).toEqual([2, 2])
    })

    it('reports a removal the server refused', async () => {
        vi.spyOn(window, 'confirm').mockReturnValue(true)
        vi.mocked(api.deleteDirectProjectSource).mockRejectedValue({ response: { data: { detail: [{ msg: 'bad key' }] } } })
        const wrapper = mountPage('REVIEWER')
        await flushPromises()
        await wrapper.find('[data-testid="remove-source"]').trigger('click')
        await flushPromises()

        expect(wrapper.find('[role="alert"]').text()).toBe('The change could not be saved.')
        expect(versionDataRequests()).toEqual([1, 1])
    })

    it('removes another version without loading the selected one again', async () => {
        vi.spyOn(window, 'confirm').mockReturnValue(true)
        vi.mocked(api.getDirectProjectVersions).mockResolvedValue([version, { ...version, version: '1.0' }])
        vi.mocked(api.deleteDirectProjectVersion).mockResolvedValue({ removed: 1 })
        const wrapper = mountPage('REVIEWER')
        await flushPromises()

        vi.mocked(api.getDirectProjectVersions).mockResolvedValue([version])
        const rows = wrapper.findAll('[data-testid="direct-project-versions"] tbody tr')
        await rows[1].find('button.text-red-300').trigger('click')
        await flushPromises()

        expect(api.deleteDirectProjectVersion).toHaveBeenCalledWith('shop-api', '1.0')
        expect(wrapper.findAll('[data-testid="direct-project-versions"] tbody tr')).toHaveLength(1)
        expect(versionDataRequests()).toEqual([1, 1])
    })

    it('saves a renamed created root with the components it depends on', async () => {
        vi.mocked(api.getDirectProjectAssembly).mockResolvedValue(
            assembly({ components: [X, Y, CREATED_COMPONENT], roots: [createdRoot] }) as any,
        )
        vi.mocked(api.updateDirectProjectRoot).mockResolvedValue({ ...createdRoot, name: 'Frontend' })
        const wrapper = mountPage('REVIEWER')
        await flushPromises()
        await wrapper.find('[data-testid="edit-root"]').trigger('click')
        await flushPromises()

        await wrapper.find('[data-testid="root-name"]').setValue('Frontend')
        const boxes = wrapper.findAll('[data-testid="root-choices"] input')
        // Choices are the components but the root itself.
        expect(boxes.map((box) => (box.element as HTMLInputElement).checked)).toEqual([true, false])
        await boxes[1].setValue(true)
        await wrapper.find('[data-testid="root-save"]').trigger('click')
        await flushPromises()

        expect(api.updateDirectProjectRoot).toHaveBeenCalledWith('shop-api', '2.0', UPLOAD_KEY, {
            name: 'Frontend', version: '2.0', children: ['x@1', 'y@1'],
        })
        // The root is named by the label of its source, the editor closes and the version loads once more.
        expect(wrapper.find('[role="status"]').text()).toBe('Root of ci/app saved.')
        expect(wrapper.find('[data-testid="root-editor"]').exists()).toBe(false)
        expect(versionDataRequests()).toEqual([2, 2])
    })

    it('filters the components a root can depend on', async () => {
        const Z = { 'bom-ref': 'z@3', name: 'zod', version: '3' }
        vi.mocked(api.getDirectProjectAssembly).mockResolvedValue(
            assembly({ components: [X, Y, Z, CREATED_COMPONENT], roots: [createdRoot] }) as any,
        )
        const wrapper = mountPage('REVIEWER')
        await flushPromises()
        await wrapper.find('[data-testid="edit-root"]').trigger('click')
        await flushPromises()

        await wrapper.find('[data-testid="root-filter"]').setValue('zod')
        const shown = wrapper.findAll('[data-testid="root-choices"] li').map((li) => li.text())
        expect(shown).toHaveLength(1)
        expect(shown[0]).toContain('zod@3')
    })

    it('resets an edited root after confirmation', async () => {
        vi.spyOn(window, 'confirm').mockReturnValue(true)
        vi.mocked(api.getDirectProjectAssembly).mockResolvedValue(
            assembly({ components: [X, Y, CREATED_COMPONENT], roots: [{ ...createdRoot, edited: true, name: 'Frontend' }] }) as any,
        )
        vi.mocked(api.resetDirectProjectRoot).mockResolvedValue({ reset: true })
        const wrapper = mountPage('REVIEWER')
        await flushPromises()
        await wrapper.find('[data-testid="edit-root"]').trigger('click')
        await flushPromises()
        await wrapper.find('[data-testid="root-reset"]').trigger('click')
        await flushPromises()

        expect(api.resetDirectProjectRoot).toHaveBeenCalledWith('shop-api', '2.0', UPLOAD_KEY)
    })

    it('lists conflicts and skipped entries of the version', async () => {
        vi.mocked(api.getDirectProjectAssembly).mockResolvedValue(assembly({
            components: [X],
            conflicts: [{ component: 'x@1', field: 'licenses', sources: { a: ['MIT'], b: ['Apache-2.0'] } }],
            skipped: [{ source: 'b', reason: 'no purl or name' }],
        }) as any)
        const wrapper = mountPage('REVIEWER')
        await flushPromises()

        const conflicts = wrapper.find('[data-testid="direct-conflicts"]').text()
        expect(conflicts).toContain('x@1: licenses differs between sources a, b')
        expect(conflicts).toContain('b: no purl or name')
    })
})
