import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import DirectProjectUploadForm from '../DirectProjectUploadForm.vue'
import * as api from '../../lib/api'

vi.mock('../../lib/api', () => ({ uploadDirectProjectSbom: vi.fn() }))

const FILE = new File(['{}'], 'sbom.json', { type: 'application/json' })

async function fill(wrapper: ReturnType<typeof mount>, version: string, source: string, file: File | null = FILE) {
    await wrapper.find('[data-testid="direct-upload-version"]').setValue(version)
    await wrapper.find('[data-testid="direct-upload-source"]').setValue(source)
    if (!file) return
    const input = wrapper.find('[data-testid="direct-upload-file"]')
    Object.defineProperty(input.element, 'files', { value: [file], configurable: true })
    await input.trigger('change')
}

const submit = async (wrapper: ReturnType<typeof mount>) => {
    await wrapper.find('form').trigger('submit')
    await flushPromises()
}

describe('DirectProjectUploadForm', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        vi.mocked(api.uploadDirectProjectSbom).mockResolvedValue({} as any)
    })

    it('needs a version, a source and a file before it can upload', async () => {
        const wrapper = mount(DirectProjectUploadForm, { props: { project: 'shop-api' } })
        const button = wrapper.find('[data-testid="direct-upload-submit"]')
        expect(button.attributes('disabled')).toBeDefined()

        await fill(wrapper, '2.1', '  ', null)
        expect(button.attributes('disabled')).toBeDefined()
        await submit(wrapper)
        expect(api.uploadDirectProjectSbom).not.toHaveBeenCalled()

        await fill(wrapper, '2.1', 'manual/app')
        expect(button.attributes('disabled')).toBeUndefined()
    })

    it('uploads the file with trimmed names and tells the parent what was uploaded', async () => {
        const wrapper = mount(DirectProjectUploadForm, { props: { project: 'shop-api' } })
        await fill(wrapper, ' 2.1 ', ' manual/app ')
        await submit(wrapper)

        expect(api.uploadDirectProjectSbom).toHaveBeenCalledWith('shop-api', '2.1', 'manual/app', FILE)
        expect(wrapper.emitted('uploaded')).toEqual([[{ version: '2.1', source: 'manual/app' }]])
        // Ready for the next source of the same version.
        expect((wrapper.find('[data-testid="direct-upload-version"]').element as HTMLInputElement).value).toBe(' 2.1 ')
        expect((wrapper.find('[data-testid="direct-upload-source"]').element as HTMLInputElement).value).toBe('')
        expect(wrapper.find('[data-testid="direct-upload-submit"]').attributes('disabled')).toBeDefined()
    })

    it('shows why the server refused the upload and keeps what was typed', async () => {
        vi.mocked(api.uploadDirectProjectSbom).mockRejectedValue({ response: { data: { detail: 'Not a CycloneDX document' } } })
        const wrapper = mount(DirectProjectUploadForm, { props: { project: 'shop-api' } })
        await fill(wrapper, '2.1', 'manual/app')
        await submit(wrapper)

        expect(wrapper.find('[role="alert"]').text()).toBe('Not a CycloneDX document')
        expect(wrapper.emitted('uploaded')).toBeUndefined()
        expect((wrapper.find('[data-testid="direct-upload-source"]').element as HTMLInputElement).value).toBe('manual/app')
    })

    it('shows a general message when the server gives no readable reason', async () => {
        vi.mocked(api.uploadDirectProjectSbom).mockRejectedValue({ response: { data: { detail: [{ msg: 'Field required' }] } } })
        const wrapper = mount(DirectProjectUploadForm, { props: { project: 'shop-api' } })
        await fill(wrapper, '2.1', 'manual/app')
        await submit(wrapper)

        expect(wrapper.find('[role="alert"]').text()).toBe('The SBOM could not be uploaded.')
    })
})
