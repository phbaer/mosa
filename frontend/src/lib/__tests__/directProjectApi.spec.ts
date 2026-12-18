import { beforeEach, describe, expect, it, vi } from 'vitest'

const http = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn(), delete: vi.fn() }))

vi.mock('axios', () => ({
    default: {
        create: () => ({ ...http, interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } } }),
    },
}))

import {
    deleteDirectProjectSource,
    getDirectProjectAssembly,
    resetDirectProjectRoot,
    updateDirectProjectRoot,
} from '../api'

// As the server sends a root: `source` is the key of the upload, `key` the root component's own key.
const wireRoot = {
    source: 'services/api@1', key: 'mosa-root:services/api@1', created: true, name: 'api', version: '1',
    children: ['x@1'], default_children: ['x@1'], edited: false, dropped_children: [],
}
const VERSION_URL = '/direct/projects/shop%20api/versions/2.0'

describe('direct project API', () => {
    beforeEach(() => vi.clearAllMocks())

    it('names the upload key of a root uploadKey, in the assembly and after a save', async () => {
        http.get.mockResolvedValue({ data: { project: 'shop api', version: '2.0', roots: [wireRoot] } })
        const assembly = await getDirectProjectAssembly('shop api', '2.0')
        expect(assembly.roots).toEqual([{
            uploadKey: 'services/api@1', key: 'mosa-root:services/api@1', created: true, name: 'api', version: '1',
            children: ['x@1'], default_children: ['x@1'], edited: false, dropped_children: [],
        }])
        expect(assembly.project).toBe('shop api')

        http.put.mockResolvedValue({ data: { ...wireRoot, name: 'Frontend' } })
        const saved = await updateDirectProjectRoot('shop api', '2.0', 'services/api@1', { name: 'Frontend', version: '1', children: [] })
        expect(saved).toMatchObject({ uploadKey: 'services/api@1', name: 'Frontend' })
        expect(saved).not.toHaveProperty('source')
    })

    it('addresses a root and a source by the upload key', async () => {
        http.put.mockResolvedValue({ data: wireRoot })
        http.delete.mockResolvedValue({ data: {} })
        const edit = { name: 'api', version: '1', children: [] }
        await updateDirectProjectRoot('shop api', '2.0', 'services/api@1', edit)
        await resetDirectProjectRoot('shop api', '2.0', 'services/api@1')
        await deleteDirectProjectSource('shop api', '2.0', 'services/api@1')

        expect(http.put).toHaveBeenCalledWith(`${VERSION_URL}/roots/services/api%401`, edit)
        expect(http.delete.mock.calls.map(call => call[0])).toEqual([
            `${VERSION_URL}/roots/services/api%401`,
            `${VERSION_URL}/sources/services/api%401`,
        ])
    })
})
