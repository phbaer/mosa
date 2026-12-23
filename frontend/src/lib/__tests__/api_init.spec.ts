// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'

vi.mock('axios', () => ({
    default: {
        create: vi.fn(() => ({
            interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
            get: vi.fn(),
            post: vi.fn()
        }))
    }
}))

describe('api.ts initialization', () => {
    beforeEach(() => {
        vi.resetModules()
        vi.clearAllMocks()
    })

    afterEach(() => {
        vi.unstubAllGlobals()
    })

    it('uses default baseURL (window.location.origin) when no config provided', async () => {
        vi.doMock('../env', () => ({
            getRuntimeConfig: (_key: string, def: string) => def
        }))
        // Emulate window.location.origin
        const originalLocation = window.location;
        Object.defineProperty(window, 'location', {
            configurable: true,
            value: { origin: 'http://test-origin.com' },
        });

        await import('../api') // Triggers module execution
        const axios = (await import('axios')).default

        // Defaults: FRONTEND_URL=window.location.origin, CONTEXT_PATH='/'
        // CONTEXT_PATH='/' replaced to ''
        // API_BASE = http://test-origin.com + '' + '/api'
        expect(axios.create).toHaveBeenCalledWith(expect.objectContaining({
            baseURL: 'http://test-origin.com/api'
        }))

        // Restore
        Object.defineProperty(window, 'location', { value: originalLocation });
    })

    it('MOSA_API_URL takes priority over frontend origin for API requests', async () => {
        vi.doMock('../env', () => ({
            getRuntimeConfig: (key: string, def: string) => {
                if (key === 'MOSA_API_URL') return 'http://localhost:5173';
                if (key === 'MOSA_FRONTEND_URL') return 'http://localhost:8000';
                return def;
            }
        }))

        const originalLocation = window.location;
        Object.defineProperty(window, 'location', {
            configurable: true,
            value: { origin: 'http://localhost:8000' },
        });

        await import('../api')
        const axios = (await import('axios')).default

        expect(axios.create).toHaveBeenCalledWith(expect.objectContaining({
            baseURL: 'http://localhost:5173/api'
        }))

        Object.defineProperty(window, 'location', { value: originalLocation });
    })

    it('respects custom FRONTEND_URL when runtime origin is empty', async () => {
        vi.doMock('../env', () => ({
            getRuntimeConfig: (key: string, def: string) => {
                if (key === 'MOSA_FRONTEND_URL') return 'https://custom-domain.com'
                return def
            }
        }))

        const originalLocation = window.location;
        Object.defineProperty(window, 'location', {
            configurable: true,
            value: { origin: '' },
        });

        await import('../api')
        const axios = (await import('axios')).default

        expect(axios.create).toHaveBeenCalledWith(expect.objectContaining({
            baseURL: 'https://custom-domain.com/api'
        }))

        Object.defineProperty(window, 'location', { value: originalLocation });
    })

    it('handles context path with leading slash when runtime origin is empty', async () => {
        vi.doMock('../env', () => ({
            getRuntimeConfig: (key: string, def: string) => {
                if (key === 'MOSA_CONTEXT_PATH') return '/my-app'
                // Default FRONTEND_URL fallback
                if (key === 'MOSA_FRONTEND_URL') return 'http://localhost:8000'
                return def
            }
        }))

        const originalLocation = window.location;
        Object.defineProperty(window, 'location', {
            configurable: true,
            value: { origin: '' },
        });

        await import('../api')
        const axios = (await import('axios')).default

        // CONTEXT_PATH='/my-app' -> NORMALIZED='/my-app'
        // API_BASE = http://localhost:8000 + /my-app + /api
        expect(axios.create).toHaveBeenCalledWith(expect.objectContaining({
            baseURL: 'http://localhost:8000/my-app/api'
        }))

        Object.defineProperty(window, 'location', { value: originalLocation });
    })

    it('does not duplicate context path if FRONTEND_URL already contains it when runtime origin is empty', async () => {
        vi.doMock('../env', () => ({
            getRuntimeConfig: (key: string, def: string) => {
                if (key === 'MOSA_CONTEXT_PATH') return '/my-app'
                if (key === 'MOSA_FRONTEND_URL') return 'http://localhost:8000/my-app'
                return def
            }
        }))

        const originalLocation = window.location;
        Object.defineProperty(window, 'location', {
            configurable: true,
            value: { origin: '' },
        });

        await import('../api')
        const axios = (await import('axios')).default

        // Ensure we don't end up with http://localhost:8000/my-app/my-app/api
        expect(axios.create).toHaveBeenCalledWith(expect.objectContaining({
            baseURL: 'http://localhost:8000/my-app/api'
        }))

        Object.defineProperty(window, 'location', { value: originalLocation });
    })

    it('normalizes context path missing leading slash when runtime origin is empty', async () => {
        vi.doMock('../env', () => ({
            getRuntimeConfig: (key: string, def: string) => {
                if (key === 'MOSA_CONTEXT_PATH') return 'my-app' // Missing slash
                if (key === 'MOSA_FRONTEND_URL') return 'http://localhost:8000'
                return def
            }
        }))

        const originalLocation = window.location;
        Object.defineProperty(window, 'location', {
            configurable: true,
            value: { origin: '' },
        });

        await import('../api')
        const axios = (await import('axios')).default

        // CONTEXT_PATH='my-app' -> NORMALIZED='/my-app'
        expect(axios.create).toHaveBeenCalledWith(expect.objectContaining({
            baseURL: 'http://localhost:8000/my-app/api'
        }))

        Object.defineProperty(window, 'location', { value: originalLocation });
    })

    it('reports a refused access as lost access, and an expired session as expired', async () => {
        vi.doMock('../env', () => ({ getRuntimeConfig: (_key: string, def: string) => def }))
        const notifyAccessLost = vi.fn()
        const notifyAuthExpired = vi.fn()
        vi.doMock('../authSession', () => ({ notifyAccessLost, notifyAuthExpired }))
        await import('../api')
        const axios = (await import('axios')).default
        const client = vi.mocked(axios.create).mock.results[0]!.value
        const onError = client.interceptors.response.use.mock.calls[0][1]

        await expect(onError({ response: { status: 403, headers: { 'x-mosa-access': 'pending' } } })).rejects.toBeDefined()
        expect(notifyAccessLost).toHaveBeenCalledTimes(1)
        // A 403 for anything else, such as a missing role, is an ordinary refusal.
        await expect(onError({ response: { status: 403, headers: {} } })).rejects.toBeDefined()
        expect(notifyAccessLost).toHaveBeenCalledTimes(1)
        await expect(onError({ response: { status: 401, headers: {} } })).rejects.toBeDefined()
        expect(notifyAuthExpired).toHaveBeenCalledTimes(1)
    })
})
