// @vitest-environment jsdom
import { describe, it, expect, afterEach } from 'vitest'
import { getRuntimeConfig } from '../env'

describe('env.ts', () => {
    afterEach(() => {
        // Cleanup global window object
        delete (window as any).__env__
    })

    it('returns default value if window.__env__ is undefined', () => {
        expect(getRuntimeConfig('MOSA_FRONTEND_URL', 'default')).toBe('default')
    })

    it('returns default value if key is missing', () => {
        (window as any).__env__ = {}
        expect(getRuntimeConfig('MOSA_FRONTEND_URL', 'default')).toBe('default')
    })

    it('returns default value if value is placeholder (starts with ${)', () => {
        (window as any).__env__ = {
            MOSA_FRONTEND_URL: '${MOSA_FRONTEND_URL}'
        }
        expect(getRuntimeConfig('MOSA_FRONTEND_URL', 'default')).toBe('default')
    })

    it('returns valid value if present', () => {
        (window as any).__env__ = {
            MOSA_FRONTEND_URL: 'https://api.example.com'
        }
        expect(getRuntimeConfig('MOSA_FRONTEND_URL', 'default')).toBe('https://api.example.com')
    })

    it('falls back to process.env when window.__env__ is not available', () => {
        delete (window as any).__env__
        const original = (process as any).env.VITE_MOSA_DEFAULT_PROJECT_FILTER
        ;(process as any).env.VITE_MOSA_DEFAULT_PROJECT_FILTER = 'DefaultFilter'

        expect(getRuntimeConfig('MOSA_DEFAULT_PROJECT_FILTER', 'fallback')).toBe('DefaultFilter')

        // Restore
        if (original !== undefined) {
            ;(process as any).env.VITE_MOSA_DEFAULT_PROJECT_FILTER = original
        } else {
            delete (process as any).env.VITE_MOSA_DEFAULT_PROJECT_FILTER
        }
    })
})
