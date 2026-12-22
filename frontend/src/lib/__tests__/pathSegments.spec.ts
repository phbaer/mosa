import { describe, expect, it, vi } from 'vitest'

vi.mock('axios', () => ({
    default: { create: () => ({ interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } } }) },
}))

import { pathSegments } from '../api'

describe('pathSegments', () => {
    it('keeps the separators of a key and encodes each segment', () => {
        expect(pathSegments('services/api@1')).toBe('services/api%401')
        expect(pathSegments('pkg:npm/%40scope/a b@1')).toBe('pkg%3Anpm/%2540scope/a%20b%401')
    })

    // The browser resolves these before sending, so the request would reach another resource.
    it.each(['x@/../../other', '..', './a', 'a//b', 'a/'])('refuses %s', (key) => {
        expect(() => pathSegments(key)).toThrow()
    })
})
