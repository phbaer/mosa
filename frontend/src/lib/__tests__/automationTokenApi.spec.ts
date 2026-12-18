import { beforeEach, describe, expect, it, vi } from 'vitest'

const http = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), delete: vi.fn() }))

vi.mock('axios', () => ({
    default: {
        create: () => ({ ...http, interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } } }),
    },
}))

import { createAutomationToken, listAutomationTokens, revokeAutomationToken } from '../api'

describe('automation token API', () => {
    beforeEach(() => vi.clearAllMocks())

    it('lists the automation users with their tokens', async () => {
        const listing = { enabled: true, default_expiry_days: 90, max_expiry_days: 365, users: [{ username: 'ci-shop', tokens: [] }] }
        http.get.mockResolvedValue({ data: listing })

        expect(await listAutomationTokens()).toEqual(listing)
        expect(http.get).toHaveBeenCalledWith('/settings/automation-tokens')
    })

    it('creates a token for the selected projects and root', async () => {
        const request = { username: 'ci-shop', name: 'shop pipeline', projects: ['Shop API'], root_key: 'shop@1', expires_in_days: 90 }
        http.post.mockResolvedValue({ data: { id: 't1', username: 'ci-shop', token: 'mosa_plain_value' } })

        expect(await createAutomationToken(request)).toMatchObject({ username: 'ci-shop', token: 'mosa_plain_value' })
        expect(http.post).toHaveBeenCalledWith('/settings/automation-tokens', request)
    })

    it('revokes a token by its id, encoded for the path', async () => {
        http.delete.mockResolvedValue({ data: { status: 'revoked', id: 'a/b' } })

        await revokeAutomationToken('a/b')
        expect(http.delete).toHaveBeenCalledWith('/settings/automation-tokens/a%2Fb')
    })
})
