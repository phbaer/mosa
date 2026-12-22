import { describe, expect, it } from 'vitest'
import { tokenStatus, uploadProjects } from '../accessTokens'
import type { AccessTokenInfo } from '../api'

const token = (overrides: Partial<AccessTokenInfo> = {}): AccessTokenInfo => ({
    id: 't1', name: 'shop pipeline', scopes: [], created_at: '2026-01-01T00:00:00+00:00',
    expires_at: '2026-04-01T00:00:00+00:00', last_used_at: null, revoked_at: null, ...overrides,
})
const at = (date: string) => new Date(date).getTime()

describe('tokenStatus', () => {
    it('is active until the token expires', () => {
        expect(tokenStatus(token(), at('2026-03-31T23:59:59+00:00'))).toBe('active')
        expect(tokenStatus(token(), at('2026-04-01T00:00:00+00:00'))).toBe('expired')
    })

    it('keeps a revoked token revoked, also after its expiry', () => {
        const revoked = token({ revoked_at: '2026-02-01T00:00:00+00:00' })
        expect(tokenStatus(revoked, at('2026-02-02T00:00:00+00:00'))).toBe('revoked')
        expect(tokenStatus(revoked, at('2027-01-01T00:00:00+00:00'))).toBe('revoked')
    })
})

describe('uploadProjects', () => {
    it('reads the project names from the upload scopes, with spaces and colons kept', () => {
        const scopes = ['sbom:upload:Shop API', 'sbom:upload:infra:edge', 'read']
        expect(uploadProjects(token({ scopes }))).toEqual(['Shop API', 'infra:edge'])
    })

    it('is empty for a token without upload scopes', () => {
        expect(uploadProjects(token({ scopes: ['read', 'write'] }))).toEqual([])
    })
})
