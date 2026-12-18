import type { AccessTokenInfo } from './api'

export type TokenStatus = 'active' | 'revoked' | 'expired'

/** Whether a token still works. A revoked token stays revoked after it would have expired. */
export function tokenStatus(token: AccessTokenInfo, now = Date.now()): TokenStatus {
    if (token.revoked_at) return 'revoked'
    return new Date(token.expires_at).getTime() <= now ? 'expired' : 'active'
}

const UPLOAD_SCOPE = 'sbom:upload:'

/**
 * The server supplies structured root grants. Project-only scopes are kept
 * for displaying legacy tokens that must be replaced.
 */
export function uploadProjects(token: AccessTokenInfo): string[] {
    if (token.sbom_grants?.length) return [...new Set(token.sbom_grants.map(grant => grant.project))]
    return token.scopes
        .filter(scope => scope.startsWith(UPLOAD_SCOPE))
        .map(scope => scope.slice(UPLOAD_SCOPE.length))
}
