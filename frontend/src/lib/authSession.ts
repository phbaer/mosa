export const AUTH_EXPIRED_EVENT = 'mosa:auth-expired'

const AUTH_RETURN_PATH_KEY = 'mosa:auth-return-path'
let expirationNotified = false

const safeReturnPath = (path: string): string | null => {
    const normalized = String(path || '').trim()
    if (!normalized.startsWith('/') || normalized.startsWith('//')) return null
    if (normalized === '/login' || normalized.startsWith('/login?')) return null
    return normalized
}

export const rememberAuthReturnPath = (path: string) => {
    const safePath = safeReturnPath(path)
    if (!safePath || typeof window === 'undefined') return
    window.sessionStorage?.setItem(AUTH_RETURN_PATH_KEY, safePath)
}

export const consumeAuthReturnPath = (): string | null => {
    if (typeof window === 'undefined') return null
    const stored = window.sessionStorage?.getItem(AUTH_RETURN_PATH_KEY) || ''
    window.sessionStorage?.removeItem(AUTH_RETURN_PATH_KEY)
    return safeReturnPath(stored)
}

export const notifyAuthExpired = () => {
    if (expirationNotified || typeof window === 'undefined') return
    expirationNotified = true
    window.dispatchEvent(new Event(AUTH_EXPIRED_EVENT))
}

export const resetAuthExpiredNotification = () => {
    expirationNotified = false
}

export const ACCESS_LOST_EVENT = 'mosa:access-lost'
let accessLossNotified = false

/** The server refused a request because the user has no access (ADR 0042). */
export const notifyAccessLost = () => {
    if (accessLossNotified || typeof window === 'undefined') return
    accessLossNotified = true
    window.dispatchEvent(new Event(ACCESS_LOST_EVENT))
}

export const resetAccessLostNotification = () => {
    accessLossNotified = false
}
