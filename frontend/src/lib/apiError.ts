/**
 * The reason the server gave for a failed request, or `fallback`. FastAPI
 * sends `detail` as text for its own errors, but as a list of objects when a
 * request fails validation (HTTP 422). Only text is fit to show.
 */
export const apiErrorDetail = (error: unknown, fallback: string): string => {
    const detail = (error as { response?: { data?: { detail?: unknown } } } | null)?.response?.data?.detail
    return typeof detail === 'string' && detail ? detail : fallback
}
