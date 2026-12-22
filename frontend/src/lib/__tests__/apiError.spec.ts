import { describe, expect, it } from 'vitest'
import { apiErrorDetail } from '../apiError'

describe('apiErrorDetail', () => {
    it('returns the text the server sent', () => {
        expect(apiErrorDetail({ response: { data: { detail: 'already running' } } }, 'failed')).toBe('already running')
    })

    it('returns the fallback for a validation error list, an empty text or no response', () => {
        const validation = { response: { status: 422, data: { detail: [{ loc: ['body', 'name'], msg: 'Field required' }] } } }
        expect(apiErrorDetail(validation, 'failed')).toBe('failed')
        expect(apiErrorDetail({ response: { data: { detail: '' } } }, 'failed')).toBe('failed')
        expect(apiErrorDetail(new Error('Network Error'), 'failed')).toBe('failed')
        expect(apiErrorDetail(null, 'failed')).toBe('failed')
    })
})
