import { describe, expect, it } from 'vitest'
import { formatTimestamp } from '../formatTimestamp'

describe('formatTimestamp', () => {
    it('formats a timestamp as date and time in the locale', () => {
        const text = formatTimestamp('2026-12-13T10:00:00+00:00', 'en-GB')
        expect(text).toContain('13 Dec 2026')
        expect(text).toMatch(/\d{2}:\d{2}/)
    })

    it('returns a value that is not a date as it is, without throwing', () => {
        expect(formatTimestamp('not a date', 'en-GB')).toBe('not a date')
        expect(formatTimestamp('', 'en-GB')).toBe('')
    })
})
