import { describe, expect, it } from 'vitest'
import { groupMatchesFoundBy, normalizeFoundBy } from '../foundBy'

describe('found-by filter', () => {
    it('keeps only the known sources, in their order', () => {
        expect(normalizeFoundBy(['both', 'junk', 'feeds'])).toEqual(['feeds', 'both'])
    })

    it('selects a group with a finding from the chosen source', () => {
        expect(groupMatchesFoundBy(['dependency-track'], ['dependency-track'])).toBe(true)
        expect(groupMatchesFoundBy(['dependency-track'], ['feeds'])).toBe(false)
        expect(groupMatchesFoundBy(['feeds'], ['feeds'])).toBe(true)
    })

    it('"both" needs a finding that each source gives', () => {
        expect(groupMatchesFoundBy(['dependency-track', 'feeds'], ['both'])).toBe(true)
        expect(groupMatchesFoundBy(['feeds'], ['both'])).toBe(false)
    })

    it('an empty selection matches every group, also one without marks', () => {
        expect(groupMatchesFoundBy([], [])).toBe(true)
        expect(groupMatchesFoundBy([], ['feeds'])).toBe(false)
    })
})
