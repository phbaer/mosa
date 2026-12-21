import { describe, expect, it } from 'vitest'
import { formatEpss, formatEpssRank } from '../evidence'
import { epssRankTextColour } from '../vulnCardSeverity'

describe('formatEpss', () => {
    it('formats FIRST probabilities as percentages and hides missing scores', () => {
        expect(formatEpss(0.94)).toBe('94%')
        expect(formatEpss(0.0476)).toBe('4.8%')
        expect(formatEpss(0.0004)).toBe('<0.1%')
        expect(formatEpss(null)).toBeNull()
        expect(formatEpss(undefined)).toBeNull()
    })
})

describe('formatEpssRank', () => {
    it('states the share of scored CVEs at or above the percentile', () => {
        expect(formatEpssRank(0.995)).toBe('top 0.5%')
        expect(formatEpssRank(0.99)).toBe('top 1%')
        expect(formatEpssRank(0.954)).toBe('top 5%')
        expect(formatEpssRank(0.5)).toBe('top 50%')
        expect(formatEpssRank(1)).toBe('top <0.1%')
        expect(formatEpssRank(null)).toBeNull()
        expect(formatEpssRank(undefined)).toBeNull()
    })
})

describe('epssRankTextColour', () => {
    it('warms the colour toward the top of the ranking and stays neutral without a score', () => {
        expect(epssRankTextColour(0.995)).toBe('text-red-300')
        expect(epssRankTextColour(0.97)).toBe('text-orange-300')
        expect(epssRankTextColour(0.85)).toBe('text-amber-300')
        expect(epssRankTextColour(0.2)).toBe('text-blue-300')
        expect(epssRankTextColour(null)).toBe('text-gray-500')
        expect(epssRankTextColour(undefined)).toBe('text-gray-500')
        expect(epssRankTextColour(Number.NaN)).toBe('text-gray-500')
    })
})
