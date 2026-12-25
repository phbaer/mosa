import { describe, expect, it } from 'vitest'
import { parseAssessmentBlocks, withoutSignatures } from '../assessment-helpers'

/** Stored text is read in every viewer's browser, so its patterns must not
 * take time that grows with the square of its length. */
describe('the time to read an assessment text', () => {
    it.each(['--a', '-', ' ', '---[Team:', '---[Team:a]'])('stays short for a repeated %j', piece => {
        const text = `--- [Team: T] ---\n${piece.repeat(40_000 / piece.length)}x x`
        const started = performance.now()
        parseAssessmentBlocks(text)
        expect(performance.now() - started).toBeLessThan(2_000)
    })

    it('removes the same signatures as the pattern it replaces', () => {
        const pieces = ['-', '--', 'a', 'b-', ' ', '\n', '\t', '\n\n', '--user']
        let seed = 20261225
        const next = (limit: number) => {
            seed = (seed * 1103515245 + 12345) % 2147483648
            return Math.floor((seed / 2147483648) * limit)
        }
        for (let round = 0; round < 20_000; round++) {
            const text = Array.from({ length: 1 + next(14) }, () => pieces[next(pieces.length)]).join('')
            expect(withoutSignatures(text), JSON.stringify(text)).toBe(text.replace(/--\s*\S+\s*$/gm, ''))
        }
    })

    it('still reads a header whose first try fails', () => {
        const blocks = parseAssessmentBlocks('---[Team: a\n--- [Team: B] [State: EXPLOITABLE] ---\ntext')
        expect(blocks.map(block => block.team)).toContain('B')
        const acrossLines = parseAssessmentBlocks('--- [Team: A] ---\nx\n---[Team:---\n [Team: C] ---\ntext')
        expect(acrossLines.map(block => block.team)).toContain('C')
    })
})
