import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { calculateScoreFromVector } from '../cvss'
import { buildRescoredVectorForState, normalizeCvssVectorInstance } from '../cvssRescore'
import { Cvss2, Cvss3P1 } from 'ae-cvss-calculator'
import defaultRescoreRules from '../../../../data/rescore_rules.json'

const cases = JSON.parse(readFileSync(
    resolve(__dirname, '../../../../tests/fixtures/cvss_rescore.json'), 'utf8',
)) as {
    valid: Array<{ version: string; vector: string; metrics: string[] }>
    invalid: Array<{ reason: string; base: string; current: string }>
}

const metricRules = defaultRescoreRules.metric_rules as any

describe('cvssRescore', () => {
    it('ships complete default actions and paired impact requirements for every supported version', () => {
        const versions = ['2.0', '3.0', '3.1', '4.0']
        for (const transition of defaultRescoreRules.transitions as Array<Record<string, any>>) {
            expect(Object.keys(transition.actions).sort()).toEqual(versions)
            for (const version of versions) {
                const actions = transition.actions[version]
                const relationships = (defaultRescoreRules.metric_rules as Record<string, any>)[version].relationships
                expect(Object.keys(actions).length).toBeGreaterThan(0)
                for (const relationship of relationships) {
                    if (relationship.requirement && (!relationship.modified || relationship.modified in actions)) {
                        expect(actions).toHaveProperty(relationship.requirement)
                    }
                }
            }
        }
    })

    it('returns null when no transition matches the target state', () => {
        expect(buildRescoredVectorForState({
            rules: [],
            targetState: 'NOT_AFFECTED',
            currentVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        })).toBeNull()
    })

    it('applies matching 3.1 rescore actions for the target state', () => {
        const result = buildRescoredVectorForState({
            rules: [{
                trigger: { state: 'NOT_AFFECTED' },
                actions: {
                    '3.1': { MC: 'N', MI: 'N', MA: 'N' },
                },
            }],
            metricRules,
            targetState: 'NOT_AFFECTED',
            currentVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        })

        expect(result?.version).toBe('3.1')
        expect(result?.vector).toContain('MC:N')
        expect(result?.vector).toContain('MI:N')
        expect(result?.vector).toContain('MA:N')
    })

    it.each(cases.valid)('applies shipped rules to $vector', ({ version, vector, metrics }) => {
        for (const targetState of ['NOT_AFFECTED', 'FALSE_POSITIVE']) {
            const result = buildRescoredVectorForState({
                rules: defaultRescoreRules.transitions,
                metricRules,
                targetState,
                baseVector: vector,
                currentVector: targetState === 'NOT_AFFECTED' ? vector : '',
            })

            expect(result?.version).toBe(version)
            if (version !== '2.0') expect(result?.vector.startsWith(`CVSS:${version}/`)).toBe(true)
            expect(result?.vector.split('/')).toEqual(expect.arrayContaining(metrics))
            expect(calculateScoreFromVector(result!.vector)).toBe(0.0)
        }
    })

    it.each(cases.invalid)('skips an unsafe preview for $reason', ({ base, current }) => {
        expect(buildRescoredVectorForState({
            rules: defaultRescoreRules.transitions,
            metricRules,
            targetState: 'NOT_AFFECTED',
            baseVector: base,
            currentVector: current,
        })).toBeNull()
    })

    it('requires a source or a manual vector and restores the original base metrics', () => {
        const input = {
            rules: defaultRescoreRules.transitions,
            metricRules,
            targetState: 'NOT_AFFECTED',
            currentVector: '',
        }
        expect(buildRescoredVectorForState(input)).toBeNull()
        const baseVector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
        const result = buildRescoredVectorForState({
            ...input, baseVector, currentVector: baseVector.replace('AV:N', 'AV:L'),
        })
        expect(result?.vector.split('/')).toContain('AV:N')
    })

    it('repairs missing requirements on an already-rescored vector', () => {
        const result = buildRescoredVectorForState({
            rules: defaultRescoreRules.transitions,
            metricRules,
            targetState: 'NOT_AFFECTED',
            currentVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MC:N/MI:N/MA:N',
        })

        expect(result?.vector).toContain('CR:L/IR:L/AR:L')
    })

    it('does not add modified metrics when they already match the base metric', () => {
        const result = buildRescoredVectorForState({
            rules: [{
                trigger: { state: 'NOT_AFFECTED' },
                actions: {
                    '3.1': { MC: 'N' },
                },
            }],
            metricRules,
            targetState: 'NOT_AFFECTED',
            currentVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H',
        })

        expect(result?.vector).not.toContain('MC:N')
    })

    it('clears stale modified and requirement values when the rule target matches the base metric', () => {
        const result = buildRescoredVectorForState({
            rules: defaultRescoreRules.transitions,
            metricRules,
            targetState: 'NOT_AFFECTED',
            currentVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H/CR:H/MC:H',
        })

        expect(result?.vector).not.toContain('MC:')
        expect(result?.vector).not.toContain('CR:')
        expect(result?.vector).toContain('MI:N')
        expect(result?.vector).toContain('IR:L')
    })

    it('removes modified and requirement metrics when they collapse to base values', () => {
        const instance = new Cvss3P1('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N/IR:H/MI:H')

        const cleanedVector = normalizeCvssVectorInstance(instance, metricRules['3.1'])

        expect(cleanedVector).not.toContain('MI:H')
        expect(cleanedVector).not.toContain('IR:H')
    })

    it('preserves a requirement when its corresponding modified metric is effective', () => {
        const instance = new Cvss3P1('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H/MC:L')

        const cleanedVector = normalizeCvssVectorInstance(instance, metricRules['3.1'])

        expect(cleanedVector).toContain('MC:L')
        expect(cleanedVector).toContain('CR:H')
    })

    it('preserves CVSS 2.0 requirements because they apply directly to base CIA metrics', () => {
        const instance = new Cvss2('AV:N/AC:L/Au:N/C:C/I:P/A:P/CR:L/IR:M/AR:H')

        const cleanedVector = normalizeCvssVectorInstance(instance, metricRules['2.0'])

        expect(cleanedVector).toContain('CR:L')
        expect(cleanedVector).toContain('IR:M')
        expect(cleanedVector).toContain('AR:H')
    })
})
