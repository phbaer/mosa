import { describe, expect, it } from 'vitest'
import { externalSystemOf, sharedExternalSystem } from '../projectExternalSystem'

describe('externalSystemOf', () => {
    it('names the system the backend sent', () => {
        expect(externalSystemOf({ mosaExternalSystem: 'Dependency-Track' })).toBe('Dependency-Track')
        expect(externalSystemOf({ mosaExternalSystem: 'Another tracker' })).toBe('Another tracker')
    })

    it('names no system for a project mosa holds itself', () => {
        expect(externalSystemOf({ mosaExternalSystem: null })).toBeNull()
    })

    it('falls back to Dependency-Track when the project or the field is not known', () => {
        for (const unknown of [null, undefined, {}, { mosaExternalSystem: undefined }]) {
            expect(externalSystemOf(unknown)).toBe('Dependency-Track')
        }
    })
})

describe('sharedExternalSystem', () => {
    const tracked = { mosaExternalSystem: 'Dependency-Track' }
    const direct = { mosaExternalSystem: null }

    it('names the system all projects have', () => {
        expect(sharedExternalSystem([tracked, tracked, {}])).toBe('Dependency-Track')
    })

    it('names no system when mosa holds every project itself', () => {
        expect(sharedExternalSystem([direct, direct])).toBeNull()
    })

    it('is a neutral name when the projects differ or none is known', () => {
        expect(sharedExternalSystem([tracked, direct])).toBe('the source')
        expect(sharedExternalSystem([])).toBe('the source')
    })
})
