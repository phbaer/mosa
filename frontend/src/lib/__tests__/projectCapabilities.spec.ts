import { describe, expect, it } from 'vitest'
import { projectSupports } from '../projectCapabilities'

describe('projectSupports', () => {
    it('reads the flags the backend sent', () => {
        const direct = { mosaCapabilities: { sync: true, archive: false, assessments: true, sbomUpload: true, checkReport: true } }
        expect(projectSupports(direct, 'sync')).toBe(true)
        expect(projectSupports(direct, 'assessments')).toBe(true)
        expect(projectSupports(direct, 'sbomUpload')).toBe(true)
        expect(projectSupports(direct, 'archive')).toBe(false)
        expect(projectSupports(direct, 'checkReport')).toBe(true)
        expect(projectSupports({ mosaCapabilities: { assessments: false } }, 'assessments')).toBe(false)
    })

    it('hides nothing a project usually has when the project or a flag is not known', () => {
        for (const unknown of [null, undefined, {}, { mosaCapabilities: {} }]) {
            expect(projectSupports(unknown, 'sync')).toBe(true)
            expect(projectSupports(unknown, 'archive')).toBe(true)
            expect(projectSupports(unknown, 'assessments')).toBe(true)
            // Uploads are offered only where the project says it takes them.
            expect(projectSupports(unknown, 'sbomUpload')).toBe(false)
            // A report on the vulnerability check is requested only where the project says it has one.
            expect(projectSupports(unknown, 'checkReport')).toBe(false)
        }
    })
})
