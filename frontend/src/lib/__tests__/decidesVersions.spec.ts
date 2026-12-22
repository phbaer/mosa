import { describe, expect, it } from 'vitest'
import {
    assessmentTextToFields,
    constructAssessmentDetails,
    deduplicateAssessmentBlocks,
    mergeTeamAssessment,
    parseAssessmentBlocks,
} from '../assessment-helpers'

const DEFAULT = '--- [Team: TeamA] [State: NOT_AFFECTED] [Assessed By: ann] [Justification: NOT_SET] ---\nShared decision.'
const DEDICATED = '--- [Team: TeamA] [State: EXPLOITABLE] [Assessed By: ann] [Justification: NOT_SET] [Decides Versions: p2, P3] ---\nOnly the second version.'

describe('Decides Versions tag', () => {
    it('reads the listed versions into the block and keeps them in the fields', () => {
        const [block] = parseAssessmentBlocks(DEDICATED)
        expect(block.decidesVersions).toBe('p2, P3')
        expect(assessmentTextToFields(DEDICATED).teams[0].decides_versions).toBe('p2, P3')
    })

    it('writes the tag back when the text is built again', () => {
        const blocks = parseAssessmentBlocks(DEDICATED)
        const { text } = constructAssessmentDetails(blocks, [], false)
        expect(text).toContain('[Decides Versions: p2, P3]')
        expect(parseAssessmentBlocks(text)[0].decidesVersions).toBe('p2, P3')
    })

    it('keeps a default block and a dedicated block of one team apart', () => {
        const blocks = parseAssessmentBlocks(`${DEFAULT}\n\n${DEDICATED}`)
        expect(deduplicateAssessmentBlocks(blocks)).toHaveLength(2)
    })

    it('does not treat the legacy Version Coverage flag as a version list', () => {
        const [block] = parseAssessmentBlocks('--- [Team: TeamA] [State: NOT_AFFECTED] [Assessed By: ann] [Version Coverage: yes] ---\nText')
        expect(block.versionCoverageChecked).toBe(true)
        expect(block.decidesVersions).toBeUndefined()
        expect(assessmentTextToFields('--- [Team: TeamA] [State: NOT_AFFECTED] [Version Coverage: yes] ---\nText').teams[0].decides_versions).toBeNull()
    })

    it('updates the default block of a team and leaves its dedicated block as it is', () => {
        const merged = mergeTeamAssessment(`${DEFAULT}\n\n${DEDICATED}`, 'TeamA', 'NOT_AFFECTED', 'New default.', 'bob')
        const blocks = parseAssessmentBlocks(merged.text)
        const dedicated = blocks.find(block => block.decidesVersions)
        expect(dedicated?.details).toBe('Only the second version.')
        expect(dedicated?.state).toBe('EXPLOITABLE')
        expect(blocks.find(block => !block.decidesVersions)?.details).toBe('New default.')
    })
})
