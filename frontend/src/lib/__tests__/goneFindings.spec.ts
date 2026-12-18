import { describe, expect, it } from 'vitest'
import { componentLabel, groupFindings, reasonLabel, reasonName } from '../goneFindings'
import type { GoneFinding } from '../../types'

const finding = (overrides: Partial<GoneFinding>) => ({
    component_uuid: 'c157b606-8add-41fe-8d9d-56b78a36f92e',
    component_name: null,
    component_version: null,
    ...overrides,
}) as GoneFinding

describe('componentLabel', () => {
    it('names the component and its version', () => {
        expect(componentLabel(finding({ component_name: 'lib-a', component_version: '1.0' }))).toBe('lib-a@1.0')
        expect(componentLabel(finding({ component_name: 'lib-a' }))).toBe('lib-a')
    })

    it('says a component known only by its UUID is unknown', () => {
        expect(componentLabel(finding({}))).toBe('Unknown component (c157b606)')
    })
})

describe('the reason a finding went', () => {
    const recreated = finding({ reason: 'replaced', recreated: true })

    it('names the external system that recreated a component', () => {
        expect(reasonName('recreated', 'Dependency-Track')).toBe('Recreated by Dependency-Track')
        expect(reasonLabel(recreated, 'Dependency-Track')).toBe('Recreated by Dependency-Track (same version, new component ID)')
        expect(groupFindings([recreated], 'Dependency-Track')[0]!.label).toBe('Recreated by Dependency-Track')
    })

    it('names no system for a project mosa holds itself', () => {
        expect(reasonName('recreated', null)).toBe('Recreated')
        expect(reasonLabel(recreated, null)).toBe('Recreated (same version, new component ID)')
        expect(groupFindings([recreated], null)[0]!.label).toBe('Recreated')
    })

    it('leaves the other reasons as they are', () => {
        for (const system of ['Dependency-Track', null]) {
            expect(reasonName('component_removed', system)).toBe('Component removed')
            expect(reasonName('not_a_known_reason', system)).toBe('not_a_known_reason')
        }
    })
})
