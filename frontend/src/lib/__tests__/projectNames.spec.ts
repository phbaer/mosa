import { describe, expect, it } from 'vitest'
import {
    directProjectFullName, directProjectPagePath, localProjectName, projectLabel, projectLabelOfId,
    projectPagePath, projectTextOfId, projectTypeOf, projectTypeOfId,
} from '../projectNames'

describe('project names', () => {
    it('reads the local name from the project list entry', () => {
        expect(localProjectName({ name: 'direct:Shop API', mosaLocalName: 'Shop API' })).toBe('Shop API')
        expect(localProjectName({ name: 'Billing', mosaLocalName: 'Billing' })).toBe('Billing')
    })

    it('takes the name as the local name when the entry states none', () => {
        expect(localProjectName({ name: 'Billing' })).toBe('Billing')
    })

    it('builds the full name of a direct project from its local name', () => {
        expect(directProjectFullName('Shop API')).toBe('direct:Shop API')
    })

    it('addresses the project page by the full name and the direct page by the local name', () => {
        expect(projectPagePath('direct:Shop API')).toBe('/project/direct%3AShop%20API')
        expect(directProjectPagePath('Shop API')).toBe('/direct-projects/Shop%20API')
    })

    it('reads the label and the type of an ID', () => {
        expect(projectLabelOfId('Shop API')).toBe('Shop API')
        expect(projectLabelOfId('direct:Shop API')).toBe('Shop API')
        expect(projectTypeOfId('Shop API')).toBe('managed')
        expect(projectTypeOfId('direct:Shop API')).toBe('direct')
        // A Dependency-Track name keeps its colons.
        expect(projectLabelOfId('acme:shop')).toBe('acme:shop')
        expect(projectTypeOfId('acme:shop')).toBe('managed')
        expect(projectLabelOfId('direct:a:b')).toBe('a:b')
    })

    it('takes the label and the type from a project list entry when it states them', () => {
        const entry = { name: 'opaque-id', mosaProjectLabel: 'Shop API', mosaProjectType: 'direct' as const }
        expect(projectLabel(entry)).toBe('Shop API')
        expect(projectTypeOf(entry)).toBe('direct')
        // An entry without them is read by its ID.
        expect(projectLabel({ name: 'direct:Shop API' })).toBe('Shop API')
        expect(projectTypeOf({ name: 'direct:Shop API' })).toBe('direct')
        expect(projectLabel({ name: 'Billing' })).toBe('Billing')
        expect(projectTypeOf({ name: 'Billing' })).toBe('managed')
    })

    it('names a project in a plain text by its label, with the type of a direct project', () => {
        expect(projectTextOfId('Billing')).toBe('Billing')
        expect(projectTextOfId('direct:Shop API')).toBe('Shop API (direct)')
    })
})
