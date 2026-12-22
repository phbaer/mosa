import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import ProjectTypeIcon from '../ProjectTypeIcon.vue'

describe('ProjectTypeIcon', () => {
    it('marks a direct project and says what that means', () => {
        const icon = mount(ProjectTypeIcon, { props: { type: 'direct' } }).get('[data-testid="project-type"]')
        expect(icon.attributes('data-project-type')).toBe('direct')
        expect(icon.classes()).toContain('project-type-direct')
        expect(icon.text()).toBe('Direct project: its SBOMs are uploaded to mosa')
        expect(icon.attributes('title')).toBe(icon.text())
    })

    it('marks a managed project and names the system that holds it', () => {
        const icon = mount(ProjectTypeIcon, { props: { type: 'managed', system: 'Dependency-Track' } }).get('[data-testid="project-type"]')
        expect(icon.attributes('data-project-type')).toBe('managed')
        expect(icon.classes()).toContain('project-type-managed')
        expect(icon.text()).toBe('Managed project: held in Dependency-Track')
    })

    it('names no system when none is known', () => {
        const icon = mount(ProjectTypeIcon, { props: { type: 'managed' } })
        expect(icon.text()).toBe('Managed project: held in another system')
    })

    it('tells the two types apart by shape, not by colour alone', () => {
        const shape = (type: 'managed' | 'direct') => mount(ProjectTypeIcon, { props: { type } }).get('svg').html()
        expect(shape('direct')).not.toBe(shape('managed'))
    })
})
