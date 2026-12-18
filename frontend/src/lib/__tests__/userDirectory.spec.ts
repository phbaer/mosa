import { describe, expect, it } from 'vitest'
import { editableProfile, setAutomation } from '../userDirectory'

describe('editableProfile', () => {
    it('keeps the automation flag of a stored entry', () => {
        expect(editableProfile({ automation: true }))
            .toEqual({ role: 'ANALYST', sysadmin: false, teams: [], automation: true })
    })

    it('adds no automation flag to a person', () => {
        expect(editableProfile({ role: 'reviewer', sysadmin: true, teams: ['Security'] }))
            .toEqual({ role: 'REVIEWER', sysadmin: true, teams: ['Security'] })
        expect(editableProfile({ role: 'ANALYST', automation: false })).not.toHaveProperty('automation')
    })

    it('reads an entry stored as a bare role and a missing entry', () => {
        expect(editableProfile('reviewer')).toEqual({ role: 'REVIEWER', sysadmin: false, teams: [] })
        expect(editableProfile(undefined)).toEqual({ role: 'ANALYST', sysadmin: false, teams: [] })
    })

    it('copies the teams, so an edit does not change the loaded entry', () => {
        const stored = { teams: ['Security'] }
        editableProfile(stored).teams!.push('Runtime')
        expect(stored.teams).toEqual(['Security'])
    })
})

describe('setAutomation', () => {
    it('clears reviewer, sysadmin and teams when a user becomes an automation user', () => {
        const profile = { role: 'REVIEWER', sysadmin: true, teams: ['Security'] }
        setAutomation(profile, true)
        expect(profile).toEqual({ role: 'ANALYST', sysadmin: false, teams: [], automation: true })
    })

    it('removes the flag again and leaves the user an analyst without teams', () => {
        const profile = { role: 'ANALYST', sysadmin: false, teams: [], automation: true }
        setAutomation(profile, false)
        expect(profile).toEqual({ role: 'ANALYST', sysadmin: false, teams: [] })
    })
})
