import type { UserProfile } from './api'

/**
 * The editor's copy of one entry of the user directory. It carries every
 * field the server stores: a save writes the whole entry back, so a field
 * left out here would be lost. Losing `automation` would stop that user's
 * upload tokens.
 */
export function editableProfile(entry: string | UserProfile | undefined): UserProfile {
    const stored = typeof entry === 'string' ? { role: entry } : entry
    const profile: UserProfile = {
        role: stored?.role?.toUpperCase() || 'ANALYST',
        sysadmin: stored?.sysadmin === true,
        teams: [...(stored?.teams || [])],
    }
    if (stored?.automation === true) profile.automation = true
    return profile
}

/**
 * Marks or unmarks an automation user. An automation user has no rights of
 * its own (ADR 0025): the server refuses one that is a reviewer, a sysadmin
 * or a member of a team, so marking clears all three.
 */
export function setAutomation(profile: UserProfile, automation: boolean): void {
    if (!automation) {
        delete profile.automation
        return
    }
    profile.role = 'ANALYST'
    profile.sysadmin = false
    profile.teams = []
    profile.automation = true
}
