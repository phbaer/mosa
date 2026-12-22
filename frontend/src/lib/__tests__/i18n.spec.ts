// @vitest-environment jsdom
import { describe, expect, it } from 'vitest'
import { i18n, resolveLocale, setLocale } from '../i18n'
import { teamMappingMessages } from '../teamMappingMessages'
import { projectListMessages } from '../projectListMessages'
import { statisticsMessages } from '../statisticsMessages'
import { automationMessages } from '../automationMessages'

describe('locale selection', () => {
    it('keeps the team mapping catalogue complete in every supported language', () => {
        const englishKeys = Object.keys(teamMappingMessages['en-GB']).sort()
        expect(Object.keys(teamMappingMessages.de).sort()).toEqual(englishKeys)
        expect(Object.keys(teamMappingMessages.fr).sort()).toEqual(englishKeys)
        expect(Object.keys(teamMappingMessages.es).sort()).toEqual(englishKeys)
    })

    it('includes counts in team mapping save-bar messages in every language', () => {
        for (const messages of Object.values(teamMappingMessages)) {
            for (const key of ['oneChange', 'manyChanges', 'findingChangesOwner', 'oneErrorBlocks', 'errorBlocks'] as const) {
                expect(messages[key]).toContain('{count}')
            }
        }
    })

    it('keeps the project list catalogue complete in every supported language', () => {
        const englishKeys = Object.keys(projectListMessages['en-GB']).sort()
        expect(Object.keys(projectListMessages.de).sort()).toEqual(englishKeys)
        expect(Object.keys(projectListMessages.fr).sort()).toEqual(englishKeys)
        expect(Object.keys(projectListMessages.es).sort()).toEqual(englishKeys)
    })

    it('keeps the statistics catalogue complete in every supported language', () => {
        const englishKeys = Object.keys(statisticsMessages['en-GB']).sort()
        expect(Object.keys(statisticsMessages.de).sort()).toEqual(englishKeys)
        expect(Object.keys(statisticsMessages.fr).sort()).toEqual(englishKeys)
        expect(Object.keys(statisticsMessages.es).sort()).toEqual(englishKeys)
    })

    it('keeps the automation catalogue complete in every supported language', () => {
        const englishKeys = Object.keys(automationMessages['en-GB']).sort()
        expect(Object.keys(automationMessages.de).sort()).toEqual(englishKeys)
        expect(Object.keys(automationMessages.fr).sort()).toEqual(englishKeys)
        expect(Object.keys(automationMessages.es).sort()).toEqual(englishKeys)
    })

    it('prefers a saved supported locale', () => {
        expect(resolveLocale('fr', ['de-DE', 'en-US'])).toBe('fr')
    })

    it('uses the first supported browser language and maps English to UK English', () => {
        expect(resolveLocale(null, ['pt-BR', 'de-DE', 'fr-FR'])).toBe('de')
        expect(resolveLocale(null, ['en-US'])).toBe('en-GB')
    })

    it('falls back to UK English when no supported language is available', () => {
        expect(resolveLocale('pt-BR', ['ja-JP', 'zh-CN'])).toBe('en-GB')
    })

    it('persists a manual choice and updates the document language', () => {
        setLocale('es')

        expect(i18n.global.locale.value).toBe('es')
        expect(localStorage.getItem('mosa_locale')).toBe('es')
        expect(document.documentElement.lang).toBe('es')
    })
})
