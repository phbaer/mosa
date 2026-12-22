import { expect, test } from '@playwright/test'
import { mockTeamMappingApi } from './helpers/team-mapping'

test('the behaviour tab holds both settings, and its cards share the glass style', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    await page.route('**/auth/me', route => route.fulfill({
        json: { username: 'operator', role: 'ANALYST', sysadmin: true },
    }))
    await page.route('**/api/settings/sso-users', route => route.fulfill({
        json: { users: [], bootstrap_sysadmin: null, connected_users: [] },
    }))
    await page.route('**/api/settings/assessment-emails', route => route.fulfill({
        json: { display: false, export: false, export_agent_label: true },
    }))
    await page.route('**/api/settings/managed-feed-findings', route => route.fulfill({
        headers: { ETag: '"r1"' }, json: { enabled: false },
    }))
    await page.route('**/api/settings/ticket-required-states', route => route.fulfill({
        headers: { ETag: '"t1"' }, json: { states: ['EXPLOITABLE', 'RESOLVED', 'IN_TRIAGE'] },
    }))
    await page.goto('/settings')

    await page.getByRole('tab', { name: 'Behaviour' }).click()
    const emails = page.getByRole('group', { name: 'Assessment emails' })
    const managed = page.getByRole('group', { name: 'Vulnerability feeds for managed projects' })
    await expect(emails).toBeVisible()
    await expect(managed).toBeVisible()

    // Both cards are the same glass surface: same shadow and the app's blur.
    const style = await page.locator('[data-testid="managed-feed-findings-settings"], section:has(> form > fieldset[aria-labelledby="assessment-email-settings-title"])')
        .evaluateAll(cards => cards.map(card => {
            const computed = getComputedStyle(card)
            return { shadow: computed.boxShadow, blur: computed.backdropFilter }
        }))
    expect(style).toHaveLength(2)
    expect(style[0]).toEqual(style[1])
    expect(style[0].blur).toContain('blur(16px)')
    expect(style[0].shadow).not.toBe('none')
})
