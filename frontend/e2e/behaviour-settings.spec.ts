import { expect, test } from '@playwright/test'
import { mockTeamMappingApi } from './helpers/team-mapping'

test('the behaviour tab configures mandatory tickets', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    await page.route('**/auth/me', route => route.fulfill({
        json: { username: 'operator', role: 'ANALYST', sysadmin: true },
    }))
    await page.route('**/api/settings/sso-users', route => route.fulfill({
        json: { users: [], bootstrap_sysadmin: null, connected_users: [] },
    }))
    await page.route('**/api/settings/ticket-required-states', route => route.fulfill({
        headers: { ETag: '"ticket"' }, json: route.request().method() === 'GET' ? { states: ['EXPLOITABLE', 'RESOLVED', 'IN_TRIAGE'] } : route.request().postDataJSON(),
    }))
    await page.goto('/settings')

    await page.getByRole('tab', { name: 'Behaviour' }).click()
    const tickets = page.getByRole('group', { name: 'Assessment tickets' })
    await expect(tickets.getByRole('checkbox')).toHaveCount(6)
    for (const name of ['Exploitable', 'Resolved', 'In Triage']) {
        await expect(tickets.getByRole('checkbox', { name })).toBeChecked()
    }
    await tickets.getByRole('checkbox', { name: 'Resolved' }).uncheck()
    await tickets.getByRole('checkbox', { name: 'False Positive' }).check()
    await tickets.getByRole('button').click()
    await expect(tickets.getByRole('button')).toBeDisabled()
})
