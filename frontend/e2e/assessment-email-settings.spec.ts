import { expect, test } from '@playwright/test'
import { mockTeamMappingApi } from './helpers/team-mapping'

test('sysadmin can enable export independently of email display', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    await page.route('**/auth/me', route => route.fulfill({
        json: { username: 'operator', role: 'ANALYST', sysadmin: true },
    }))
    await page.route('**/api/settings/sso-users', route => route.fulfill({
        json: { users: [], bootstrap_sysadmin: null, connected_users: ['operator', 'reader'] },
    }))
    let saved = { display: false, export: false, export_agent_label: true }
    await page.route('**/api/settings/assessment-emails', route => {
        if (route.request().method() === 'PUT') saved = route.request().postDataJSON()
        return route.fulfill({ json: saved })
    })
    await page.goto('/settings')
    const open = () => page.getByRole('tab', { name: /user roles/i }).click()
    await open()
    await page.getByText('Connected users (2)').click()
    await expect(page.getByText('reader', { exact: true })).toBeVisible()
    const group = page.getByRole('group', { name: 'Assessment emails' })
    await group.getByLabel(/emails in Dependency-Track exports/).check()
    await group.getByLabel(/MCP agent labels/).uncheck()
    await group.getByRole('button', { name: /save/i }).click()
    await expect.poll(() => saved).toEqual({ display: false, export: true, export_agent_label: false })
    await page.reload()
    await open()
    await expect(group.getByLabel(/emails in mosa/)).not.toBeChecked()
    await expect(group.getByLabel(/emails in Dependency-Track exports/)).toBeChecked()
})
