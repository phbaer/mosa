import { expect, test } from '@playwright/test'
import { mockTeamMappingApi } from './helpers/team-mapping'

test('sysadmin checks data and confirms a previewed restore', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    await page.route('**/auth/me', route => route.fulfill({
        json: { username: 'operator', role: 'ANALYST', sysadmin: true },
    }))
    const filename = 'before-update.mosa-dump.zip'
    let restored = false
    await page.route('**/api/settings/instance-backups', route => route.fulfill({ json: {
        automated: true, files: [filename], job: restored ? { filename, state: 'restored' } : null,
    } }))
    await page.route('**/api/settings/instance-backups/check', route => {
        expect(route.request().postDataJSON()).toEqual({ filename })
        return route.fulfill({ json: { at: new Date().toISOString(), integrity: 'passed',
            completeness: 'different', differences: ['config/team_mapping'], stores: {}, warnings: [], errors: [] } })
    })
    await page.route('**/api/settings/instance-backups/preview', route => route.fulfill({ json: {
        filename, revision: 'v1', warnings: [], refusals: [], records: 5,
    } }))
    await page.route('**/api/settings/instance-backups/restore', route => {
        expect(route.request().postDataJSON()).toEqual({ filename, revision: 'v1' })
        restored = true
        return route.fulfill({ status: 202, json: { id: 'job' } })
    })
    await page.goto('/settings')
    await page.getByRole('tab', { name: 'Backup and restore' }).click()
    await page.getByLabel('Backup file').selectOption(filename)
    await page.getByRole('button', { name: 'Check instance' }).click()
    await expect(page.getByText('config/team_mapping')).toBeVisible()
    await page.getByRole('button', { name: 'Preview restore' }).click()
    const confirm = page.getByRole('button', { name: 'Replace instance and restart' })
    page.once('dialog', dialog => dialog.dismiss())
    await confirm.click()
    expect(restored).toBe(false)
    page.once('dialog', dialog => dialog.accept())
    await confirm.click()
    await expect(page.getByText(filename + ' · restored')).toBeVisible()
})
