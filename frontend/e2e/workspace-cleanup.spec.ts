import { expect, test } from '@playwright/test'
import { mockTeamMappingApi } from './helpers/team-mapping'

test('sysadmin previews a workspace file and confirms removal', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    await page.route('**/auth/me', route => route.fulfill({
        json: { username: 'operator', role: 'ANALYST', sysadmin: true },
    }))
    const file = { id: 'old-notes.txt', path: 'data/old-notes.txt', bytes: 42, revision: 'v1' }
    let removed = false
    await page.route('**/api/settings/workspace-cleanup', route => route.fulfill({ json: { files: removed ? [] : [file] } }))
    await page.route('**/api/settings/workspace-cleanup/old-notes.txt?revision=v1', route => {
        expect(route.request().method()).toBe('DELETE')
        removed = true
        return route.fulfill({ status: 204 })
    })
    await page.goto('/settings')
    await page.getByRole('tab', { name: 'Workspace cleanup' }).click()
    await expect(page.getByText(file.path, { exact: true })).toBeVisible()
    const remove = page.getByRole('button', { name: 'Remove ' + file.path })
    page.once('dialog', dialog => dialog.dismiss())
    await remove.click()
    expect(removed).toBe(false)
    page.once('dialog', dialog => dialog.accept())
    await remove.click()
    await expect(page.getByText('Removed ' + file.path + '.')).toBeVisible()
    await expect(page.getByText(/No unused files in the workspace data directory/)).toBeVisible()
})
