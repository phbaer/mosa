import { test, expect } from '@playwright/test'
import { loginAsReviewer } from './helpers/mock-sso'

test('reviewer can open a Dependency-Track project', async ({ page }) => {
    await loginAsReviewer(page)
    const project = page.locator('a[href*="/project/"]').first()
    await expect(project).toBeVisible()
    await project.click()
    await expect(page).toHaveURL(/\/project\//)
})
