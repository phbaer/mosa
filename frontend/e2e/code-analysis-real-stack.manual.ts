import { test, expect, type Page } from '@playwright/test'

const runAgainstRealStack = process.env.MOSA_E2E_REAL_STACK === 'true'

async function loginAsReviewer(page: Page) {
    await page.goto('/login')
    await page.getByRole('button', { name: 'Sign in with SSO' }).click()
    await page.waitForURL(url => url.pathname === '/auth/authorize', { timeout: 15000 })
    await page.getByRole('button', { name: /Continue as reviewer/ }).click()
    await page.waitForURL(/\/$/, { timeout: 15000 })
}

test.describe('Code Analysis UI Flow (Real Stack)', () => {
    test.skip(!runAgainstRealStack, 'Set MOSA_E2E_REAL_STACK=true and start the pm2 mock stack to run this spec.')

    test('shows queue operations, saved-result cache policy, and analyzer status', async ({ page }) => {
        await loginAsReviewer(page)

        await page.goto('/code-analysis')

        await expect(page.getByRole('heading', { name: 'Code Analysis' })).toBeVisible({ timeout: 20000 })
        await expect(page.getByRole('heading', { name: 'mosa Queue' })).toBeVisible()
        await expect(page.getByRole('heading', { name: 'Result Cache' })).toBeVisible()
        await expect(page.getByRole('heading', { name: 'Analyzer Configuration' })).toBeVisible()
        const cacheSummary = page.getByRole('heading', { name: 'Result Cache' }).locator('+ div')
        await expect(cacheSummary).toHaveText(/^(?:\d+ saved runs|not reported)$/)

        const status = await page.request.get('/api/code-analysis/status')
        expect(status.ok()).toBeTruthy()
        const payload = await status.json()
        expect(payload).toHaveProperty('queue')
        expect(payload).toHaveProperty('result_cache')
    })
})
