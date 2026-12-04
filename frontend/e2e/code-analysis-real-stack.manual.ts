import { test, expect } from '@playwright/test'
import { loginAsReviewer } from './helpers/mock-sso'

const runAgainstRealStack = process.env.MOSA_E2E_REAL_STACK === 'true'

test.describe('Code Analysis UI Flow (Real Stack)', () => {
    test.skip(!runAgainstRealStack, 'Set MOSA_E2E_REAL_STACK=true and start the pm2 mock stack to run this spec.')

    test('shows queue operations, saved-result cache policy, and analyzer status', async ({ page }) => {
        await loginAsReviewer(page)

        const statusResponse = page.waitForResponse(response =>
            new URL(response.url()).pathname === '/api/code-analysis/status')
        await page.goto('/code-analysis')
        const status = await statusResponse
        expect(status.ok()).toBeTruthy()
        const payload = await status.json()
        expect(payload).toHaveProperty('queue')
        expect(payload.result_cache.record_count).toEqual(expect.any(Number))
        await expect(page.getByRole('heading', { name: 'mosa Queue' })).toBeVisible()
        await expect(page.getByRole('heading', { name: 'Analyser Configuration' })).toBeVisible()
        const cacheSummary = page.getByRole('heading', { name: 'Result Cache' }).locator('+ div')
        await expect(cacheSummary).toHaveText(`${payload.result_cache.record_count} saved runs`)
    })
})
