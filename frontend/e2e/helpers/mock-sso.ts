import type { Page } from '@playwright/test'

export async function loginAsReviewer(page: Page) {
    await page.goto('/login')
    await page.getByRole('button', { name: 'Sign in with SSO' }).click()
    await page.getByRole('button', { name: /Continue as reviewer/ }).click()
    await page.waitForURL(url => url.pathname === '/')
}
