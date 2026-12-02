import { test, expect } from '@playwright/test';

for (const appearance of [
    { saved: 'dark', system: 'light', expected: 'dark' },
    { saved: 'light', system: 'dark', expected: 'light' },
    { saved: 'system', system: 'dark', expected: 'dark' },
    { saved: 'system', system: 'light', expected: 'light' },
] as const) {
    test(`shares the startup and sign-in canvas: ${appearance.saved}, system ${appearance.system}`, async ({ page }, testInfo) => {
        await page.emulateMedia({ colorScheme: appearance.system });
        await page.addInitScript(saved => {
            localStorage.setItem('mosa_theme', saved);
            localStorage.setItem('mosa_last_seen_version', '1.0.0');
        }, appearance.saved);
        await page.route('**/api/**', route => route.fulfill({ json: {} }));
        await page.route('**/auth/me', route => route.fulfill({ status: 401, json: {} }));
        await page.route('**/api/version', route => route.fulfill({ json: { version: '1.0.0', build: 'test' } }));
        await page.route('**/api/metadata', route => route.fulfill({ json: { authors: [], urls: {} } }));

        // Hold the real application module, covering the pre-Vue loader even
        // when the app normally boots too quickly to inspect. Works in dev
        // and against the production bundle used by CI.
        let release!: () => void;
        const held = new Promise<void>(resolve => { release = resolve; });
        await page.route(url => url.pathname.endsWith('/src/main.ts') || /\/assets\/index-[^/]+\.js$/.test(url.pathname), async route => {
            await held;
            await route.continue();
        });
        let startupCanvas = '';
        try {
            await page.goto('/login', { waitUntil: 'commit' });
            await expect(page.getByRole('heading', { name: 'mosa is starting', exact: true })).toBeVisible();
            await expect(page.locator('html')).toHaveAttribute('data-theme', appearance.expected);
            await expect(page.locator('#app')).toHaveCSS('background-image', /radial-gradient/);
            startupCanvas = await page.locator('#app').evaluate(el => getComputedStyle(el).backgroundImage);
            expect(startupCanvas).toContain('radial-gradient');
            expect(startupCanvas).toContain('linear-gradient');
            await expect(page.locator('.mosa-initial-loader')).toHaveCSS('background-color', 'rgba(0, 0, 0, 0)');
            await expect(page.locator('.mosa-initial-loader')).toHaveCSS('background-image', 'none');
        } finally {
            release();
        }

        const login = page.getByTestId('login-card');
        await expect(login).toBeVisible();
        await expect(page.locator('html')).toHaveAttribute('data-theme', appearance.expected);
        await expect(page.locator('#app')).toHaveCSS('background-image', startupCanvas);
        await expect(login.locator('..')).toHaveCSS('background-color', 'rgba(0, 0, 0, 0)');
        await page.screenshot({ path: testInfo.outputPath('sign-in.png') });
    });
}
