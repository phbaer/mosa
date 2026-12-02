/// <reference types="node" />
import { defineConfig, devices } from '@playwright/test';

// Another project may already use the default port; set MOSA_E2E_PORT then.
const port = Number(process.env.MOSA_E2E_PORT || 5173);
const baseURL = `http://localhost:${port}`;

// CI serves a production build to keep the server's memory use bounded.
export const frontendServer = {
    command: process.env.CI
        ? `npm run build && npm run preview -- --port ${port} --strictPort`
        : `npm run dev -- --port ${port} --strictPort`,
    url: baseURL,
    timeout: 180000,
};

const configuredWorkers = Number(process.env.PLAYWRIGHT_WORKERS);
const workers = Number.isInteger(configuredWorkers) && configuredWorkers > 0
    ? configuredWorkers
    : process.env.CI ? 2 : 3;

export default defineConfig({
    testDir: './e2e',
    fullyParallel: true,
    forbidOnly: !!process.env.CI,
    retries: process.env.CI ? 2 : 0,
    workers,
    reporter: 'html',
    use: {
        baseURL,
        trace: 'on-first-retry',
        screenshot: 'only-on-failure',
    },
    projects: [
        {
            name: 'chromium',
            use: { ...devices['Desktop Chrome'] },
        },
        {
            name: 'firefox',
            use: { ...devices['Desktop Firefox'] },
        },
        {
            name: 'webkit',
            use: { ...devices['Desktop Safari'] },
            // WebKit is the most timing-sensitive engine on the single-CPU CI
            // runner. Keep it to one active test while other projects can use
            // the remaining global worker slot.
            workers: process.env.CI ? 1 : undefined,
            // On runners with one CPU, WebKit can exhaust 30 seconds across
            // a full interaction sequence even when each control is ready.
            timeout: process.env.CI ? 90000 : undefined,
        },
    ],
    webServer: {
        ...frontendServer,
        env: { MOSA_E2E_MOCK_API: '1' },
    },
});
