/// <reference types="node" />
import { defineConfig, devices } from '@playwright/test';

// Another project may already use the default port; set MOSA_E2E_PORT then.
const port = Number(process.env.MOSA_E2E_PORT || 5173);
const baseURL = `http://localhost:${port}`;

// CI serves a production build to keep the server's memory use bounded.
// MOSA_E2E_PREBUILT=1 serves the existing dist/ without building it again.
const preview = `npm run preview -- --port ${port} --strictPort`;
const serverCommand = () => {
    if (process.env.MOSA_E2E_PREBUILT === '1') return preview;
    return process.env.CI ? `npm run build && ${preview}` : `npm run dev -- --port ${port} --strictPort`;
};

export const frontendServer = {
    command: serverCommand(),
    url: baseURL,
    timeout: 180000,
};

const configuredWorkers = Number(process.env.PLAYWRIGHT_WORKERS);
const workers = Number.isInteger(configuredWorkers) && configuredWorkers > 0
    ? configuredWorkers
    : process.env.CI ? 1 : 3;

export default defineConfig({
    testDir: './e2e',
    fullyParallel: true,
    forbidOnly: !!process.env.CI,
    retries: process.env.CI ? 2 : 0,
    workers,
    // Browser startup and UI updates can be delayed on shared CI runners.
    timeout: process.env.CI ? 90_000 : 30_000,
    expect: { timeout: process.env.CI ? 15_000 : 5_000 },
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
            // WebKit needs a dedicated worker on the constrained CI runner.
            workers: process.env.CI ? 1 : undefined,
        },
    ],
    webServer: {
        ...frontendServer,
        env: { MOSA_E2E_MOCK_API: '1' },
    },
});
