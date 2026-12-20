/// <reference types="node" />
import { defineConfig } from '@playwright/test'
import baseConfig, { frontendServer } from './playwright.config'

export default defineConfig({
    ...baseConfig,
    fullyParallel: false,
    testMatch: '**/*.manual.ts',
    timeout: 60_000,
    workers: 1,
    webServer: {
        ...frontendServer,
        env: { MOSA_E2E_MOCK_API: process.env.MOSA_E2E_MOCK_API ?? '0' },
        reuseExistingServer: !process.env.CI,
    },
})
