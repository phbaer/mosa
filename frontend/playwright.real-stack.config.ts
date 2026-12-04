import { randomBytes } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { defineConfig } from '@playwright/test'
import manual from './playwright.manual.config'

// Local runs use the developer's running stack. CI supplies a disposable
// instance and puts its locked Python environment on PATH via uv run.
const instance = process.env.MOSA_E2E_INSTANCE
const port = Number(process.env.MOSA_E2E_PORT || 18180)
const origin = (port: number) => `http://127.0.0.1:${port}`
const baseURL = origin(port)

function service(app: string, port: number, probe: string, env: Record<string, string> = {}) {
    return {
        command: `python -m uvicorn ${app} --host 127.0.0.1 --port ${port}`,
        cwd: instance,
        url: origin(port) + probe,
        env,
        reuseExistingServer: false,
        timeout: 60_000,
    }
}

export default defineConfig({
    ...manual,
    testMatch: '**/*-real-stack.manual.ts',
    ...(instance && {
        use: { ...manual.use, baseURL },
        webServer: [
            service('mock_dt:app --app-dir test_setup', port + 1, '/.well-known/openid-configuration'),
            service('mock_tmrescore:app --app-dir test_setup', port + 2, '/health'),
            service('mock_code_analysis:app --app-dir test_setup', port + 3, '/health'),
            service('mosa.boot:app', port, '/api/version', {
                PYTHONPATH: fileURLToPath(new URL('../', import.meta.url)),
                MOSA_CONTEXT_PATH: '/',
                MOSA_DEFAULT_PROJECT_FILTER: '',
                MOSA_FRONTEND_URL: baseURL,
                MOSA_DT_API_URL: origin(port + 1),
                MOSA_DT_API_KEY: 'mock_key',
                MOSA_OIDC_AUTHORITY: origin(port + 1),
                MOSA_OIDC_CLIENT_ID: 'mock_id',
                MOSA_OIDC_CLIENT_SECRET: 'mock_secret',
                MOSA_OIDC_REDIRECT_URI: baseURL + '/auth/callback',
                MOSA_TMRESCORE_URL: origin(port + 2),
                MOSA_CODE_ANALYSIS_URL: origin(port + 3),
                MOSA_SSVC_ENRICHMENT_ENABLED: 'false',
                MOSA_SESSION_SECRET_KEY: randomBytes(32).toString('hex'),
            }),
        ],
    }),
})
