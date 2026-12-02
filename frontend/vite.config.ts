import { defineConfig, type ViteDevServer } from 'vite'
import vue from '@vitejs/plugin-vue'

const mockedBrowserTests = process.env.MOSA_E2E_MOCK_API === '1'

// Playwright supplies the API in the mocked suite. Unmatched requests should
// fail locally, including when a developer's backend is running on port 8000.
const rejectUnmockedApiRequests = ({ middlewares }: Pick<ViteDevServer, 'middlewares'>) => {
  for (const prefix of ['/api', '/auth', '/mcp']) {
    middlewares.use(prefix, (_request, response) => {
      response.writeHead(404, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ detail: 'No API mock for this request' }))
    })
  }
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [
    vue(),
    ...(mockedBrowserTests ? [{
      name: 'mosa-mocked-browser-api',
      configureServer: rejectUnmockedApiRequests,
      configurePreviewServer: rejectUnmockedApiRequests,
    }] : []),
  ],
  // Bundle URLs relative to the frontend mount. The runtime base element in
  // index.html anchors them at MOSA_CONTEXT_PATH, including on deep routes.
  base: './',
  server: {
    // The logo lives in data/ at the repository root (src/lib/brand.ts).
    fs: { allow: ['..'] },
    proxy: mockedBrowserTests ? undefined : {
      '/api': 'http://127.0.0.1:8000',
      '/auth': 'http://127.0.0.1:8000',
      '/mcp': 'http://127.0.0.1:8000',
    }
  },
  build: {
    // Bring down warnings or re-split if chunck sizes are intentionally large
    chunkSizeWarningLimit: 1500,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules')) {
            return 'vendor'
          }
        }
      }
    }
  }
})
