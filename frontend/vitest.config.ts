import { fileURLToPath } from 'node:url'
import { mergeConfig, defineConfig, configDefaults } from 'vitest/config'
import viteConfig from './vite.config.ts'

const librarySpecs = 'src/lib/**/*.spec.ts'
const exclude = [...configDefaults.exclude, 'e2e/**']

export default mergeConfig(
    viteConfig,
    defineConfig({
        test: {
            maxWorkers: 4,
            exclude,
            projects: [
                {
                    extends: true,
                    test: { name: 'lib', environment: 'node', include: [librarySpecs] }
                },
                {
                    extends: true,
                    test: {
                        name: 'ui',
                        environment: 'jsdom',
                        setupFiles: ['./src/setupTests.ts'],
                        exclude: [...exclude, librarySpecs]
                    }
                }
            ],
            root: fileURLToPath(new URL('./', import.meta.url)),
            coverage: {
                provider: 'v8',
                reportOnFailure: true,
                reporter: ['text', 'json', 'json-summary', 'html'],
                exclude: [
                    'node_modules/**',
                    'dist/**',
                    '**/*.d.ts',
                    '**/*.test.ts',
                    '**/*.spec.ts',
                    'src/types/**',
                    'src/router.ts',
                    'src/main.ts'
                ]
            }
        }
    })
)
