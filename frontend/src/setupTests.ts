// Vitest jsdom environment setup helpers.
// Stub window.scrollTo because jsdom does not implement it and tests may call it indirectly.
import { beforeEach } from 'vitest'
import { config } from '@vue/test-utils'
import { i18n, setLocale } from './lib/i18n'

config.global.plugins.push(i18n)

beforeEach(() => setLocale('en-GB'))

Object.defineProperty(window, 'scrollTo', {
    configurable: true,
    value: () => undefined,
})
