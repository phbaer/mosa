import { ref } from 'vue'

export type MosaTheme = 'dark' | 'light'
export type MosaThemePreference = MosaTheme | 'system'

const STORAGE_KEY = 'mosa_theme'
const isThemePreference = (value: string | null): value is MosaThemePreference =>
    value === 'dark' || value === 'light' || value === 'system'

const readThemePreference = (): MosaThemePreference => {
    try {
        const stored = localStorage.getItem(STORAGE_KEY)
        return isThemePreference(stored) ? stored : 'system'
    } catch {
        return 'system'
    }
}

const systemTheme = (): MosaTheme =>
    typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: light)').matches
        ? 'light'
        : 'dark'

export const themePreference = ref<MosaThemePreference>(readThemePreference())
export const currentTheme = ref<MosaTheme>(themePreference.value === 'system' ? systemTheme() : themePreference.value)

export const applyTheme = (preference: MosaThemePreference, persist = true) => {
    themePreference.value = preference
    currentTheme.value = preference === 'system' ? systemTheme() : preference
    document.documentElement.dataset.theme = currentTheme.value
    if (persist) {
        try {
            localStorage.setItem(STORAGE_KEY, preference)
        } catch {
            // The in-memory theme still works when browser storage is disabled.
        }
    }
}

export const toggleTheme = () =>
    applyTheme(currentTheme.value === 'dark' ? 'light' : 'dark')

export const setThemePreference = (preference: MosaThemePreference) => applyTheme(preference)

export const initializeTheme = () => applyTheme(themePreference.value, false)

if (typeof matchMedia === 'function') {
    matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
        if (themePreference.value === 'system') applyTheme('system', false)
    })
}
