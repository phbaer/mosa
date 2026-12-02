import { ref } from 'vue'

const STORAGE_KEY = 'mosa_background_image'

const readPreference = () => {
    try {
        return localStorage.getItem(STORAGE_KEY) === 'true'
    } catch {
        return false
    }
}

export const backgroundImageEnabled = ref(readPreference())

export const setBackgroundImageEnabled = (enabled: boolean) => {
    backgroundImageEnabled.value = enabled
    document.documentElement.dataset.backgroundImage = enabled ? 'enabled' : 'disabled'
    try {
        if (enabled) localStorage.setItem(STORAGE_KEY, 'true')
        else localStorage.removeItem(STORAGE_KEY)
    } catch {
        // Keep the in-memory preference when browser storage is unavailable.
    }
}

document.documentElement.dataset.backgroundImage = backgroundImageEnabled.value ? 'enabled' : 'disabled'
