import { createApp } from 'vue'
import App from './App.vue'
import { router } from './router'
import { applyFavicon } from './lib/brand'
import { initializeTheme } from './lib/theme'
import { i18n } from './lib/i18n'

applyFavicon()
initializeTheme()

createApp(App)
    .use(i18n)
    .use(router)
    .mount('#app')
