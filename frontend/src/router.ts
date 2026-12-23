import { createRouter, createWebHistory } from 'vue-router'

import { getUserInfo } from './lib/api'
import { getRuntimeConfig } from './lib/env'

const routes = [
    { path: '/login', component: () => import('./pages/Login.vue') },
    // Signed in, but without access to mosa (ADR 0042).
    { path: '/pending', component: () => import('./pages/AccessPending.vue') },
    { path: '/', component: () => import('./pages/Dashboard.vue') },
    // Open to every user for their own access tokens; the page keeps the
    // workspace configuration tabs restricted to system administrators.
    { path: '/profile', component: () => import('./pages/Profile.vue') },
    { path: '/settings', component: () => import('./pages/Settings.vue') },
    { path: '/project/:name', component: () => import('./pages/ProjectView.vue') },
    { path: '/project/:name/sbom', component: () => import('./pages/ProjectSbom.vue') },
    // Direct projects are project cards on the dashboard; the old list page is gone.
    { path: '/direct-projects', redirect: '/' },
    { path: '/direct-projects/:name', component: () => import('./pages/DirectProjectView.vue') },
    { path: '/statistics', component: () => import('./pages/Statistics.vue') },
    // A short link or saved view (ADR 0015): opens the project with its filters.
    { path: '/v/:code', component: () => import('./pages/ShortLink.vue') },
]

export const router = createRouter({
    history: createWebHistory(getRuntimeConfig('MOSA_CONTEXT_PATH', '/')),
    routes,
})

let sessionChecked = false;
let userRole: string | undefined = undefined;
let hasAccess = true;

const isAuthFailure = (error: any) => {
    const status = error?.response?.status;
    return status === 401;
};

router.beforeEach(async (to, _from) => {
    // If going to login, allow it
    if (to.path === '/login' || to.path === '/pending') {
        return;
    }

    if (!sessionChecked) {
        try {
            const user = await getUserInfo();
            userRole = user.role;
            hasAccess = !user.access || user.access === 'granted';
            sessionChecked = true;
        } catch (error) {
            if (isAuthFailure(error)) {
                sessionChecked = true;
                return '/login';
            }
            console.warn('mosa backend is not ready for session validation yet.', error);
            return;
        }
    }

    if (!hasAccess) {
        return '/pending';
    }

    // Role check for routes with meta.role
    if (to.meta.role && to.meta.role !== userRole) {
        return '/';
    }
});
