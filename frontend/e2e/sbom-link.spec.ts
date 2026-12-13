import { expect, test } from '@playwright/test'
import { mockTeamMappingApi } from './helpers/team-mapping'

test('a link from a finding opens the SBOM view searching for the component', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    await page.route('**/auth/me', route => route.fulfill({
        json: { username: 'operator', role: 'ANALYST', sysadmin: true },
    }))
    await page.route('**/api/projects?**', route => route.fulfill({
        json: [{ name: 'Shop', version: '2.0', uuid: 'v2' }],
    }))
    await page.route('**/api/project/v2/sbom-hierarchy', route => route.fulfill({
        json: {
            root: 'app',
            findings_available: true,
            nodes: [
                { ref: 'app', name: 'shop', version: '2.0', purl: '', depth: 0, tree_parent: null, parents: [], children: ['lodash'], findings: null },
                { ref: 'lodash', name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21', depth: 1, tree_parent: 'app', parents: ['app'], children: [], findings: null },
                { ref: 'other', name: 'other', version: '1', purl: '', depth: 1, tree_parent: 'app', parents: ['app'], children: [], findings: null },
            ],
        },
    }))
    await page.goto('/project/Shop/sbom?version=v2&q=lodash')
    await expect(page.getByTestId('sbom-search')).toHaveValue('lodash')
    await expect(page.getByTestId('sbom-row-lodash')).toBeVisible()
    await expect(page.getByTestId('sbom-row-other')).toHaveCount(0)
})

test('a link to a new component applies while the SBOM view is already open', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    await page.route('**/auth/me', route => route.fulfill({
        json: { username: 'operator', role: 'ANALYST', sysadmin: true },
    }))
    await page.route('**/api/projects?**', route => route.fulfill({
        json: [{ name: 'Shop', version: '2.0', uuid: 'v2' }],
    }))
    await page.route('**/api/project/v2/sbom-hierarchy', route => route.fulfill({
        json: {
            root: 'app',
            findings_available: true,
            nodes: [
                { ref: 'app', name: 'shop', version: '2.0', purl: '', depth: 0, tree_parent: null, parents: [], children: ['lodash', 'other'], findings: null },
                { ref: 'lodash', name: 'lodash', version: '4.17.21', purl: '', depth: 1, tree_parent: 'app', parents: ['app'], children: [], findings: null },
                { ref: 'other', name: 'other', version: '1', purl: '', depth: 1, tree_parent: 'app', parents: ['app'], children: [], findings: null },
            ],
        },
    }))
    await page.goto('/project/Shop/sbom?version=v2')
    await expect(page.getByTestId('sbom-row-other')).toBeVisible()
    await page.evaluate(() => {
        window.history.pushState({}, '', '/project/Shop/sbom?version=v2&q=lodash')
        window.dispatchEvent(new PopStateEvent('popstate'))
    })
    await expect(page.getByTestId('sbom-search')).toHaveValue('lodash')
    await expect(page.getByTestId('sbom-row-other')).toHaveCount(0)
})
