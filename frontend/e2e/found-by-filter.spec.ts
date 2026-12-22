import { expect, test } from '@playwright/test'
import { mockGroupedVulnTask } from './helpers/grouped-task'

const group = (id: string, mosaFoundBy: string[]) => ({
    id,
    title: `${id} title`,
    description: `${id} description`,
    severity: 'HIGH',
    cvss: 7.5,
    tags: ['Core'],
    mosaFoundBy,
    list_metadata: {
        product_components: ['Gateway Module'],
        lifecycle: 'OPEN',
        is_pending: false,
        is_open: true,
        technical_state: 'NOT_SET',
        dependency_relationship: 'DIRECT',
        assessed_teams: [],
    },
    affected_versions: [{
        project_name: 'TestProject',
        project_version: '1.0',
        project_uuid: 'p1',
        components: [{
            component_name: 'core-lib',
            component_version: '1.0',
            component_uuid: `c-${id}`,
            finding_uuid: `f-${id}`,
            vulnerability_uuid: `v-${id}`,
            analysis_state: 'NOT_SET',
            tags: ['Core'],
        }],
    }],
})

test('the Found by filter keeps the cards found by the selected source', async ({ page }) => {
    await page.route('**/auth/me', route => route.fulfill({ json: { username: 'reviewer', role: 'REVIEWER' } }))
    await page.route('**/api/version', route => route.fulfill({ json: { version: '1.0.0', build: 'test' } }))
    await page.route('**/api/projects?name=TestProject', route => route.fulfill({
        json: [{ name: 'TestProject', uuid: 'p1', version: '1.0', classifier: 'APPLICATION' }],
    }))
    await page.route('**/api/tasks/group-vulns*', route => route.fulfill({ json: { task_id: 'task-found-by' } }))
    await mockGroupedVulnTask(page, {
        taskId: 'task-found-by',
        groups: [group('CVE-2026-0001', ['dependency-track']), group('CVE-2026-0002', ['feeds'])],
    })
    await page.route('**/api/settings/mapping', route => route.fulfill({ json: { 'core-lib': 'Core' } }))
    await page.route('**/api/settings/rescore-rules', route => route.fulfill({ json: { transitions: [] } }))
    await page.addInitScript(() => window.localStorage.setItem('mosa_last_seen_version', '1.0.0'))

    await page.goto('/project/TestProject?awaiting_review=false')
    const cards = page.locator('.vuln-card')
    await expect(cards).toHaveCount(2)

    const sidebar = page.getByTestId('stats-sidebar')
    await sidebar.getByText('More filters').click()
    const feeds = sidebar.getByTestId('filter-found-by').getByRole('button', { name: 'Vulnerability feeds' })
    await feeds.click()

    await expect(feeds).toHaveAttribute('aria-pressed', 'true')
    await expect(cards).toHaveCount(1)
    await expect(cards.first()).toContainText('CVE-2026-0002')
})
