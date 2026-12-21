import { test, expect, type Page } from '@playwright/test';
import { mockGroupedVulnTask } from './helpers/grouped-task';
import { routeMappingTeams } from './helpers/mapping-teams';

// Synthetic data only. The project's statistics view must scroll inside the page.
const json = (body: unknown) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });

const group = {
    id: 'CVE-2026-0001', title: 'Synthetic', description: 'Synthetic description.', severity: 'HIGH', cvss: 7.5,
    cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', tags: ['Team'], list_metadata: { lifecycle: 'OPEN' },
    affected_versions: [{ project_name: 'TestProject', project_version: '1.0.0', project_uuid: 'p1', components: [] }],
    epss: 0.4, epss_percentile: 0.97,
};

const cell = (groups = 0, kev_groups = 0) => ({ groups, kev_groups });
const bands = ['lt_0_01', '0_01_to_0_1', '0_1_to_0_5', 'ge_0_5', 'unscored'];
const rows = ['9_10', '8_9', '7_8', '6_7', '5_6', '4_5', '3_4', '2_3', '1_2', '0_1', 'no_score'];
const matrix = Object.fromEntries(rows.map(row => [row, Object.fromEntries(bands.map(band => [band, cell()]))]));

async function mockStatistics(page: Page) {
    await page.route('**/auth/me', route => route.fulfill(json({ username: 'rita', role: 'REVIEWER' })));
    await page.route('**/api/version', route => route.fulfill(json({ version: '1.0.0', build: 'test' })));
    await page.route('**/api/cache-status', route => route.fulfill(json({
        fully_cached: true, last_refreshed_at: new Date().toISOString(), projects: 1, active_projects: 1,
        cached_findings: 1, cached_boms: 1, cached_analyses: 0, pending_updates: 0,
    })));
    await page.route('**/api/projects?name=*', route => route.fulfill(json([
        { name: 'TestProject', uuid: 'p1', version: '1.0.0', classifier: 'APPLICATION' },
    ])));
    await page.route('**/api/settings/mapping', route => route.fulfill(json({ team: 'Team' })));
    await routeMappingTeams(page, { team: 'Team' });
    await page.route('**/api/settings/rescore-rules', route => route.fulfill(json({ transitions: [] })));
    await page.route('**/api/ssvc/models', route => route.fulfill(json({ models: [] })));
    await page.route('**/api/ssvc/exploitation**', route => route.fulfill(json({
        enabled: true, auto_fill: false, retry_after: 0, suggestion: null, sources: [],
    })));
    await page.route('**/api/known-users', route => route.fulfill(json(['rita'])));
    await page.route('**/api/metadata', route => route.fulfill(json({ authors: [], urls: {} })));
    await page.route('**/api/events/interest', route => route.fulfill({ status: 204, body: '' }));
    await page.route('**/api/sync/status', route => route.fulfill(json({ scheduler_state: {
        source: { name: 'Dependency-Track', can_request_analysis: true },
        progress: { pass: null, running: [], queued: 0, requested: 0, ranges: null },
    } })));
    await page.route('**/api/tasks/group-vulns*', route => route.fulfill(json({ task_id: 'task-stats' })));
    await mockGroupedVulnTask(page, { taskId: 'task-stats', groups: [group] });
    await page.route('**/api/tasks/task-stats/groups/*', route => route.fulfill(json(group)));
    await page.route('**/api/tasks/task-stats/statistics', route => route.fulfill(json({
        severity_counts: { HIGH: 40 }, state_counts: { NOT_SET: 40 }, total_unique: 40, total_findings: 40,
        affected_projects_count: 1, version_counts: { '1.0.0': 40 },
        exploitation: {
            groups: 40,
            kev: { listed_groups: 2, listed_findings: 5, listed_with_epss_0_1_plus: 1, status: 'ok', checked_at: null },
            epss: {
                scored_groups: 30, high_groups: 3, bands: { lt_0_01: 10, '0_01_to_0_1': 10, '0_1_to_0_5': 5, ge_0_5: 5, unscored: 10 },
                status: 'ok', model_version: 'v2026.06.15', score_date: '2026-12-19T12:00:20Z', checked_at: null,
            },
            prediction: { bands: Object.fromEntries(bands.map(band => [band, cell()])), matrix },
        },
    })));
}

test.describe('statistics view scrolls', () => {
    test('the project statistics page can be scrolled to its end', async ({ page }) => {
        await mockStatistics(page);
        await page.goto('/project/TestProject?awaiting_review=false');
        await page.getByTestId('app-menu-toggle').click();
        await page.getByTestId('menu-project-statistics').click();
        const exploit = page.getByTestId('exploit-prediction');
        await expect(exploit).toBeAttached();
        await exploit.scrollIntoViewIfNeeded();
        await expect(exploit).toBeInViewport();
        const scrolled = await page.evaluate(() => {
            const el = document.querySelector('[data-testid="exploit-prediction"]')!;
            let node: HTMLElement | null = el.parentElement;
            while (node && !(node.scrollHeight > node.clientHeight + 4 && getComputedStyle(node).overflowY.match(/auto|scroll/))) node = node.parentElement;
            return node ? node.scrollTop : -1;
        });
        expect(scrolled).toBeGreaterThan(0);
    });
});
