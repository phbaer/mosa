import { test, expect, type Page } from '@playwright/test';
import { mockGroupedVulnTask } from './helpers/grouped-task';
import { routeMappingTeams } from './helpers/mapping-teams';

// Synthetic data only. Cards differ in EPSS, dates and version counts; the EPSS
// column must still start at the same x on every card, so the scores line up.
const json = (body: unknown) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });

const component = (index: number, publishedMs?: number) => ({
    project_name: 'TestProject', project_version: '1.0.0', project_uuid: `p${index}`,
    component_name: 'lib', component_version: '1.0.0', component_uuid: `c-${index}`,
    finding_uuid: `f-${index}`, vulnerability_uuid: `v-${index}`,
    analysis_state: 'NOT_SET', analysis_details: '', tags: ['Team'],
    ...(publishedMs === undefined ? {} : { published_ms: publishedMs }),
});

const group = (id: string, extra: { epss: number | null; epss_percentile: number | null; published_ms?: number }, versions: number) => ({
    id,
    title: `Synthetic ${id}`,
    description: 'Synthetic description.',
    severity: 'HIGH',
    cvss: 7.5,
    cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    tags: ['Team'],
    list_metadata: { lifecycle: 'OPEN' },
    affected_versions: Array.from({ length: versions }, (_, index) => ({
        project_name: 'TestProject', project_version: `1.${index}.0`, project_uuid: `p${index}`,
        components: [component(index, extra.published_ms)],
    })),
    epss: extra.epss,
    epss_percentile: extra.epss_percentile,
});

const groups = [
    group('CVE-2026-0001', { epss: 0.94, epss_percentile: 0.995, published_ms: Date.parse('2026-01-02T00:00:00Z') }, 1),
    group('CVE-2026-0002', { epss: 0.02, epss_percentile: 0.8, published_ms: Date.parse('2025-06-01T00:00:00Z') }, 4),
    group('CVE-2026-0003', { epss: null, epss_percentile: null }, 2),
];

async function mockList(page: Page) {
    await page.route('**/auth/me', route => route.fulfill(json({ username: 'rita', role: 'REVIEWER' })));
    await page.route('**/api/version', route => route.fulfill(json({ version: '1.0.0', build: 'test' })));
    await page.route('**/api/cache-status', route => route.fulfill(json({
        fully_cached: true, last_refreshed_at: new Date().toISOString(), projects: 1, active_projects: 1,
        cached_findings: 3, cached_boms: 1, cached_analyses: 0, pending_updates: 0,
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
    await page.route('**/api/tasks/group-vulns*', route => route.fulfill(json({ task_id: 'task-epss' })));
    await mockGroupedVulnTask(page, { taskId: 'task-epss', groups });
    await page.route('**/api/tasks/task-epss/groups/*', route => route.fulfill(json(groups[0])));
}

test.describe('EPSS column in the card footer', () => {
    test('the EPSS column starts at the same x on every card', async ({ page }) => {
        await mockList(page);
        await page.goto('/project/TestProject?awaiting_review=false');
        const slots = page.getByTestId('epss-slot');
        await expect(slots).toHaveCount(groups.length);
        const lefts: number[] = [];
        for (let index = 0; index < groups.length; index += 1) {
            const box = await slots.nth(index).boundingBox();
            expect(box, `card ${index} has an EPSS slot`).not.toBeNull();
            lefts.push(box!.x);
        }
        expect(Math.max(...lefts) - Math.min(...lefts)).toBeLessThanOrEqual(1);
        // Published and discovered, then findings and versions: one column each, the same x on every card.
        const stacks: number[][] = [];
        for (let index = 0; index < groups.length; index += 1) {
            const card = page.locator('.vuln-header').nth(index);
            const dates = await card.locator('.vuln-header-finding-context').boundingBox();
            const totals = await card.locator('.vuln-header-finding-totals').boundingBox();
            expect(dates && totals, `card ${index} has a dates row and totals`).toBeTruthy();
            expect(totals!.x).toBeGreaterThan(dates!.x);
            expect(Math.abs(dates!.y - totals!.y)).toBeLessThanOrEqual(1);
            stacks.push([dates!.x, totals!.x]);
        }
        for (const column of [0, 1]) {
            const xs = stacks.map(pair => pair[column]);
            expect(Math.max(...xs) - Math.min(...xs)).toBeLessThanOrEqual(1);
        }
        await expect(slots.nth(2)).toHaveText('EPSS —');
        await expect(slots.nth(0).getByTestId('epss-badge')).toContainText('top 0.5%');
    });
});
