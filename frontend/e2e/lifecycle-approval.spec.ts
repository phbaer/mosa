import { test, expect, type Page } from '@playwright/test';
import ssvcModel from '../../mosa/resources/ssvc/deployer-1.0.0.json' with { type: 'json' };
import { mockGroupedVulnTask } from './helpers/grouped-task';
import { routeMappingTeams } from './helpers/mapping-teams';

// The lifecycle decision table, rule R5 (ADR 0014): a General decision
// pending review covers the teams without an assessment of their own, so the
// vulnerability is Ready for approval, not Incomplete. The shape of 35
// production vulnerabilities (2026-11-25), anonymised: a General decision in
// triage, an empty Core block, a K-Core assessment, pending review.
const MAPPING = { '*': 'Unknown', 'core-lib': 'Core', 'k-core-lib': 'K-Core' };
const GENERAL = '--- [Team: General] [State: IN_TRIAGE] [Assessed By: alice] [Date: 1794394829173] [Justification: NOT_SET] ---\nUnder investigation.';
const CORE_EMPTY = '--- [Team: Core] [State: NOT_SET] [Assessed By: alice] [Date: 1794823339887] [Justification: NOT_SET] ---';
const K_CORE = '--- [Team: K-Core] [State: NOT_AFFECTED] [Assessed By: alice] [Date: 1794822866568] [Justification: CODE_NOT_REACHABLE] ---\nNot reachable.';
const PENDING_TEXT = `${GENERAL}\n\n${CORE_EMPTY}\n\n${K_CORE}\n\n[Status: Pending Review]`;

const finding = (index: number, overrides: Record<string, unknown> = {}) => ({
    project_uuid: `p${index}`,
    project_version: `${index}.0`,
    component_name: 'node-lib',
    component_version: '1.0.0',
    component_uuid: `c-${index}`,
    finding_uuid: `f-${index}`,
    vulnerability_uuid: 'v-1',
    analysis_state: 'IN_TRIAGE',
    analysis_details: PENDING_TEXT,
    mosa_revision: 0,
    tags: ['Core', 'K-Core'],
    ...overrides,
});

const groupOf = (lifecycle: string, components: Array<Record<string, unknown>>) => ({
    id: 'CVE-2026-111497',
    title: 'node-lib prototype pollution',
    description: 'A crafted object pollutes the prototype.',
    severity: 'HIGH',
    cvss: 7.5,
    cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    tags: ['Core', 'K-Core'],
    list_metadata: {
        lifecycle,
        is_pending: true,
        covers_all_teams: true,
        is_approval_ready: lifecycle === 'NEEDS_APPROVAL',
        is_open: true,
        is_assessed: false,
        technical_state: 'IN_TRIAGE',
        assessed_teams: ['K-Core'],
        inconsistency_reasons: [],
    },
    affected_versions: components.map(component => ({
        project_name: 'TestProject',
        project_version: component.project_version,
        project_uuid: component.project_uuid,
        components: [component],
    })),
});

const pendingGlobal = groupOf('NEEDS_APPROVAL', [finding(1), finding(2)]);
// The same with a finding of another version that has no state: Incomplete.
const pendingGlobalMissingFinding = groupOf('INCOMPLETE', [
    finding(1), finding(2, { analysis_state: 'NOT_SET', analysis_details: '' }),
]);

const findingsOf = (group: typeof pendingGlobal) => new Map(
    group.affected_versions.flatMap(version => version.components.map(entry => [entry.finding_uuid, entry] as const)),
);

async function mockShell(page: Page, group: typeof pendingGlobal, otherGroups: typeof pendingGlobal[] = []) {
    const json = (body: unknown) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });

    await page.route('**/auth/me', route => route.fulfill(json({ username: 'rita', role: 'REVIEWER' })));
    await page.route('**/api/version', route => route.fulfill(json({ version: '1.0.0', build: 'test' })));
    await page.route('**/api/cache-status', route => route.fulfill(json({
        fully_cached: true, last_refreshed_at: new Date().toISOString(), projects: 1, active_projects: 1,
        cached_findings: 3, cached_boms: 2, cached_analyses: 0, pending_updates: 0,
    })));
    await page.route('**/api/projects?name=*', route => route.fulfill(json([
        { name: 'TestProject', uuid: 'p1', version: '1.0', classifier: 'APPLICATION' },
        { name: 'TestProject', uuid: 'p2', version: '2.0', classifier: 'APPLICATION' },
    ])));
    await routeMappingTeams(page, MAPPING);
    await page.route('**/api/settings/mapping', route => route.fulfill(json(MAPPING)));
    await page.route('**/api/settings/rescore-rules', route => route.fulfill(json({ transitions: [] })));
    await page.route('**/api/ssvc/models', route => route.fulfill(json({ models: [ssvcModel] })));
    await page.route('**/api/ssvc/exploitation**', route => route.fulfill(json({
        enabled: true, auto_fill: false, retry_after: 0, suggestion: null, sources: [],
    })));
    await page.route('**/api/known-users', route => route.fulfill(json(['rita'])));
    await page.route('**/api/metadata', route => route.fulfill(json({ authors: [], urls: {} })));
    await page.route('**/api/gone-findings?*', route => route.fulfill(json({ name: 'TestProject', versions: [] })));
    await page.route('**/api/project/*/earlier-assessments?*', route => {
        route.fulfill(json({ earlier: [] }));
    });
    // The leader tab reports the products the tabs show (ADR 0004 step 4a).
    // The Sync menu reads what the background sync does now.
    await page.route('**/api/sync/status', route => route.fulfill(json({ scheduler_state: {
        source: { name: 'Dependency-Track', can_request_analysis: true },
        progress: { pass: null, running: [], queued: 0, requested: 0, ranges: null },
    } })));
    await page.route('**/api/events/interest', route => route.fulfill({ status: 204, body: '' }));
    await page.route('**/api/projects/*/vulnerabilities/*/code-evidence**', route => route.fulfill(json({ items: [], withdrawn_count: 0 })));

    await page.route('**/api/tasks/group-vulns*', route => route.fulfill(json({ task_id: 'task-ws' })));
    await mockGroupedVulnTask(page, { taskId: 'task-ws', groups: [group, ...otherGroups] });
    // The inspector loads the full group; registered last, so it wins.
    await page.route('**/api/tasks/task-ws/groups/*', route => route.fulfill(json(group)));

    await page.route('**/api/assessments/details', async (route) => {
        const body = route.request().postDataJSON();
        await route.fulfill(json((body.instances || []).map((instance: any) => {
            const finding = findingsOf(group).get(instance.finding_uuid);
            return {
                finding_uuid: instance.finding_uuid,
                project_uuid: instance.project_uuid,
                component_uuid: instance.component_uuid,
                vulnerability_uuid: instance.vulnerability_uuid,
                reopening: (group as typeof group & { reopening?: unknown[] }).reopening || [],
                analysis: {
                    state: finding?.analysis_state || 'NOT_SET',
                    analysisState: finding?.analysis_state || 'NOT_SET',
                    isSuppressed: false,
                    analysisDetails: finding?.analysis_details || '',
                    analysisComments: [],
                    mosaRevision: finding?.mosa_revision ?? 0,
                },
            };
        })));
    });

    await page.addInitScript(() => {
        window.localStorage.setItem('mosa_last_seen_version', '1.0.0');
    });
}

const collectConsoleErrors = (page: Page) => {
    const errors: string[] = [];
    page.on('console', message => {
        if (message.type() === 'error') errors.push(message.text());
    });
    page.on('pageerror', error => errors.push(error.message));
    // Name the request behind a "Failed to load resource" message.
    page.on('response', response => {
        if (response.status() >= 400) errors.push(`${response.status()} ${response.url()}`);
    });
    return errors;
};

async function openAssessment(page: Page, group: typeof pendingGlobal, tab = 'Assessment', path = '/project/TestProject?awaiting_review=false') {
    await page.goto(`${path}&vuln=${encodeURIComponent(group.id)}`, { waitUntil: 'domcontentloaded' });
    const inspector = page.getByTestId('vuln-detail-inspector');
    await inspector.getByRole('tab', { name: tab }).click();
    return inspector;
}

test.describe('Lifecycle: a pending Global decision and approval', () => {
    for (const [role, width] of [['ANALYST', 1440], ['REVIEWER', 1440], ['REVIEWER', 1920]] as const) {
        test(`detail tabs align beside ${role} actions at ${width}px`, async ({ page }) => {
            await page.setViewportSize({ width, height: 1000 });
            await mockShell(page, pendingGlobal);
            await page.route('**/auth/me', route => route.fulfill({ json: { username: 'rita', role } }));
            const path = '/project/TestProject?awaiting_review=false' + (role === 'ANALYST' ? '&teams=Core' : '');
            const inspector = await openAssessment(page, pendingGlobal, 'Assessment', path);
            const tabs = inspector.getByRole('tablist', { name: 'Vulnerability detail sections' });
            await inspector.getByRole('tab', { name: /Assessment/ }).click();
            if (role === 'REVIEWER') {
                await inspector.getByTestId('assessment-approve-button').click();
                await expect(inspector.getByTestId('approval-confirmation')).toBeVisible();
            }
            const bounds = await tabs.getByRole('tab').evaluateAll(elements => elements.map(el => {
                const { top, bottom } = el.getBoundingClientRect();
                return { top, bottom };
            }));
            expect(bounds).toHaveLength(4);
            for (const tab of bounds) {
                expect(tab.top).toBeCloseTo(bounds[0].top, 0);
                expect(tab.bottom).toBeCloseTo(bounds[0].bottom, 0);
            }
            const button = (await inspector.getByTestId('assessment-submit-button').boundingBox())!;
            expect(button.y + button.height / 2).toBeCloseTo((bounds[0].top + bounds[0].bottom) / 2, -1);
            const actions = inspector.getByTestId('assessment-actions');
            const more = actions.getByRole('button', { name: 'More actions' });
            const menuButton = (await more.boundingBox())!;
            for (const action of await actions.getByRole('button').all()) {
                const box = (await action.boundingBox())!;
                expect(box.height).toBe(menuButton.height);
                expect(box.x + box.width).toBeLessThanOrEqual(menuButton.x + menuButton.width + 1);
            }
            await more.click();
            await expect(actions.getByRole('menu')).toBeVisible();
        });
    }

    for (const width of [430, 1440, 1600]) {
        test(`inline approval requires a fresh confirmation and keeps its position at ${width}px`, async ({ page }) => {
            await page.setViewportSize({ width, height: 1000 });
            const group = structuredClone(pendingGlobal);
            await mockShell(page, group);
            const saves: any[] = [];
            await page.route('**/api/assessment', async route => {
                saves.push(route.request().postDataJSON());
                await route.fulfill({ json: [...findingsOf(group)].map(([uuid, finding]) => ({
                    status: 'success', uuid, new_state: finding.analysis_state,
                    new_details: finding.analysis_details.replace('[Status: Pending Review]', ''), revision: 1,
                })) });
            });
            const inspector = await openAssessment(page, group);
            const approve = inspector.getByTestId('assessment-approve-button');
            const before = await approve.boundingBox();
            const worst = inspector.getByTestId('assessment-actions').getByTestId('use-effective-assessment-summary');
            expect((await worst.boundingBox())!.height).toBeGreaterThanOrEqual(32);
            await approve.dblclick({ delay: 30 });
            await expect(approve).toHaveText('Confirm approval');
            await expect(inspector.getByTestId('approval-confirmation')).toContainText('All teams');
            await expect(approve).toBeEnabled();
            expect(saves).toEqual([]);
            const after = await approve.boundingBox();
            expect(Math.abs(after!.x - before!.x)).toBeLessThan(2);
            expect(Math.abs(after!.y - before!.y)).toBeLessThan(2);
            expect(after!.width).toBeCloseTo(before!.width, 0);
            await page.keyboard.press('Escape');
            await expect(inspector.getByTestId('approval-confirmation')).toHaveCount(0);
            await expect(inspector).toBeVisible();
            await approve.focus();
            await page.keyboard.down('Enter');
            await expect(approve).toHaveText('Confirm approval');
            await expect(approve).toBeEnabled();
            await page.keyboard.down('Enter'); // A repeated, held key cannot approve.
            expect(saves).toEqual([]);
            await page.keyboard.up('Enter');
            await approve.focus();
            await page.keyboard.press('Enter');
            await expect.poll(() => saves.length).toBe(1);
            expect(saves[0].approve).toBe(true);
            expect(saves[0].force).toBe(false);
            expect(Object.keys(saves[0].original_analysis).length).toBeGreaterThan(0);
        });
    }

    test('a concurrent assessment change rejects approval without offering a forced retry', async ({ page }) => {
        await mockShell(page, pendingGlobal);
        const saves: any[] = [];
        await page.route('**/api/assessment', async route => {
            saves.push(route.request().postDataJSON());
            await route.fulfill({ status: 409, json: { detail: 'Assessment revision changed' } });
        });
        const inspector = await openAssessment(page, pendingGlobal);
        const approve = inspector.getByTestId('assessment-approve-button');
        await approve.click();
        await expect(approve).toHaveText('Confirm approval');
        await expect(approve).toBeEnabled();
        await approve.click();
        await expect(page.getByText('Approval changed', { exact: true })).toBeVisible();
        await expect(page.getByText(/Reload the details and review the Global decision/)).toBeVisible();
        expect(saves).toHaveLength(1);
        expect(saves[0].force).toBe(false);
        await expect(page.getByTestId('approval-confirmation')).toHaveCount(0);
        await expect(page.getByRole('button', { name: /overwrite|force/i })).toHaveCount(0);
    });

    test('editing the draft or switching teams cancels approval confirmation', async ({ page }) => {
        await page.setViewportSize({ width: 1440, height: 1000 });
        await mockShell(page, pendingGlobal);
        const inspector = await openAssessment(page, pendingGlobal);
        const approve = inspector.getByTestId('assessment-approve-button');
        await approve.click();
        await expect(inspector.getByTestId('approval-confirmation')).toBeVisible();
        await inspector.locator('#analysis-details-textarea').fill('Reviewed rationale changed.');
        await expect(inspector.getByTestId('approval-confirmation')).toHaveCount(0);
        await approve.click();
        await expect(inspector.getByTestId('approval-confirmation')).toBeVisible();
        await inspector.getByTestId('review-team-tab').filter({ hasText: 'K-Core' }).click();
        await expect(inspector.getByTestId('approval-confirmation')).toHaveCount(0);
    });

    test('team assessment shows only that team’s component versions even outside the outer team filter', async ({ page }) => {
        await page.setViewportSize({ width: 1440, height: 900 });
        const group = groupOf('INCOMPLETE', [
            finding(1, { tags: ['Core'], component_version: '1.2.0' }),
            finding(2, { tags: ['K-Core'], component_version: '1.7.0' }),
            finding(3, { tags: ['Core'], component_version: '2.0.0' }),
        ]);
        await mockShell(page, group);
        const inspector = await openAssessment(page, group, 'Assessment', '/project/TestProject?awaiting_review=false&teams=Core');
        await inspector.getByRole('button', { name: 'Core', exact: true }).click();
        await expect(inspector.getByTestId('reported-finding-scope').locator('dt')).toHaveCount(2);
        await inspector.getByTestId('toggle-assessment-team-scope').click();
        await inspector.getByRole('button', { name: 'Global', exact: true }).click();
        await expect(inspector.getByTestId('reported-finding-scope').locator('dt')).toHaveCount(3);
        await inspector.getByTestId('review-team-tab').filter({ hasText: 'K-Core' }).click();
        const scope = inspector.getByTestId('reported-finding-scope');
        await expect(scope.locator('h4')).toContainText('K-Core');
        await expect(scope.locator('dt')).toHaveCount(1);
        await expect(scope.locator('h5, dt, dd')).toHaveText(['Product 2.0', 'node-lib 1.7.0', 'Not affected']);
        await expect(inspector.getByTestId('assessment-team-components')).toHaveCount(0);
        await expect(inspector.getByTestId('vuln-about-affects')).toHaveCount(0);
        await inspector.getByRole('button', { name: 'Global', exact: true }).click();
        await expect(scope.locator('h4')).toContainText('All teams');
        await expect(scope.locator('dt')).toHaveCount(3);
    });

    test('filters Changes requested independently of Awaiting review and survives reload', async ({ page }) => {
        await page.setViewportSize({ width: 1440, height: 900 });
        const requested = groupOf('INCOMPLETE', [finding(1)]);
        Object.assign(requested.list_metadata, { is_pending: false, changes_requested_teams: ['K-Core'] });
        const pending = { ...pendingGlobal, id: 'CVE-OTHER-PENDING' };
        await mockShell(page, requested);
        await mockGroupedVulnTask(page, { taskId: 'task-ws', groups: [requested, pending] });
        await page.goto('/project/TestProject');
        await page.getByTestId('filter-preset-changes-requested').click();
        const requestedRow = page.locator(`.vuln-card[data-group-id="${requested.id}"]`);
        await expect(requestedRow).toBeVisible();
        await expect(page.locator('.vuln-card[data-group-id="CVE-OTHER-PENDING"]')).toHaveCount(0);
        await expect(page).toHaveURL(/changes_requested=true/);
        await expect(page.getByRole('button', { name: 'Remove Awaiting review' })).toHaveCount(0);
        await page.reload();
        await expect(requestedRow).toBeVisible();
        await expect(page.getByTestId('filter-preset-changes-requested')).toHaveAttribute('aria-pressed', 'true');
        await expect(page.getByTestId('filter-changes-requested')).toHaveAttribute('aria-pressed', 'true');
        Object.assign(requested.list_metadata, { changes_requested_teams: [] });
        await page.reload();
        await expect(page.locator('.vuln-card')).toHaveCount(0);
        await page.getByTestId('facet-flags').click();
        await page.getByTestId('filter-changes-requested').click();
        await expect(page.locator('.vuln-card[data-group-id]')).toHaveCount(2);
    });

    test('filters MCP assessments independently and preserves the choice on reload', async ({ page }) => {
        const agent = structuredClone(pendingGlobal);
        agent.id = 'CVE-MCP-ONLY';
        Object.assign(agent.list_metadata, { mcp_assessment_teams: ['Core'], is_pending: false, lifecycle: 'ASSESSED' });
        const human = structuredClone(pendingGlobal);
        human.id = 'CVE-HUMAN-ONLY';
        Object.assign(human.list_metadata, { mcp_assessment_teams: [] });
        await mockShell(page, human);
        await mockGroupedVulnTask(page, { taskId: 'task-ws', groups: [agent, human] });
        await page.goto('/project/TestProject?awaiting_review=false');
        await expect(page.locator('.vuln-card[data-group-id]')).toHaveCount(2);
        await page.getByTestId('facet-flags').click();
        await page.getByTestId('filter-mcp-assessments').click();
        await expect(page).toHaveURL(/flags=MCP_ASSESSMENTS/);
        await expect(page.locator('.vuln-card[data-group-id="CVE-MCP-ONLY"]')).toBeVisible();
        await expect(page.locator('.vuln-card[data-group-id="CVE-HUMAN-ONLY"]')).toHaveCount(0);
        await page.reload();
        await expect(page.getByTestId('filter-mcp-assessments')).toHaveAttribute('aria-pressed', 'true');
        await expect(page.locator('.vuln-card[data-group-id]')).toHaveCount(1);
        await page.getByTestId('filter-preset-awaiting-review').click();
        await expect(page.locator('.vuln-card[data-group-id]')).toHaveCount(0);
        await page.getByRole('button', { name: 'Remove Awaiting review' }).click();
        await page.getByTestId('facet-flags').click();
        await page.getByTestId('filter-mcp-assessments').click();
        await expect(page.locator('.vuln-card[data-group-id]')).toHaveCount(2);
    });

    test('history preserves an unsaved assessment and reports an unavailable finding', async ({ page }) => {
        await page.setViewportSize({ width: 1440, height: 900 });
        await mockShell(page, pendingGlobal);
        const inspector = await openAssessment(page, pendingGlobal);
        await inspector.locator('#analysis-details-textarea').fill('Keep this unsaved rationale.');
        await page.getByTestId('project-activity-toggle').click();
        await page.getByTestId('project-activity-menu').getByRole('button').filter({ hasText: pendingGlobal.id }).first().click();
        await expect(page.getByRole('heading', { name: 'Unsaved assessment' })).toBeVisible();
        await page.getByRole('button', { name: 'Stay', exact: true }).click();
        await expect(inspector.locator('#analysis-details-textarea')).toHaveValue('Keep this unsaved rationale.');
        // Discard allows reopening, but a failed fetch must leave the finding
        // available to retry rather than silently showing cached data as fresh.
        await page.route('**/api/tasks/task-ws/groups/*', route => route.fulfill({ status: 404, json: { detail: 'No longer available' } }));
        await page.getByTestId('project-activity-toggle').click();
        await page.getByTestId('project-activity-menu').getByRole('button').filter({ hasText: pendingGlobal.id }).first().click();
        await page.getByRole('button', { name: 'Discard', exact: true }).click();
        await expect(page.getByRole('alert').filter({ hasText: 'could not be reopened' })).toBeVisible();
        await expect(inspector).toBeVisible();
    });

    test('history also protects edits made while the requested finding is loading', async ({ page }) => {
        await page.setViewportSize({ width: 1440, height: 900 });
        await mockShell(page, pendingGlobal);
        const inspector = await openAssessment(page, pendingGlobal);
        let finish!: () => void;
        let started!: () => void;
        const requested = new Promise<void>(resolve => { started = resolve });
        const responseReady = new Promise<void>(resolve => { finish = resolve });
        await page.route('**/api/tasks/task-ws/groups/*', async route => {
            started();
            await responseReady;
            await route.fulfill({ json: { ...pendingGlobal, title: 'Fresh server details' } });
        });
        await page.getByTestId('project-activity-toggle').click();
        await page.getByTestId('project-activity-menu').getByRole('button').filter({ hasText: pendingGlobal.id }).first().click();
        await requested;
        await inspector.locator('#analysis-details-textarea').fill('Edited while history was loading.');
        finish();
        await expect(page.getByRole('heading', { name: 'Unsaved assessment' })).toBeVisible();
        await page.getByRole('button', { name: 'Stay', exact: true }).click();
        await expect(inspector.locator('#analysis-details-textarea')).toHaveValue('Edited while history was loading.');
        await expect(inspector).not.toContainText('Fresh server details');
    });

    for (const width of [430, 1440]) {
        test(`recent activity reopens a filtered-out finding after reload at ${width}px`, async ({ page }) => {
            await page.setViewportSize({ width, height: 900 });
            await mockShell(page, pendingGlobal);
            const inspector = await openAssessment(page, pendingGlobal);
            await inspector.getByRole('button', { name: 'Close details', exact: true }).click();
            const search = page.getByPlaceholder('Search CVE, component, team, assignee, version...');
            await search.fill('no-such-vulnerability');
            await expect(page.locator('.vuln-card')).toHaveCount(0);
            await page.reload();
            await expect(search).toHaveValue('no-such-vulnerability');
            await page.getByTestId('project-activity-toggle').click();
            const history = page.getByTestId('project-activity-menu');
            await expect(history).toBeVisible();
            const bounds = await history.boundingBox();
            expect(bounds!.x).toBeGreaterThanOrEqual(0);
            expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(width + 1);
            await history.getByRole('button').filter({ hasText: pendingGlobal.id }).first().click();
            await expect(inspector).toBeVisible();
            await expect(inspector).toContainText(pendingGlobal.id);
            await expect(search).toHaveValue('no-such-vulnerability');
            await expect(page.locator('.vuln-card[data-group-id]')).toHaveCount(0);
            await inspector.getByRole('button', { name: 'Close details', exact: true }).click();
            await page.getByTestId('project-activity-toggle').click();
            await history.getByRole('button', { name: 'Clear history', exact: true }).click();
            await expect(history).toContainText('No recent vulnerability activity.');
            await page.keyboard.press('Escape');
            await expect(history).toHaveCount(0);
            await expect(page.getByTestId('project-activity-toggle')).toBeFocused();
        });
    }

    for (const width of [430, 1280, 1600]) {
        test(`many product versions scroll inside Where it was found at ${width}px`, async ({ page }) => {
            await page.setViewportSize({ width, height: 900 });
            const group = groupOf('NEEDS_APPROVAL', Array.from({ length: 30 }, (_, i) => finding(i + 1)));
            await mockShell(page, group);
            const inspector = await openAssessment(page, group);
            const reported = inspector.getByTestId('reported-finding-scope');
            await expect(reported.locator('h5')).toHaveCount(30);
            await expect(reported.locator('h5').first()).toHaveText('Product 1.0');
            await expect(reported.locator('h5').last()).toHaveText('Product 30.0');
            expect(await reported.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
            await inspector.getByRole('tab', { name: /Context/ }).click();
            await inspector.getByRole('button', { name: 'Inspect finding locations' }).click();
            const checkMatrix = async () => {
                const scroll = page.getByTestId('finding-matrix-scroll');
                await expect(scroll).toBeVisible();
                const dimensions = await scroll.evaluate(element => ({
                    width: element.clientWidth, content: element.scrollWidth,
                    right: element.getBoundingClientRect().right,
                }));
                expect(dimensions.content).toBeGreaterThan(dimensions.width);
                expect(dimensions.right).toBeLessThanOrEqual(width + 1);
                const label = scroll.getByTestId('finding-matrix-row-toggle').first();
                const before = await label.boundingBox();
                await scroll.evaluate(element => { element.scrollLeft = element.scrollWidth });
                const after = await label.boundingBox();
                expect(Math.abs(after!.x - before!.x)).toBeLessThan(2);
                expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width + 1);
            };
            await checkMatrix();
        });
    }

    for (const width of [430, 1600]) {
        test(`long mapped-component lists stay compact and expandable at ${width}px`, async ({ page }) => {
            await page.setViewportSize({ width, height: 900 });
            const group = groupOf('NEEDS_APPROVAL', [
                ...Array.from({ length: 30 }, (_, index) => finding(index + 1, {
                    component_name: 'core-lib', component_version: `${index + 1}.0.0`, tags: ['Core'],
                })),
                ...Array.from({ length: 10 }, (_, index) => finding(index + 31, {
                    component_name: `unmapped-${index}`, tags: ['Unknown'],
                })),
            ]);
            group.tags = ['Core', 'Unknown'];
            await mockShell(page, group);
            const inspector = await openAssessment(page, group);
            await inspector.getByRole('tab', { name: /Context/ }).click();
            await inspector.getByRole('button', { name: 'Inspect finding locations' }).click();
            const mapped = inspector.getByTestId('triggering-team-components');
            await mapped.scrollIntoViewIfNeeded();
            await expect(mapped.getByTestId('triggering-team-component')).toHaveCount(4);
            const core = mapped.getByTestId('triggering-team-component').filter({ hasText: 'core-lib' });
            await expect(core).not.toContainText('30.0.0');
            await core.getByRole('button', { name: /Show all/ }).click();
            await expect(core).toContainText('30.0.0');
            await mapped.getByRole('button', { name: /Show all 11 components/ }).click();
            await expect(mapped.getByTestId('triggering-team-component')).toHaveCount(11);
            const bounds = await mapped.boundingBox();
            expect(bounds!.height).toBeLessThan(350);
            expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(width + 1);
            expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width + 1);
        });
    }

    test('keeps reported component versions visible during review and team assessment', async ({ page }) => {
        const group = groupOf('NEEDS_APPROVAL', [
            finding(1, { component_version: '1.2.0' }),
            finding(2, { component_version: '1.7.0', analysis_state: 'NOT_AFFECTED' }),
        ]);
        await mockShell(page, group);
        const inspector = await openAssessment(page, group);
        const assertScope = async (scope: ReturnType<Page['getByTestId']>, team = false) => {
            await expect(scope).toBeVisible();
            await expect(scope.locator('h5, dt, dd')).toHaveText([
                'Product 1.0', 'node-lib 1.2.0', team ? 'Not affected' : 'In triage',
                'Product 2.0', 'node-lib 1.7.0', 'Not affected',
            ]);
            await expect(inspector.getByRole('heading', { name: 'Saved Global decision', exact: true })).toHaveCount(0);
            await expect(inspector.getByRole('button', { name: 'Inspect code evidence' })).toHaveCount(0);
        };
        await assertScope(inspector.getByTestId('reported-finding-scope'));
        await inspector.getByTestId('review-team-tab').filter({ hasText: 'K-Core' }).click();
        await assertScope(inspector.getByTestId('reported-finding-scope'), true);
        await page.setViewportSize({ width: 1600, height: 1000 });
        await assertScope(inspector.getByTestId('reported-finding-scope'), true);
    });

    for (const pending of [true, false]) {
        test(`shows Review needed as a flag when pending=${pending}`, async ({ page }) => {
            const text = `--- [Team: K-Core] [State: NOT_AFFECTED] [Assessed By: alice] [Justification: CODE_NOT_REACHABLE] ---\nNot reachable.${pending ? '\n\n[Status: Pending Review]' : ''}`;
            const group = groupOf('INCOMPLETE', [finding(1, { analysis_state: 'NOT_AFFECTED', analysis_details: text })]);
            Object.assign(group.list_metadata, { is_pending: pending, is_approval_ready: false,
                covers_all_teams: false, assessed_teams: ['K-Core'], technical_state: 'NOT_AFFECTED' });
            await mockShell(page, group);
            await page.goto('/project/TestProject?awaiting_review=false');
            const row = page.locator(`.vuln-card[data-group-id="${group.id}"]`);
            await expect(row).toBeVisible({ timeout: 20000 });
            await expect(row.getByTestId('workflow-state-badge')).toHaveText('Review needed');
            await expect(row.getByRole('img', { name: 'Core: Missing assessment' })).toBeVisible();
            await expect(row.getByTestId('missing-team-assessments')).toHaveCount(0);
            await row.click();
            const inspector = page.getByTestId('vuln-detail-inspector');
            await expect(inspector.getByTestId('workflow-state-badge')).toHaveText('Review needed');
            await expect(inspector.getByRole('img', { name: 'Core: Missing assessment' })).toBeVisible();
            await expect(inspector.getByTestId('missing-team-assessments')).toHaveCount(0);
        });
    }

    test('resets redundant rescoring without approving a Core-only decision missing K-Core', async ({ page }) => {
        const vector = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H';
        const team = '--- [Team: Core] [State: NOT_AFFECTED] [Assessed By: alice] [Justification: CODE_NOT_REACHABLE] ---\nNot reachable.';
        const savedText = `${team}\n\n[Status: Pending Review]`;
        const group = groupOf('INCOMPLETE', [finding(1, {
            analysis_state: 'NOT_AFFECTED',
            analysis_details: `[Rescored: 5.9] [Rescored Vector: ${vector}]\n\n${savedText}`,
        })]);
        Object.assign(group, { cvss: null, cvss_score: null, cvss_vector: vector, rescored_cvss: 5.9, rescored_vector: vector });
        Object.assign(group.list_metadata, { covers_all_teams: false, assessed_teams: ['Core'], technical_state: 'NOT_AFFECTED' });
        await mockShell(page, group);
        const errors = collectConsoleErrors(page);
        const saves: any[] = [];
        await page.route('**/api/assessment', async route => {
            saves.push(route.request().postDataJSON());
            Object.assign(group, { rescored_cvss: null, rescored_vector: null });
            const results = [...findingsOf(group)].map(([uuid, entry]) => {
                entry.analysis_details = savedText;
                entry.mosa_revision++;
                return { status: 'success', uuid, new_state: 'NOT_AFFECTED', new_details: savedText, revision: entry.mosa_revision };
            });
            await route.fulfill({ json: results });
        });
        const inspector = await openAssessment(page, group);
        await expect(inspector.getByTestId('lifecycle-badge').first()).toContainText('Incomplete');
        await expect(inspector.getByTestId('assessment-approve-button')).toHaveCount(0);
        const save = inspector.getByTestId('assessment-submit-button');
        await expect(save).toBeDisabled();
        await inspector.getByTitle('Reset to Original', { exact: true }).click();
        await expect(inspector.getByTestId('rescore-reset-hint')).toBeVisible();
        await expect(save).toBeEnabled();
        await save.click();
        await page.getByRole('button', { name: 'Submit', exact: true }).click();
        await expect.poll(() => saves.length).toBe(1);
        expect(saves[0].fields).toMatchObject({ rescored_score: null, rescored_vector: null });
        expect(saves[0].fields.teams.map((entry: any) => entry.team)).toEqual(['Core']);
        expect(saves[0].approve).toBeUndefined();
        await expect(inspector.getByTestId('rescore-reset-hint')).toHaveCount(0);
        await expect(inspector.getByTestId('lifecycle-badge').first()).toContainText('Incomplete');
        await expect(inspector.getByTestId('assessment-approve-button')).toHaveCount(0);
        await inspector.getByRole('button', { name: 'Close details', exact: true }).click();
        await page.getByTestId('project-activity-toggle').click();
        const activity = page.getByTestId('project-activity-menu');
        await activity.getByLabel('Changes only').check();
        await expect(activity).toContainText('Assessment updated');
        await expect(activity).toContainText(group.id);
        await page.keyboard.press('Escape');
        expect(errors).toEqual([]);
    });

    test('is ready for approval, and the card says that approving completes it', async ({ page }) => {
        await mockShell(page, pendingGlobal);
        const errors = collectConsoleErrors(page);
        await page.setViewportSize({ width: 1280, height: 900 });
        const inspector = await openAssessment(page, pendingGlobal);

        const banner = inspector.getByTestId('assessment-reopening');
        await expect(banner).toContainText('Awaiting approval');
        await expect(banner).toContainText('No reopening reason is recorded for this submission.');
        await expect(banner).not.toContainText('Reopened after approval');
        const badge = inspector.getByTestId('lifecycle-badge').first();
        await expect(badge).toContainText('Ready for approval');
        await expect(badge).toHaveAttribute('title', /Approve the Global assessment to complete it/);

        const reasons = inspector.getByTestId('assessment-approval-reasons');
        await expect(reasons).toBeVisible();
        await expect(reasons).toContainText('What approval covers');
        await expect(reasons).toContainText('No assessment of their own for Core. Approve the Global assessment to complete it.');
        await expect(inspector.getByTestId('assessment-sync-reasons')).toHaveCount(0);
        // Ready for approval: the reviewer can approve.
        await expect(inspector.getByTestId('assessment-approve-button')).toBeVisible();
        await expect(inspector.getByTestId('approval-unavailable-reason')).toHaveCount(0);
        expect(errors).toEqual([]);
    });

    test('with a finding without a state stays incomplete and names the approval', async ({ page }) => {
        await mockShell(page, pendingGlobalMissingFinding);
        const errors = collectConsoleErrors(page);
        await page.setViewportSize({ width: 1280, height: 900 });
        const inspector = await openAssessment(page, pendingGlobalMissingFinding);

        await expect(inspector.getByTestId('lifecycle-badge').first()).toContainText('Incomplete');
        const reasons = inspector.getByTestId('assessment-sync-reasons');
        await expect(reasons).toBeVisible();
        await expect(reasons).toContainText('No assessment of their own for Core; the pending Global assessment covers them once approved.');
        await expect(reasons).toContainText('1 of 2 finding instances have no analysis state');
        await expect(inspector.getByTestId('assessment-approval-reasons')).toHaveCount(0);
        // Incomplete: no Approve, and the card says why.
        await expect(inspector.getByTestId('assessment-approve-button')).toHaveCount(0);
        const actions = inspector.getByTestId('assessment-actions');
        const worst = (await actions.getByTestId('use-effective-assessment-summary').boundingBox())!;
        const more = (await actions.getByTestId('assessment-more-button').boundingBox())!;
        const gap = await actions.evaluate(el => parseFloat(getComputedStyle(el).columnGap));
        expect(more.y).toBeCloseTo(worst.y, 0);
        expect(more.x - worst.x - worst.width).toBeCloseTo(gap, 0);
        const why = inspector.getByTestId('approval-unavailable-reason');
        await expect(why).toBeVisible();
        const attention = inspector.getByTestId('assessment-attention');
        await expect(attention).toHaveCount(1);
        await expect(attention.locator(':scope > ul > li').first()).toHaveAttribute('data-notice', 'differences');
        await expect(attention.getByTestId('assessment-reopening')).toBeVisible();
        await expect(why).toContainText('1 of 2 finding instances have no analysis state');
        expect(errors).toEqual([]);
    });

    test('returns a team assessment for changes and waits for resubmission', async ({ page }) => {
        const group = groupOf('NEEDS_APPROVAL', [finding(1, { mosa_revision: 2 }), finding(2, { mosa_revision: 3 })]);
        const rationale = 'Add evidence for the revised version range – café.';
        const marker = Buffer.from(JSON.stringify({
            team: 'K-Core', rationale, reviewer: 'rita', requested_at_ms: 1794822866568,
        })).toString('base64url');
        const requests: unknown[] = [];
        const resubmissions: unknown[] = [];
        const updateFindings = (details: string) => [...findingsOf(group)].map(([uuid, entry]) => {
            entry.analysis_details = details;
            entry.mosa_revision = Number(entry.mosa_revision) + 1;
            return { status: 'success', uuid, new_details: details, new_state: entry.analysis_state, revision: entry.mosa_revision };
        });
        await mockShell(page, group);
        await page.route('**/api/assessments/request-changes', async route => {
            requests.push(route.request().postDataJSON());
            Object.assign(group.list_metadata, {
                lifecycle: 'INCOMPLETE', is_approval_ready: false, changes_requested_teams: ['K-Core'],
            });
            await route.fulfill({ json: updateFindings(`[Team Changes Requested: ${marker}]\n\n${PENDING_TEXT}`) });
        });
        await page.route('**/api/assessment', async route => {
            resubmissions.push(route.request().postDataJSON());
            Object.assign(group.list_metadata, {
                lifecycle: 'NEEDS_APPROVAL', is_approval_ready: true, changes_requested_teams: [],
            });
            await route.fulfill({ json: updateFindings(PENDING_TEXT.replace('Not reachable.', 'Revised evidence.')) });
        });
        await page.setViewportSize({ width: 1600, height: 1000 });
        const inspector = await openAssessment(page, group);
        await inspector.getByTestId('review-team-tab').filter({ hasText: 'K-Core' }).click();
        const openRequest = inspector.getByRole('button', { name: 'Request changes', exact: true });
        await expect(openRequest).toBeVisible();

        const workspace = page.getByTestId('finding-review-workspace');
        const pane = workspace.getByTestId('workspace-assessment-pane');
        await pane.getByTestId('review-team-tab').filter({ hasText: 'K-Core' }).click();
        const workspaceRequest = pane.getByRole('button', { name: 'Request changes', exact: true });
        await workspaceRequest.click();
        const dialog = page.getByRole('dialog', { name: 'Request changes from K-Core' });
        await expect(dialog.getByLabel('Rationale')).toBeFocused();
        await expect(dialog.getByRole('button', { name: 'Request changes' })).toBeDisabled();
        await page.keyboard.press('Escape');
        await expect(dialog).toHaveCount(0);
        await expect(workspace).toBeVisible();

        const details = pane.locator('#analysis-details-textarea');
        await details.fill('Revised evidence.');
        await workspaceRequest.click();
        await dialog.getByLabel('Rationale').fill(rationale);
        await dialog.getByRole('button', { name: 'Request changes' }).click();
        await expect(workspace.getByTestId('assessment-attention').getByTestId('assessment-changes-requested')).toContainText(rationale);
        expect(requests).toEqual([{
            task_id: 'task-ws', group_id: group.id, team: 'K-Core', rationale, revisions: { 'f-1': 2, 'f-2': 3 },
        }]);
        await expect(pane.locator('#analysis-state-select')).toContainText('Not Affected');
        await expect(details).toHaveValue('Revised evidence.');
        await expect(workspace.getByTestId('assessment-approve-button')).toHaveCount(0);

        const resubmit = workspace.getByTestId('assessment-submit-button');
        await expect(resubmit).toHaveText('Resubmit K-Core for review');
        await resubmit.click();
        await page.getByRole('button', { name: 'Submit', exact: true }).click();
        await expect.poll(() => resubmissions).toEqual([expect.objectContaining({
            team: 'K-Core', resubmit_changes: true, review_task_id: 'task-ws', review_group_id: group.id,
        })]);
        await expect(workspace.getByTestId('assessment-attention').getByTestId('assessment-changes-requested')).toHaveCount(0);
    });

    test('withdraws an orphaned request from Global without editing the assessment', async ({ page }) => {
        const rationale = 'Confirm the old owner’s evidence.';
        const marker = Buffer.from(JSON.stringify({
            team: 'Former Team', rationale, reviewer: 'rita', requested_at_ms: 1794822866568,
        })).toString('base64url');
        const group = groupOf('INCOMPLETE', [finding(1, {
            mosa_revision: 4, analysis_details: `[Team Changes Requested: ${marker}]\n\n${PENDING_TEXT}`,
        })]);
        Object.assign(group.list_metadata, { changes_requested_teams: ['Former Team'] });
        const withdrawals: unknown[] = [];
        await mockShell(page, group);
        await page.route('**/api/assessments/request-changes', async route => {
            withdrawals.push(route.request().postDataJSON());
            const entry = findingsOf(group).get('f-1')!;
            entry.analysis_details = PENDING_TEXT;
            entry.mosa_revision = 5;
            Object.assign(group.list_metadata, {
                lifecycle: 'NEEDS_APPROVAL', is_approval_ready: true, changes_requested_teams: [],
            });
            await route.fulfill({
                json: [{ status: 'success', uuid: 'f-1', new_details: PENDING_TEXT, new_state: 'IN_TRIAGE', revision: 5 }],
            });
        });
        await page.setViewportSize({ width: 1280, height: 900 });
        const inspector = await openAssessment(page, group);
        const requests = inspector.getByTestId('assessment-changes-requested');
        await expect(requests).toContainText(rationale);
        await requests.getByRole('button', { name: 'Withdraw request for Former Team' }).click();
        const dialog = page.getByRole('dialog', { name: 'Withdraw request for Former Team' });
        await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused();
        await dialog.getByRole('button', { name: 'Withdraw request', exact: true }).click();
        await expect(requests).toHaveCount(0);
        expect(withdrawals).toEqual([{
            action: 'withdraw', task_id: 'task-ws', group_id: group.id, team: 'Former Team', revisions: { 'f-1': 4 },
        }]);
        await expect(inspector.getByTestId('assessment-approve-button')).toBeVisible();
    });
});


test('assessment history names previous approvers and withdrawal causes', async ({ page }) => {
    await mockShell(page, pendingGlobal);
    const approval = { team: 'General', reviewer: 'rita', reviewed_at_ms: 1794900000000 };
    let pending = true;
    await page.route('**/api/assessments/history**', route => route.fulfill({
        status: 200, contentType: 'application/json', body: JSON.stringify([
            { revision: 3, evidence_provenance_incomplete: pending, analysisState: 'IN_TRIAGE', analysisDetails: PENDING_TEXT,
                isSuppressed: false, origin: 'individual-assessment', author: 'alice',
                created_at: '2026-11-18T10:00:00Z', approvals: [],
                withdrawn_approvals: [{ ...approval, reason: 'Assessment changed: rationale.' }] },
            { revision: 2, analysisState: 'IN_TRIAGE', analysisDetails: GENERAL,
                isSuppressed: false, origin: 'assessment-approval', author: 'rita',
                created_at: '2026-11-17T10:00:00Z', approvals: [approval], withdrawn_approvals: [] },
        ]),
    }));
    const inspector = await openAssessment(page, pendingGlobal, 'History');
    const withdrawn = inspector.getByTestId('history-withdrawn-approval');
    await expect(withdrawn).toContainText('Global · Approval by rita withdrawn');
    await expect(withdrawn).toContainText('Assessment changed: rationale.');
    await expect(inspector.getByTestId('history-approval')).toContainText('Approved by rita');
    await expect(inspector.getByTestId('assessment-history-entry')).toHaveCount(2);
    const warning = inspector.getByTestId('history-evidence-pending');
    await expect(warning).toContainText('Evidence links pending for revision 3');
    pending = false;
    await inspector.getByRole('button', { name: 'Reload history' }).click();
    await expect(warning).toHaveCount(0);
    await expect(inspector.getByTestId('history-approval')).toHaveCount(1);
});


test('shows the current reopening cause above the assessment form', async ({ page }) => {
    const group = structuredClone(pendingGlobal);
    Object.assign(group, { reopening: [{
        team: 'General', reviewer: 'rita', reviewed_at_ms: 1794900000000,
        reason: 'Assessment changed: rationale.', reason_code: 'assessment_changed',
        author: 'alice', created_at: '2026-11-18T10:00:00Z', project_version: '1.0', component_name: 'node-lib',
    }] });
    await mockShell(page, group);
    const inspector = await openAssessment(page, group);
    const banner = inspector.getByTestId('assessment-reopening');
    await expect(banner).toContainText('Reopened after approval');
    await expect(banner).toContainText('The Global rationale changed.');
    await expect(banner).toContainText('Previous approver: rita');
    await expect(banner).toContainText('Changed by alice');
    await banner.scrollIntoViewIfNeeded();
    await expect(banner).toBeVisible();
});

test('filters reopened assessments by reason and preserves the selection in the URL', async ({ page }) => {
    const group = structuredClone(pendingGlobal);
    Object.assign(group.list_metadata, { reopened: true, reopen_reasons: ['assessment_changed'] });
    const newSubmission = { ...pendingGlobal, id: 'CVE-2026-111498' };
    const otherReason = { ...pendingGlobal, id: 'CVE-2026-111499', list_metadata: {
        ...pendingGlobal.list_metadata, reopened: true, reopen_reasons: ['changes_requested'],
    } };
    await mockShell(page, group, [newSubmission, otherReason]);
    await page.goto('/project/TestProject?awaiting_review=false', { waitUntil: 'domcontentloaded' });
    const rows = page.locator('.vuln-card');
    await expect(rows).toHaveCount(3, { timeout: 20000 });
    await page.getByText('More filters', { exact: true }).click();
    await page.getByTestId('filter-reopened').click();
    await expect(page).toHaveURL(/reopened=true/);
    await expect(rows).toHaveCount(2);
    await page.getByTestId('filter-reopen-reason').click();
    await page.getByTestId('custom-select-menu').getByRole('button', { name: 'Assessment changed', exact: true }).click();
    await expect(page).toHaveURL(/reopen_reason=assessment_changed/);
    await expect(rows).toHaveCount(1);
    await page.reload();
    await page.getByText('More filters', { exact: true }).click();
    await expect(page.getByTestId('filter-reopened')).toHaveAttribute('aria-pressed', 'true');
    await expect(page.getByTestId('filter-reopen-reason')).toContainText('Assessment changed');
    await expect(rows).toHaveCount(1, { timeout: 20000 });
    await expect(rows).toHaveAttribute('data-group-id', group.id);
});


test('loads reopening history from refreshed assessment details without group metadata', async ({ page }) => {
    await mockShell(page, pendingGlobal);
    await page.route('**/api/assessments/details', async route => {
        const body = route.request().postDataJSON();
        await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body.instances.map((instance: any) => ({
            ...instance,
            analysis: { analysisState: 'IN_TRIAGE', analysisDetails: PENDING_TEXT, isSuppressed: false },
            reopening: [{ team: 'General', reviewer: 'rita', reviewed_at_ms: 1794900000000,
                reason: 'Assessment changed: rationale.', reason_code: 'assessment_changed', author: 'alice', created_at: '2026-12-03T08:00:00Z' }],
        }))) });
    });
    const inspector = await openAssessment(page, pendingGlobal);
    const banner = inspector.getByTestId('assessment-reopening');
    await expect(banner).toContainText('Reopened after approval');
    await expect(banner).toContainText('The Global rationale changed.');
    await expect(banner.getByTestId('review-reopening-cause').locator('li')).toHaveCount(1);
    await page.setViewportSize({ width: 390, height: 844 });
    await banner.scrollIntoViewIfNeeded();
    await expect(banner).toBeVisible();
    expect(await banner.evaluate(element => element.scrollWidth <= element.clientWidth + 1)).toBe(true);
});
