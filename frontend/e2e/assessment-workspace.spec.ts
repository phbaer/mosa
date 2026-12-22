import { test, expect, type Page } from '@playwright/test';
import ssvcModel from '../../mosa/resources/ssvc/deployer-1.0.0.json' with { type: 'json' };
import { mockGroupedVulnTask } from './helpers/grouped-task';
import { routeMappingTeams } from './helpers/mapping-teams';

// One vulnerability, three findings in two versions, two different Global
// assessments: enough context to scroll and a comparison to open.
const component = (overrides: Record<string, unknown>) => ({
    component_name: 'lib-a',
    component_version: '1.0',
    component_uuid: 'c-1',
    finding_uuid: 'f-1',
    vulnerability_uuid: 'v-1',
    analysis_state: 'NOT_AFFECTED',
    analysis_details: '--- [Team: General] [State: NOT_AFFECTED] [Assessed By: rita] [Justification: CODE_NOT_PRESENT] ---\nThe parser is not shipped.',
    tags: ['Security'],
    ...overrides,
});

const workspaceGroup = {
    id: 'CVE-2023-1234',
    title: 'Parser vulnerability',
    description: Array.from({ length: 12 }, (_, index) =>
        `Paragraph ${index + 1} of the advisory. A crafted document makes the parser read past its buffer, which can leak memory or crash the process.`,
    ).join('\n\n'),
    cwes: [{ id: 125, name: 'Out-of-bounds Read' }],
    recommendation: 'Upgrade the parser to 3.0.',
    severity: 'HIGH',
    cvss: 9.8,
    cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    tags: ['Security'],
    affected_versions: [
        {
            project_name: 'TestProject',
            project_version: '1.0',
            project_uuid: 'p1',
            components: [component({})],
        },
        {
            project_name: 'TestProject',
            project_version: '2.0',
            project_uuid: 'p2',
            components: [
                component({ project_version: '2.0', finding_uuid: 'f-2', component_uuid: 'c-2' }),
                component({
                    project_version: '2.0',
                    finding_uuid: 'f-3',
                    component_uuid: 'c-3',
                    component_name: 'worker',
                    analysis_state: 'EXPLOITABLE',
                    analysis_details: '--- [Team: General] [State: EXPLOITABLE] [Assessed By: rita] ---\nReachable in the worker.',
                }),
            ],
        },
    ],
};

const findingsByUuid = new Map(
    workspaceGroup.affected_versions.flatMap(version => version.components.map(entry => [entry.finding_uuid, entry] as const)),
);

async function mockShell(page: Page) {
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
    await routeMappingTeams(page, { 'lib-a': 'Security', worker: 'Security' });
    await page.route('**/api/settings/mapping', route => route.fulfill(json({ 'lib-a': 'Security', worker: 'Security' })));
    await page.route('**/api/settings/rescore-rules', route => route.fulfill(json({ transitions: [] })));
    await page.route('**/api/ssvc/models', route => route.fulfill(json({ models: [ssvcModel] })));
    await page.route('**/api/ssvc/exploitation**', route => route.fulfill(json({
        enabled: true, auto_fill: false, retry_after: 0, suggestion: null, sources: [],
    })));
    await page.route('**/api/known-users', route => route.fulfill(json(['rita'])));
    await page.route('**/api/metadata', route => route.fulfill(json({ authors: [], urls: {} })));
    await page.route('**/api/gone-findings?*', route => route.fulfill(json({ name: 'TestProject', versions: [] })));
    // The Sync menu reads what the background sync does now.
    await page.route('**/api/sync/status', route => route.fulfill(json({ scheduler_state: {
        source: { name: 'Dependency-Track', can_request_analysis: true },
        progress: { pass: null, running: [], queued: 0, requested: 0, ranges: null },
    } })));
    await page.route('**/api/events/interest', route => route.fulfill({ status: 204, body: '' }));
    await page.route('**/api/projects/*/vulnerabilities/*/code-evidence**', route => route.fulfill(json({ items: [], withdrawn_count: 0 })));

    await page.route('**/api/tasks/group-vulns*', route => route.fulfill(json({ task_id: 'task-ws' })));
    await mockGroupedVulnTask(page, { taskId: 'task-ws', groups: [workspaceGroup] });
    // The inspector loads the full group; registered last, so it wins.
    await page.route('**/api/tasks/task-ws/groups/*', route => route.fulfill(json(workspaceGroup)));

    await page.route('**/api/assessments/details', async (route) => {
        const body = route.request().postDataJSON();
        await route.fulfill(json((body.instances || []).map((instance: any) => {
            const finding = findingsByUuid.get(instance.finding_uuid);
            return {
                finding_uuid: instance.finding_uuid,
                project_uuid: instance.project_uuid,
                component_uuid: instance.component_uuid,
                vulnerability_uuid: instance.vulnerability_uuid,
                analysis: {
                    state: finding?.analysis_state || 'NOT_SET',
                    analysisState: finding?.analysis_state || 'NOT_SET',
                    isSuppressed: false,
                    analysisDetails: finding?.analysis_details || '',
                    analysisComments: [],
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
        // WebKit reports the browser's own ResizeObserver notice as a console error; it is not an app failure.
        if (message.type() === 'error' && !message.text().startsWith('ResizeObserver loop completed')) errors.push(message.text());
    });
    page.on('pageerror', error => {
        if (!error.message.startsWith('ResizeObserver loop completed')) errors.push(error.message);
    });
    // Name the request behind a "Failed to load resource" message.
    page.on('response', response => {
        if (response.status() >= 400) errors.push(`${response.status()} ${response.url()}`);
    });
    return errors;
};

async function selectVulnerability(page: Page) {
    // A reviewer starts on Awaiting review; this test needs every vulnerability.
    await page.goto('/project/TestProject?awaiting_review=false');
    const row = page.locator(`.vuln-card[data-group-id="${workspaceGroup.id}"]`);
    await expect(row).toBeVisible({ timeout: 20000 });
    await row.click();
    const inspector = page.getByTestId('vuln-detail-inspector');
    await expect(inspector.getByRole('tab', { name: /Context/ })).toBeVisible({ timeout: 10000 });
    return inspector;
}

test.describe('Assessment workspace', () => {
    test.beforeEach(async ({ page }) => {
        await mockShell(page);
    });

    test('analysts see the ticket with the decision and need it for configured decisions', async ({ page }) => {
        await page.setViewportSize({ width: 1680, height: 1000 });
        await page.route('**/auth/me', route => route.fulfill({ json: { username: 'ana', role: 'ANALYST', teams: ['Security'] } }));
        await page.route('**/api/version', route => route.fulfill({ json: { version: '1.0.0', ticket_required_states: ['EXPLOITABLE', 'RESOLVED', 'IN_TRIAGE'] } }));
        const pane = await selectVulnerability(page);
        await pane.getByRole('tab', { name: /Assessment/ }).click();
        await pane.getByTestId('review-team-tab').filter({ hasText: 'Security' }).click();
        const decision = pane.locator('#analysis-state-select');
        const ticket = pane.getByLabel('Ticket reference', { exact: true });
        const submit = pane.getByTestId('assessment-submit-button');
        const choose = async (label: string) => {
            await decision.click();
            await page.locator('.select-option').filter({ hasText: label }).first().click();
        };
        const field = pane.getByTestId('ticket-field');
        const ticketPosition = () => field.evaluate(el => {
            const grid = el.closest('.decision-fields')!.getBoundingClientRect();
            const rect = el.getBoundingClientRect();
            return [rect.x - grid.x, rect.y - grid.y, rect.width];
        });
        await expect(ticket).toBeVisible();
        const fieldStyle = (el: Element) => {
            const style = getComputedStyle(el);
            return [style.height, style.borderRadius, style.fontSize, style.paddingLeft, style.backgroundColor];
        };
        expect(await pane.getByTestId('ticket-field').evaluate(fieldStyle)).toEqual(await decision.evaluate(fieldStyle));
        await expect(pane.getByText('Review checks')).toHaveCount(0);
        await pane.locator('#analysis-details-textarea').fill('Checked the parser.');
        await choose('Exploitable');
        await expect(ticket).toHaveAttribute('aria-required', 'true');
        await expect(submit).toBeDisabled();
        await ticket.fill('SEC-123');
        await expect(submit).toBeEnabled();
        await ticket.press('Enter');
        await expect(ticket).toHaveValue('');
        await expect(pane.getByRole('button', { name: 'Remove ticket SEC-123' })).toBeVisible();
        await ticket.fill('SEC-123, SEC-124');
        await expect(pane.getByRole('button', { name: 'Remove ticket SEC-123' })).toHaveCount(1);
        await pane.getByRole('button', { name: 'Remove ticket SEC-124' }).click();
        await submit.click();
        const review = page.getByRole('dialog', { name: 'Review Assessment Before Submitting' });
        await expect(review.getByText('SEC-123', { exact: true })).toBeVisible();
        await review.getByRole('button', { name: 'Close assessment review' }).click();
        const desktop = await ticketPosition();
        await choose('Not Affected');
        expect(await ticketPosition()).toEqual(desktop);
        await expect(pane.getByRole('button', { name: 'Remove ticket SEC-123' })).toBeVisible();
        await expect(ticket).toHaveAttribute('aria-required', 'false');
        await expect(pane.locator('#justification-select')).toBeVisible();
        await page.setViewportSize({ width: 390, height: 900 });
        await expect(ticket).toBeVisible();
        const phone = await ticketPosition();
        await choose('Exploitable');
        expect(await ticketPosition()).toEqual(phone);
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
    });

    test('keeps component scope in the backlog with a card fallback on phones', async ({ page }) => {
        await page.setViewportSize({ width: 1440, height: 900 });
        const group = {
            ...workspaceGroup,
            affected_versions: workspaceGroup.affected_versions.map(version => ({
                ...version, components: version.components.map(entry => ({ ...entry, product_components: ['Gateway'] })),
            })),
        };
        await mockGroupedVulnTask(page, { taskId: 'task-ws', groups: [group] });
        await page.route('**/api/tasks/task-ws/groups/*', route => route.fulfill({ json: group }));
        const inspector = await selectVulnerability(page);
        const header = inspector.getByTestId('expanded-vulnerability-header');
        const backlog = page.getByTestId('vuln-list-scroll').getByTestId('open-finding').filter({ hasText: group.id });
        await expect(backlog).toBeVisible();
        await expect(backlog).toContainText('Gateway');
        await expect(backlog).toContainText('lib-a');
        const scope = inspector.getByTestId('workspace-component-scope');
        await expect(scope).toHaveCount(0);
        await expect(header.getByTestId('component-summary')).toHaveCount(0);
        await expect(header.getByTestId('product-components')).toHaveCount(0);
        await page.setViewportSize({ width: 390, height: 900 });
        await expect(scope).toBeVisible();
        await expect(scope).toContainText('Gateway');
        await expect(scope).toContainText('lib-a');
        await expect(header.getByTestId('component-summary')).toHaveCount(0);
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    });

    test('shows disabled export during review and keeps source reads available', async ({ page }) => {
        await page.route('**/api/version', route => route.fulfill({
            json: { version: '1.0.0', build: 'test', export_mode: 'disabled' },
        }));
        await page.route('**/api/sync/versions?*', route => route.fulfill({ json: { versions: [] } }));
        await page.route('**/api/sync/requests', route => route.fulfill({ json: { requested: ['p1', 'p2'] } }));

        const inspector = await selectVulnerability(page);
        await inspector.getByRole('tab', { name: /Assessment/ }).click();
        const notice = page.getByTestId('source-read-only');
        await expect(notice).toBeInViewport();
        await expect(notice).toContainText('Export disabled. Dependency-Track is read-only. Assessment changes stay in mosa.');

        await page.getByRole('button', { name: /Back to findings/ }).click();
        await expect(notice).toBeInViewport();
        await page.getByRole('button', { name: 'Source actions' }).click();
        await expect(page.getByRole('button', { name: 'Export disabled' })).toBeDisabled();
        await expect(page.getByTestId('sync-analyse-product')).toHaveCount(0);
        await expect(page.getByTestId('sync-analyse-p1')).toHaveCount(0);
        await page.getByRole('button', { name: 'Read all versions again' }).click();
        await expect(page.getByTestId('sync-message')).toContainText('Reading 2 version(s) from Dependency-Track.');
    });

    for (const branching of [false, true]) {
        test(`bounds dependency components with ${branching ? 'branching' : 'direct'} paths on phone and desktop`, async ({ page }) => {
            await page.setViewportSize({ width: 430, height: 900 });
            const branchNames = Array.from({ length: 7 }, (_, index) => `branch-${index}-with-a-component-name-that-exceeds-the-node-width`);
            const paths = branching
                ? branchNames.map(name => `TestProject -> ${name} -> lib-a`)
                : ['TestProject -> lib-a'];
            const mapping = { 'lib-a': 'Security', ...Object.fromEntries(branchNames.map((name, index) => [name, `Team ${index}`])) };
            await routeMappingTeams(page, mapping);
            await page.route('**/api/settings/mapping', route => route.fulfill({ json: mapping }));
            const group = {
                ...workspaceGroup,
                affected_versions: [{ ...workspaceGroup.affected_versions[0], components: [component({ dependency_chains: paths, dependency_chains_truncated: branching })] }],
            };
            await mockGroupedVulnTask(page, { taskId: 'task-ws', groups: [group] });
            await page.route('**/api/tasks/task-ws/groups/*', route => route.fulfill({ json: group }));
            const inspector = await selectVulnerability(page);
            await inspector.getByRole('tab', { name: /Context/ }).click();
            // The chains open in a dropdown on the page, outside the card.
            const toggle = inspector.getByTestId('finding-matrix-chain-toggle').first();
            const chains = page.getByTestId('finding-matrix-chains');
            const viewport = chains.getByTestId('dependency-viewport').first();
            for (const width of [430, 1440]) {
                await test.step(`Check the graph at ${width}px`, async () => {
                    await page.setViewportSize({ width, height: 900 });
                    // A late scroll or resize event closes the dropdown, also between two
                    // checks, so all of them have to pass while it stays open.
                    await expect(async () => {
                        if (await toggle.getAttribute('aria-expanded') !== 'true') await toggle.click({ timeout: 1000 });
                        await expect(viewport).toBeVisible({ timeout: 1000 });
                        await expect(chains.getByText('Dependency paths are incomplete.', { exact: false })).toHaveCount(branching ? 1 : 0, { timeout: 1000 });
                        const bounds = (await viewport.boundingBox({ timeout: 1000 }))!;
                        expect(bounds.x + bounds.width).toBeLessThanOrEqual(width);
                        const graph = viewport.getByTestId('dependency-graph');
                        const graphWidth = Number(await graph.getAttribute('width', { timeout: 1000 }));
                        expect((await graph.boundingBox({ timeout: 1000 }))!.width).toBeCloseTo(graphWidth, 0);
                        // Names, teams and role labels fit their own component rectangles.
                        const nodes = graph.getByTestId('dependency-node');
                        const clipped = await nodes.evaluateAll(elements => elements.filter(element => {
                            const box = element.querySelector('rect')!.getBBox();
                            return [...element.querySelectorAll('text')].some(text => {
                                const label = text.getBBox();
                                return label.x < box.x || label.y < box.y
                                    || label.x + label.width > box.x + box.width
                                    || label.y + label.height > box.y + box.height;
                            });
                        }).map(element => element.querySelector('title')?.textContent));
                        expect(clipped).toEqual([]);
                        if (branching) await expect(nodes.locator('title').filter({ hasText: branchNames[0] })).toHaveCount(1, { timeout: 1000 });
                        // Closed meanwhile, the label check would have had nothing to look at.
                        await expect(viewport).toBeVisible({ timeout: 1000 });
                    }).toPass({ timeout: 10000 });
                    await expect(page.getByTestId('brand').getByRole('img', { name: 'mosa', exact: true })).toBeVisible();
                });
            }
        });
    }

    test('shows saved rationale beside the desktop backlog and above scope on a phone', async ({ page }) => {
        await page.setViewportSize({ width: 390, height: 900 });
        const inspector = await selectVulnerability(page);
        const context = inspector.getByTestId('finding-context');
        const saved = context.getByTestId('saved-assessment-decisions');
        const scope = context.getByRole('complementary');
        const backlog = page.getByTestId('review-backlog-heading');
        await expect(inspector.getByRole('tab', { name: /Advisory/ })).toHaveAttribute('aria-selected', 'true');
        await expect(inspector.getByRole('tablist', { name: 'Vulnerability detail sections' }).getByRole('tab')).toHaveCount(5);
        await inspector.getByRole('tab', { name: /Context/ }).click();
        await expect(saved).toContainText('The parser is not shipped.');
        await expect(saved).toContainText('Reachable in the worker.');
        await expect(saved).toContainText('2.0 · worker');

        await test.step('Phone detail stacks scope below the saved decisions', async () => {
            await expect(backlog).toHaveCount(0);
            expect((await inspector.boundingBox())!.width).toBeGreaterThan(390 * .9);
            const decisions = (await saved.boundingBox())!;
            expect((await scope.boundingBox())!.y).toBeGreaterThan(decisions.y + decisions.height);
            expect(await context.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
        });

        await page.setViewportSize({ width: 1440, height: 900 });
        await test.step('Desktop detail shows its backlog and statistics beside it', async () => {
            await expect(backlog).toBeVisible();
            await expect(page.getByRole('complementary', {name: 'Filtered statistics'})).toBeInViewport({ratio: .98});
            await expect(page.getByTestId('open-finding').first()).toHaveAttribute('aria-current', 'true');
            const decisions = (await saved.boundingBox())!;
            expect((await scope.boundingBox())!.x).toBeGreaterThan(decisions.x + decisions.width);
            const list = (await page.getByTestId('vuln-list-scroll').boundingBox())!;
            expect(list.x + list.width).toBeLessThan((await inspector.boundingBox())!.x);
            expect(await context.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
        });

        await inspector.getByRole('tab', {name: /Assessment/}).click();
        const rationale = inspector.locator('#analysis-details-textarea');
        await rationale.fill('Temporary review draft.');
        await inspector.getByRole('tab', {name: /Context/}).click();
        await expect(saved).not.toContainText('Temporary review draft.');
        await inspector.getByRole('tab', {name: /Assessment/}).click();
        await expect(rationale).toHaveValue('Temporary review draft.');
        await page.getByRole('button', {name: /Back to findings/}).click();
        await page.getByRole('button', {name: 'Stay', exact: true}).click();
        await expect(rationale).toHaveValue('Temporary review draft.');
        await page.getByRole('button', {name: /Back to findings/}).click();
        await page.getByRole('button', {name: 'Discard', exact: true}).click();
        await expect(page.getByTestId('open-finding')).toBeFocused();
    });

    for (const width of [430, 1440]) {
        test(`keeps team selection and assessment actions reachable at ${width}×560`, async ({ page }) => {
            await page.setViewportSize({ width, height: 560 });
            const inspector = await selectVulnerability(page);
            const nav = inspector.locator('[data-vuln-card-sticky-nav]');
            const edges = await nav.evaluate(bar => {
                const header = bar.closest('.vuln-card')!.querySelector('header')!.getBoundingClientRect();
                const tabs = bar.getBoundingClientRect();
                return [tabs.left - header.left, tabs.right - header.right];
            });
            for (const offset of edges) expect(Math.abs(offset)).toBeLessThanOrEqual(1);
            const description = inspector.getByTestId('advisory-description-text');
            await expect(description).toContainText('Paragraph 12 of the advisory');
            await description.evaluate(element => element.scrollIntoView({ block: 'end' }));
            // WebKit rounds the full-width edge at fractional CSS pixels.
            // Fractional browser scaling can leave a subpixel edge clipped.
            await expect(nav).toBeInViewport({ ratio: 0.99 });

            await nav.getByRole('tab', { name: /Assessment/ }).click();
            const team = inspector.getByTestId('review-team-tab').filter({ hasText: 'Security' });
            await team.scrollIntoViewIfNeeded();
            // Fractional browser scaling can leave a subpixel edge clipped.
            await expect(team).toBeInViewport({ ratio: 0.98 });
            await team.click();
            await expect(team).toHaveAttribute('aria-pressed', 'true');

            const rationale = inspector.locator('#analysis-details-textarea');
            await rationale.scrollIntoViewIfNeeded();
            await rationale.fill('Reviewed for Security.');
            await expect(rationale).toBeInViewport();
            await expect(nav.getByTestId('assessment-actions')).toBeInViewport({ ratio: 1 });
            await nav.getByRole('tab', { name: /Context/ }).click();
            await nav.getByRole('tab', { name: /Assessment/ }).click();
            await team.scrollIntoViewIfNeeded();
            await expect(team).toBeInViewport({ ratio: 0.98 });
            await expect(rationale).toHaveValue('Reviewed for Security.');
        });
    }

    test('shows every team in a compact card before and after opening the desktop inspector', async ({ page }) => {
        const teams = [
            'Application Security', 'Client Platform', 'Database Reliability', 'Embedded Systems',
            'Infrastructure', 'Release Engineering', 'Security', 'System Verification',
        ];
        const group = {
            ...workspaceGroup,
            tags: teams,
            affected_versions: workspaceGroup.affected_versions.map(version => ({
                ...version,
                components: version.components.map(component => ({ ...component, tags: teams })),
            })),
        };
        await mockGroupedVulnTask(page, { taskId: 'task-ws', groups: [group] });
        await page.route('**/api/tasks/task-ws/groups/*', route => route.fulfill(json(group)));

        const row = page.locator(`.vuln-card[data-group-id="${group.id}"]`);
        const tags = row.getByTestId('team-tag');
        await page.setViewportSize({ width: 430, height: 900 });
        await page.goto('/project/TestProject?awaiting_review=false');
        // A narrow list keeps the tags that fit and summarizes the remainder.
        await expect(tags.first()).toHaveText(teams[0]);
        const narrowSummary = row.getByTestId('team-tag-summary');
        await expect(narrowSummary).toHaveAttribute('aria-label', /Plus \d+ teams:/);
        // Font metrics decide how many tags fit, so derive the hidden teams from the visible ones.
        const visible = await row.getByTestId('team-tag').allTextContents();
        const hidden = teams.filter(team => !visible.includes(team));
        expect(visible.length + hidden.length).toBe(teams.length);
        expect(hidden.length).toBeGreaterThan(0);
        await expect(narrowSummary).toHaveAttribute('title', new RegExp(`${hidden[0]}.*${hidden.at(-1)}`));

        await page.setViewportSize({ width: 1440, height: 900 });
        await row.click();
        const inspector = page.getByTestId('vuln-detail-inspector');
        await inspector.getByRole('tab', { name: /Assessment/ }).click();
        await expect(inspector.getByTestId('review-team-tab')).toHaveText(teams);
        await expect(inspector.getByTestId('review-team-tab')).toHaveText(teams);
        await expect(inspector.locator('.vuln-header-teams').getByTestId('team-tag')).toHaveText(teams);
    });

    test('aligns the expanded advisory subtitle and keeps the source with the finding counts', async ({ page }) => {
        const group = {
            ...workspaceGroup, title: 'Both teams assessed; MCP submission ready for approval',
            mosaFoundBy: ['dependency-track'],
        };
        await mockGroupedVulnTask(page, { taskId: 'task-ws', groups: [group] });
        await page.route('**/api/tasks/task-ws/groups/*', route => route.fulfill(json(group)));
        const inspector = await selectVulnerability(page);
        const header = inspector.getByTestId('expanded-vulnerability-header');
        const subtitle = header.locator('.mosa-dialog-heading__subtitle');
        await expect(subtitle).toHaveText(group.title);
        await expect(header.getByRole('heading')).toHaveCount(1);
        await expect(header.locator('.vuln-header-finding-totals').getByTestId('found-by-marker')).toContainText('Dependency-Track');
        for (const width of [2560, 1920, 1440, 430, 390]) {
            await page.setViewportSize({ width, height: 900 });
            await expect(subtitle).toBeVisible();
            expect((await subtitle.boundingBox())!.x).toBeCloseTo((await header.getByTestId('vuln-primary-id').boundingBox())!.x);
            const actions = (await header.getByTestId('header-action-toolbar').boundingBox())!;
            const footer = (await header.locator('.vuln-header-finding-totals').boundingBox())!;
            const metrics = (await header.getByTestId('header-cvss-block').boundingBox())!;
            if (metrics.y >= actions.y + actions.height) {
                expect(metrics.x + metrics.width).toBeCloseTo(actions.x + actions.width, 0);
            } else {
                expect(metrics.x + metrics.width).toBeLessThanOrEqual(actions.x);
            }
            expect(await header.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
        }
    });

    test('keeps the full ID and the severity comparison readable beside the inspector', async ({ page }) => {
        await page.clock.setFixedTime(new Date('2026-11-26T12:00:00Z'));
        const published = Date.UTC(2024, 4, 20);
        const attributed = Date.UTC(2026, 2, 14);
        const group = {
            ...workspaceGroup,
            original_severity: 'CRITICAL',
            rescored_cvss: 5.4,
            affected_versions: workspaceGroup.affected_versions.map(version => ({
                ...version,
                components: version.components.map(finding => ({ ...finding, published_ms: published, attributed_on: attributed })),
            })),
            list_metadata: {
                assessed_teams: ['Security'], mcp_assessment_teams: ['Security'],
                cutoff_dates: { published: { by_version: { '2.0': [published, published] }, unknown: [] } },
            },
        };
        await mockGroupedVulnTask(page, { taskId: 'task-ws', groups: [group] });
        await page.route('**/api/tasks/task-ws/groups/*', route => route.fulfill(json(group)));
        await page.setViewportSize({ width: 1440, height: 900 });
        const inspector = await selectVulnerability(page);
        const row = page.locator(`.vuln-card[data-group-id="${group.id}"]`);
        await page.getByRole('button', {name: /Back to findings/}).click();
        await expect(row.getByTestId('vuln-primary-id')).toHaveText(group.id);
        await expect(row.getByTestId('vuln-primary-id')).toBeInViewport({ ratio: 1 });
        await expect(row.getByTestId('severity-badge')).toHaveText('Critical');
        await expect(row.getByTestId('rescored-severity-badge')).toHaveText('Medium');
        await expect(row.getByTestId('team-mcp')).toHaveText('MCP');
        const listDates = row.getByTestId('vulnerability-dates');
        await expect(listDates.getByTitle('Published 2024-05-20')).toHaveAttribute('aria-label', 'Published 2y');
        await expect(listDates.getByTitle('Discovered 2026-03-14')).toHaveAttribute('aria-label', 'Discovered 8mo');
        await expect(listDates.getByTitle('Published 2024-05-20').locator('svg[aria-hidden="true"]')).toBeVisible();
        await expect(listDates.getByTitle('Discovered 2026-03-14').locator('svg[aria-hidden="true"]')).toBeVisible();
        await expect(row.getByTestId('header-cvss-block').locator('dt')).toHaveText(['Status', 'Effective verdict', 'Flags', 'Original severity', 'Current severity']);
        await expect(row.locator('.vuln-severity-arrow')).toBeHidden();
        await expect(row.getByTestId('rescore-indicator')).toBeVisible();
        const rowBounds = (await row.boundingBox())!;
        const findingMeta = (await row.locator('.vuln-header-finding-meta').boundingBox())!;
        expect(rowBounds.x + rowBounds.width - findingMeta.x - findingMeta.width).toBeLessThanOrEqual(12);
        await expect(row.locator('.vuln-header-finding-meta').getByTestId('vulnerability-dates')).toBeVisible();

        await row.click();
        const header = inspector.getByTestId('expanded-vulnerability-header');
        await expect(header).toHaveAttribute('data-header-layout', 'full');
        await expect(header.getByTestId('vuln-primary-id')).toHaveText(group.id);
        await expect(header.getByTestId('vuln-primary-id')).toHaveAttribute('title', 'Copy vulnerability ID');
        await expect(header.getByTestId('header-cvss-block')).toBeVisible();
        await expect(header.getByTestId('current-severity-rail')).toHaveCount(0);
        await expect(header.getByTestId('vulnerability-dates')).toBeVisible();
        await expect(header.getByRole('button', { name: 'Close details' })).toBeVisible();
        await expect(header).toHaveAttribute('data-header-layout', 'full');
        await expect(header.getByTestId('header-cvss-block').locator('dt'))
            .toHaveText(['Status', 'Effective verdict', 'Flags', 'Original severity', 'Current severity']);
        await expect(header.getByTestId('rescored-value-badge')).toHaveText('5.4');
        const detailDates = header.getByTestId('vulnerability-dates');
        await expect(detailDates.getByTitle('Published 2024-05-20')).toHaveAttribute('aria-label', 'Published 2y');
        await expect(detailDates.getByTitle('Discovered 2026-03-14')).toHaveAttribute('aria-label', 'Discovered 8mo');
        const originalScore = header.getByTestId('base-score-value');
        const currentScore = header.getByTestId('rescored-value-badge');
        const originalBounds = (await originalScore.boundingBox())!;
        const currentBounds = (await currentScore.boundingBox())!;
        expect(currentBounds.y).toBeCloseTo(originalBounds.y);
        await expect(originalScore).toHaveCSS('color', await header.getByTestId('severity-badge').evaluate(el => getComputedStyle(el).color));
        await expect(currentScore).toHaveCSS('color', await header.getByTestId('rescored-severity-badge').evaluate(el => getComputedStyle(el).color));
        await expect(header.getByTestId('rescored-severity-badge')).toHaveText('Medium');
        await page.getByRole('button', {name: /Back to findings/}).click();

        await row.hover();
        await expect(row).toHaveCSS('filter', 'none');
    });

    for (const theme of ['dark', 'light']) {
        test(`distinguishes expected assessment differences from ordinary panels in ${theme} mode`, async ({ page }) => {
            await page.addInitScript(value => localStorage.setItem('mosa_theme', value), theme);
            const details = '--- [Team: General] [State: NOT_AFFECTED] [Assessed By: rita] [Justification: CODE_NOT_PRESENT] ---\nNot shipped.';
            const group = { ...workspaceGroup, affected_versions: workspaceGroup.affected_versions.map((version, index) => ({
                ...version, components: [component({ finding_uuid: `neutral-${index}`, component_uuid: `neutral-component-${index}`,
                    analysis_details: index ? `[Rescored: 5.0] [Rescored Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L]\n\n${details}` : details })],
            })) };
            await mockGroupedVulnTask(page, { taskId: 'task-ws', groups: [group] });
            await page.route('**/api/tasks/task-ws/groups/*', route => route.fulfill(json(group)));
            await page.route('**/api/assessments/details', route => route.fulfill(json([])));
            await page.setViewportSize({ width: 1440, height: 900 });
            const inspector = await selectVulnerability(page);
            const notice = inspector.getByTestId('assessment-attention');
            await expect(notice).toHaveAttribute('data-inconsistent', 'false');
            await expect(notice).toContainText('Assessments differ between findings');
            const section = inspector.getByTestId('advisory-pane');
            expect(await notice.evaluate(el => getComputedStyle(el).backgroundColor))
                .not.toEqual(await section.evaluate(el => getComputedStyle(el).backgroundColor));
            await expect(notice).toHaveCSS('border-top-left-radius', '10px');
        });

        test(`keeps card comparisons and inset panels readable in ${theme} mode`, async ({ page }) => {
            const errors = collectConsoleErrors(page);
            await page.addInitScript(value => localStorage.setItem('mosa_theme', value), theme);
            const group = { ...workspaceGroup, rescored_cvss: 0, list_metadata: {
                lifecycle: 'NEEDS_APPROVAL', technical_state: 'NOT_AFFECTED', is_pending: true,
                is_approval_ready: true, covers_all_teams: true, assessed_teams: ['Security'],
            } };
            await mockGroupedVulnTask(page, { taskId: 'task-ws', groups: [group] });
            await page.route('**/api/tasks/task-ws/groups/*', route => route.fulfill({ json: group }));
            await page.setViewportSize({ width: 320, height: 900 });
            await page.goto('/project/TestProject?awaiting_review=false');
            for (const width of [320, 390, 1440, 1800]) {
                await page.setViewportSize({ width, height: 900 });
                await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
                expect(await page.locator('#app').evaluate(el => getComputedStyle(el).backgroundImage)).toContain('radial-gradient');
                const toolbarCorners = await page.getByTestId('project-toolbar').evaluate(el => {
                    const back = getComputedStyle(el, '::after');
                    return [back.borderTopLeftRadius, back.borderTopRightRadius, back.borderBottomRightRadius, back.borderBottomLeftRadius];
                });
                expect(toolbarCorners).toEqual(['10px', '10px', '10px', '10px']);
                const row = page.locator(`.vuln-card[data-group-id="${group.id}"]`);
                const status = row.getByTestId('lifecycle-badge');
                await expect(status).toHaveText('Ready for approval');
                expect(await status.evaluate(el => {
                    const range = document.createRange(); range.selectNodeContents(el);
                    return range.getClientRects().length;
                })).toBe(1);
                await expect(row.getByTestId('current-severity-rail')).toHaveText('INFO');
                await expect(row.getByTestId('rescored-value-badge')).toHaveText('0.0');
                await expect(row.getByTestId('assessed-corner')).toHaveCount(0);
                const bounds = (await row.boundingBox())!;
                for (const part of [row.locator('.vuln-header-original-severity'), row.locator('.vuln-header-current-severity'), row.getByTestId('instance-count'), row.getByTestId('reload-vulnerability')]) {
                    const box = (await part.boundingBox())!;
                    expect(box.x).toBeGreaterThanOrEqual(bounds.x);
                    expect(box.x + box.width).toBeLessThanOrEqual(bounds.x + bounds.width);
                }
            }
            // Actual nested content, rather than a synthetic swatch, must retain
            // its inset shading while the peer list/detail cards keep base glass.
            await page.setViewportSize({ width: 1440, height: 900 });
            await page.locator(`.vuln-card[data-group-id="${group.id}"]`).click();
            const selected = page.locator(`.vuln-row-selected[data-group-id="${group.id}"]`);
            const selectionFrame = await selected.evaluate(el => {
                const frame = getComputedStyle(el, '::after');
                return [frame.borderTopWidth, frame.borderRightWidth, frame.borderBottomWidth, frame.borderLeftWidth];
            });
            expect(selectionFrame).toEqual(['2px', '2px', '2px', '2px']);
            const inspector = page.getByTestId('vuln-detail-inspector');
            await expect(inspector.getByRole('tab', { name: /Context/ })).toBeVisible();
            const card = inspector.locator('.vuln-card').first();
            const nested = inspector.getByTestId('advisory-pane');
            await expect(nested).toBeVisible();
            await expect(nested.getByTestId('advisory-description-text')).toBeVisible();
            await expect(card.getByTestId('assessment-attention')).toBeVisible();
            await expect(nested).toHaveCSS('box-shadow', 'none');
            await inspector.getByTestId('assessment-more-button').click();
            const menu = inspector.getByTestId('assessment-more-menu');
            await expect(menu).toBeVisible();
            expect(errors).toEqual([]);
        });
    }

    test('keeps the advisory on its own tab and the selected assessment in its editor', async ({ page }) => {
        const errors = collectConsoleErrors(page);
        await page.setViewportSize({ width: 1440, height: 900 });
        const inspector = await selectVulnerability(page);

        const about = inspector.getByTestId('vuln-about');
        await expect(about).toBeVisible();
        await expect(inspector.getByText('Parser vulnerability', { exact: true })).toHaveCount(1);
        const description = inspector.getByTestId('advisory-description-text');
        await expect(description).toContainText('Paragraph 1 of the advisory.');
        await expect(description).toContainText('Paragraph 12');
        expect(await description.evaluate(element => element.scrollHeight <= element.clientHeight + 1)).toBe(true);
        await expect(about.getByTestId('vuln-about-cwe')).toContainText('CWE-125');
        await expect(about.getByTestId('vuln-about-cwe')).toHaveAttribute('title', /Out-of-bounds Read/);
        await expect(about.getByTestId('vuln-about-fix')).toContainText('Upgrade the parser to 3.0.');
        await expect(about.getByTestId('vuln-about-attack')).toContainText('network, low complexity, no privileges, no user interaction');
        await inspector.getByRole('tab', { name: /Context/ }).click();
        await expect(inspector.getByRole('complementary', { name: 'Finding scope and approval' })).toContainText('Project versions');
        await inspector.getByRole('tab', { name: /Assessment/ }).click();
        const editor = inspector.getByTestId('assessment-decision-section');
        await expect(editor).toBeInViewport();
        await expect(editor.getByTestId('assessment-scope')).toBeVisible();
        await expect(editor.getByTestId('vuln-about')).toHaveCount(0);
        expect(errors).toEqual([]);
    });

    test('a reviewer switches team to Global and back with a team filter and an edited draft', async ({ page }) => {
        const errors = collectConsoleErrors(page);
        await page.setViewportSize({ width: 1440, height: 900 });
        await page.goto('/project/TestProject?teams=Security');
        const row = page.locator(`.vuln-card[data-group-id="${workspaceGroup.id}"]`);
        await expect(row).toBeVisible({ timeout: 20000 });
        await row.click();
        const inspector = page.getByTestId('vuln-detail-inspector');
        await inspector.getByRole('tab', { name: /Assessment/ }).click();

        const scope = inspector.getByTestId('assessment-scope');
        const globalTab = scope.getByRole('button', { name: 'Global', exact: true });
        const teamTab = scope.getByTestId('review-team-tab').filter({ hasText: 'Security' });
        // The team filter preselects its team on first open.
        await expect(teamTab).toHaveAttribute('aria-pressed', 'true');
        const details = inspector.locator('#analysis-details-textarea');
        await details.fill('Security draft.');

        await globalTab.click();
        await expect(globalTab).toHaveAttribute('aria-pressed', 'true');
        await expect(inspector.getByTestId('global-cvss-rescoring')).toBeVisible();
        await expect(details).not.toHaveValue('Security draft.');
        // It stays there: no snap back after a moment, nor after another tab.
        await page.waitForTimeout(300);
        await expect(globalTab).toHaveAttribute('aria-pressed', 'true');
        await inspector.getByRole('tab', { name: /Context/ }).click();
        await inspector.getByRole('tab', { name: /Assessment/ }).click();
        await expect(globalTab).toHaveAttribute('aria-pressed', 'true');

        await page.setViewportSize({width: 390, height: 844});
        const workspace = inspector;
        // Back to the team: its draft is kept.
        await workspace.getByTestId('assessment-scope').getByTestId('review-team-tab').filter({ hasText: 'Security' }).click();
        await expect(workspace.locator('#analysis-details-textarea')).toHaveValue('Security draft.');
        expect(errors).toEqual([]);
    });

    test('shows every CVSS vector and metric without clipping across desktop widths', async ({ page }) => {
        await page.setViewportSize({ width: 1280, height: 1000 });
        const inspector = await selectVulnerability(page);
        await inspector.getByRole('tab', { name: /Assessment/ }).click();
        // The stored assessment has loaded into the form before the edit.
        await expect(inspector.locator('#analysis-details-textarea')).toHaveValue('The parser is not shipped.');
        await inspector.locator('#cvss-vector-input')
            .fill('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:L/MAC:H/MPR:H/MUI:R/MC:L/MI:L/CR:H/IR:M/AR:L');

        const display = inspector.getByTestId('cvss-vector-display');
        await expect(display).toBeVisible();
        for (const width of [1280, 1440, 1920]) {
            await test.step(`Check the vector at ${width}px`, async () => {
                await page.setViewportSize({ width, height: 1000 });
                await expect.poll(() => display.evaluate(element => {
                    const box = element.getBoundingClientRect();
                    const rows = element.querySelectorAll('[data-testid="cvss-vector-row"]');
                    const sections = element.querySelectorAll('[data-testid="cvss-metric-section"]');
                    return {
                        rows: rows.length, sections: sections.length,
                        displayOverflows: element.scrollWidth > element.clientWidth + 1,
                        overflowingRows: [...rows].filter(row => row.scrollWidth > row.clientWidth + 1).length,
                        clippedSections: [...sections].filter(section => {
                            const inner = section.getBoundingClientRect();
                            return inner.left < box.left - 1 || inner.right > box.right + 1;
                        }).length,
                    };
                })).toEqual({ rows: 2, sections: 2, displayOverflows: false, overflowingRows: 0, clippedSections: 0 });
            });
        }
    });

    test('keeps statistics scoped to the backlog and fits both scoring tools to the review pane', async ({page}) => {
        await page.setViewportSize({width: 1800, height: 1000});
        await page.goto('/project/TestProject?awaiting_review=false');
        const leftSidebar = page.getByRole('complementary', {name: 'Finding filters'});
        const rightSidebar = page.getByRole('complementary', {name: 'Filtered statistics'});
        await expect(leftSidebar).toBeVisible();
        await expect(rightSidebar).toBeInViewport({ratio: .98});
        await expect(leftSidebar.getByRole('tablist')).toHaveCount(0);
        await expect(rightSidebar.getByRole('tablist')).toHaveCount(0);
        await expect(rightSidebar.getByTestId('stats-sidebar-results').locator(':scope > h3')).toHaveText('Filtered statistics');
        await expect(rightSidebar.getByTestId('stats-sidebar-summary')).not.toContainText('Filtered statistics');
        await expect(rightSidebar.getByTestId('stats-sidebar-summary')).toContainText('1 vulnerability');
        const [filtersBox, resultsBox] = await leftSidebar.or(rightSidebar).evaluateAll(sidebars =>
            sidebars.map(sidebar => {
                const { width, height, y } = sidebar.getBoundingClientRect();
                return { width, height, y };
            }),
        );
        expect(resultsBox).toEqual(filtersBox);
        await page.locator(`.vuln-card[data-group-id="${workspaceGroup.id}"]`).click();
        const inspector = page.getByTestId('vuln-detail-inspector');
        const rail = page.getByRole('complementary', {name: 'Filtered statistics'});
        await expect(rail.getByTestId('stats-sidebar-summary')).toContainText('1 vulnerability');
        expect((await rail.boundingBox())!.x).toBeGreaterThanOrEqual((await inspector.boundingBox())!.x + (await inspector.boundingBox())!.width);
        await page.getByTestId('review-backlog-heading').getByRole('button', {name: 'Filters'}).click();
        await expect(page.getByRole('tab', {name: 'Results', exact: true})).toHaveCount(0);
        await page.getByRole('button', {name: 'Close filters', exact: true}).last().click();
        await inspector.getByRole('tab', {name: /Assessment/}).click();
        const cvss = inspector.getByTestId('cvss-tool');
        const ssvc = inspector.getByTestId('ssvc-calculator');
        const left = (await cvss.boundingBox())!;
        const right = (await ssvc.boundingBox())!;
        expect(Math.abs(right.y - left.y)).toBeLessThan(2);
        expect(right.x).toBeGreaterThan(left.x + left.width);
        await page.setViewportSize({width: 390, height: 844});
        await expect(rail).toHaveCount(0);
        const top = (await cvss.boundingBox())!;
        expect((await ssvc.boundingBox())!.y).toBeGreaterThan(top.y + top.height);
        await inspector.getByRole('tab', {name: /Context/}).click();
        await page.getByRole('navigation', {name: 'Finding navigation'}).getByRole('button', {name: 'Statistics'}).click();
        await expect(page.getByRole('tab', {name: 'Results'})).toHaveAttribute('aria-selected', 'true');
        await expect(page.getByTestId('stats-sidebar-summary')).toBeVisible();
    });

    test('lines up the CVSS metric groups that sit side by side', async ({ page }) => {
        // One CVSS 4.0 vector: narrow tables under long group titles.
        const group40 = { ...workspaceGroup, cvss_vector: 'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N' };
        await mockGroupedVulnTask(page, { taskId: 'task-ws', groups: [group40] });
        await page.route('**/api/tasks/task-ws/groups/*', route => route.fulfill(json(group40)));
        await page.setViewportSize({ width: 1280, height: 1000 });
        const inspector = await selectVulnerability(page);
        await inspector.getByRole('tab', { name: /Assessment/ }).click();

        const display = inspector.getByTestId('cvss-vector-display');
        await expect(display.getByTestId('cvss-vector-row')).toHaveCount(1);
        await display.scrollIntoViewIfNeeded();
        const sections = await display.getByTestId('cvss-metric-section').all();
        expect(sections.length).toBe(3);
        // Groups on one line share their header row, so the cells line up.
        const headerTops = new Map<number, number[]>();
        for (const section of sections) {
            const top = Math.round((await section.boundingBox())!.y);
            const header = Math.round((await section.locator('thead').boundingBox())!.y);
            headerTops.set(top, [...(headerTops.get(top) || []), header]);
        }
        for (const headers of headerTops.values()) {
            expect(Math.max(...headers) - Math.min(...headers)).toBeLessThanOrEqual(1);
        }
    });

    test('keeps the selected team and unsaved rationale across responsive inspector moves', async ({ page }) => {
        const errors = collectConsoleErrors(page);
        await page.setViewportSize({ width: 1280, height: 900 });
        const inspector = await selectVulnerability(page);
        await inspector.getByRole('tab', { name: /Assessment/ }).click();
        const team = inspector.getByTestId('review-team-tab').filter({ hasText: 'Security' });
        await team.click();
        const details = inspector.locator('#analysis-details-textarea');
        await details.fill('Security rationale survives a viewport change.');
        // DOM identity also catches remounts that restore only a few fields.
        await details.evaluate(element => { element.setAttribute('data-resize-draft', 'original'); });
        for (const width of [1600, 430, 1600]) {
            await page.setViewportSize({ width, height: 900 });
            await expect(team).toHaveAttribute('aria-pressed', 'true');
            await expect(details).toHaveValue('Security rationale survives a viewport change.');
            await expect(details).toHaveAttribute('data-resize-draft', 'original');
        }
        expect(errors).toEqual([]);
    });

});
