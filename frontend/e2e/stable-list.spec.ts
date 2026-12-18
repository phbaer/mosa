import { test, expect, type Page } from '@playwright/test';
import { mockGroupedVulnTask } from './helpers/grouped-task';
import ssvcModel from '../../mosa/resources/ssvc/deployer-1.0.0.json' with { type: 'json' };

const makeGroup = (index: number) => {
    const id = `CVE-2026-${String(index).padStart(4, '0')}`;
    return {
        id,
        title: `${id} title`,
        description: `${id} description`,
        severity: 'HIGH',
        cvss: 9.9 - index / 100,
        tags: ['Core'],
        list_metadata: {
            lifecycle: 'NEEDS_APPROVAL',
            is_pending: true,
            is_approval_ready: true,
            is_open: true,
            technical_state: 'NOT_AFFECTED',
            dependency_relationship: 'DIRECT',
            assessed_teams: ['Core'],
        },
        affected_versions: [{
            project_name: 'TestProject',
            project_version: '1.0',
            project_uuid: 'p1',
            components: [{
                component_name: 'core-lib',
                component_version: '1.0',
                component_uuid: `c-${index}`,
                finding_uuid: `f-${index}`,
                vulnerability_uuid: `v-${index}`,
                analysis_state: 'NOT_AFFECTED',
                analysis_details: '--- [Team: Core] [State: NOT_AFFECTED] ---\nNot reachable.\n\n[Status: Pending Review]',
                tags: ['Core'],
            }],
        }],
    };
};

export async function mockProject(page: Page, groups: any[]) {
    await page.route('**/auth/me', route => route.fulfill({ json: { username: 'reviewer', role: 'REVIEWER' } }));
    await page.route('**/api/version', route => route.fulfill({ json: { version: '1.0.0', build: 'test' } }));
    await page.route('**/api/projects?name=TestProject', route => route.fulfill({
        json: [{ name: 'TestProject', uuid: 'p1', version: '1.0', classifier: 'APPLICATION' }],
    }));
    await page.route('**/api/tasks/group-vulns*', route => route.fulfill({ json: { task_id: 'task-stable' } }));
    await mockGroupedVulnTask(page, { taskId: 'task-stable', groups });
    await page.route('**/api/settings/mapping', route => route.fulfill({ json: { 'core-lib': 'Core' } }));
    await page.route('**/api/settings/rescore-rules', route => route.fulfill({ json: { transitions: [] } }));
    await page.addInitScript(() => {
        window.localStorage.setItem('mosa_last_seen_version', '1.0.0');
    });
}

const json = (body: unknown) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });

async function mockDetails(page: Page, groups: any[]) {
    const byId = new Map(groups.map(group => [group.id, group]));
    const findings = new Map(groups.flatMap(group => group.affected_versions[0].components.map((c: any) => [c.finding_uuid, c])));
    // The inspector loads the full group; registered last, so it wins.
    await page.route('**/api/tasks/task-stable/groups/*', route => {
        const id = decodeURIComponent(new URL(route.request().url()).pathname.split('/').pop() || '');
        return route.fulfill(json(byId.get(id)));
    });
    await page.route('**/api/assessments/details', async route => {
        const body = route.request().postDataJSON();
        await route.fulfill(json((body.instances || []).map((instance: any) => {
            const finding = findings.get(instance.finding_uuid);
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
    await page.route('**/api/ssvc/models', route => route.fulfill(json({ models: [ssvcModel] })));
    // The opened card looks the exploitation evidence up; nothing new.
    await page.route('**/api/ssvc/exploitation**', route => {
        const cves = new URL(route.request().url()).searchParams.getAll('cve');
        return route.fulfill(json({
            enabled: true, auto_fill: false, retry_after: 0, suggestion: null,
            sources: cves.flatMap(cve => [
                { source: 'CISA KEV', cve, url: '', status: 'unavailable', checked_at: null },
                { source: 'CISA Vulnrichment', cve, url: '', status: 'unavailable', checked_at: null },
            ]),
        }));
    });
    return { findings };
}

const listRequestsOf = (page: Page) => {
    const requests: string[] = [];
    page.on('request', request => {
        if (/\/api\/tasks\/task-stable\/groups(\?|$)/.test(request.url())) requests.push(request.url());
    });
    return requests;
};

const row = (page: Page, id: string) => page.locator(`.vuln-card[data-group-id="${id}"]`);
// Allow the scroll event, ResizeObserver and its virtual spacer updates to paint.
const waitForListPaint = (page: Page) => page.evaluate(() =>
    new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
const rowOffset = (page: Page, id: string) => row(page, id).evaluate(element => {
    const list = document.querySelector('[data-testid="vuln-list-scroll"]')!;
    return element.getBoundingClientRect().top - list.getBoundingClientRect().top;
});
// The n-th row inside the list viewport (the virtual window also renders
// rows above it, which a click would scroll into view).
const visibleRowId = (page: Page, n: number) => page.getByTestId('vuln-list-scroll').evaluate((list, index) => {
    const top = list.getBoundingClientRect().top;
    const rows = [...list.querySelectorAll<HTMLElement>('.vuln-card[data-group-id]')]
        .filter(element => element.getBoundingClientRect().top >= top);
    return rows[index]!.dataset.groupId!;
}, n);
const rowFitsList = async (page: Page, id: string, tolerance = 1) => {
    const card = await row(page, id).boundingBox();
    const list = await page.getByTestId('vuln-list-scroll').boundingBox();
    return !!card && !!list
        && card.y >= list.y - tolerance
        && card.y + card.height <= list.y + list.height + tolerance;
};

test.describe('Stable vulnerability list', () => {
    test('aligns wide card columns and reserves the assessed corner while team tags wrap', async ({ page }) => {
        const groups = Array.from({ length: 3 }, (_, index) => makeGroup(index));
        Object.assign(groups[1]!.list_metadata, { lifecycle: 'ASSESSED', is_pending: false, is_open: false, is_approval_ready: false });
        groups[1]!.affected_versions[0]!.components[0]!.analysis_details = '--- [Team: Core] [State: NOT_AFFECTED] ---\nNot reachable.';
        groups[2]!.tags = Array.from({ length: 16 }, (_, index) => `Long team name ${index}`);
        await mockProject(page, groups);
        await mockDetails(page, groups);
        await page.setViewportSize({ width: 2304, height: 1000 });
        await page.goto('/project/TestProject?awaiting_review=false');
        await expect(row(page, groups[2]!.id)).toBeVisible({ timeout: 30000 });
        let columns: number[] | undefined;
        let baseHeight = 0;
        for (const group of groups) {
            const card = row(page, group.id);
            const severityRail = (await card.getByTestId('current-severity-rail').boundingBox())!;
            const headerBounds = (await card.locator('.vuln-header').boundingBox())!;
            expect(severityRail.width).toBe(24);
            expect(headerBounds.x - severityRail.x - severityRail.width).toBeCloseTo(8);
            const cells = await card.getByTestId('header-cvss-block').locator(':scope > div').evaluateAll(items =>
                items.map(item => item.getBoundingClientRect()));
            expect(cells).toHaveLength(5);
            const positions = cells.map(cell => cell.x);
            for (const [index, cell] of cells.entries()) {
                expect(cell.y).toBeCloseTo(cells[0]!.y);
                if (index) expect(cell.x).toBeCloseTo(cells[index - 1]!.right);
                if (columns) expect(cell.x).toBeCloseTo(columns[index]!);
            }
            columns = positions;
            await expect(card.locator('.vuln-severity-arrow')).toBeHidden();
            await expect(card.getByTestId('header-cvss-block')).toHaveCSS('text-align', 'left');
            const height = (await card.boundingBox())!.height;
            expect(height).toBeLessThan(130);
            if (!baseHeight) baseHeight = height;
            if (group !== groups[2]) expect(Math.abs(height - baseHeight)).toBeLessThanOrEqual(4);
        }
        const assessed = row(page, groups[1]!.id);
        const corner = (await assessed.getByTestId('assessed-corner').boundingBox())!;
        const reload = (await assessed.getByTestId('reload-vulnerability').boundingBox())!;
        expect(reload.x + reload.width).toBeLessThanOrEqual(corner.x);
    });

    test('reaches the last card of a long variable-height list and reveals the selection on request', async ({ page }) => {
        test.setTimeout(Math.max(test.info().timeout, 60_000));
        const groups = Array.from({ length: 160 }, (_, index) => {
            const group = makeGroup(index);
            if (index % 3 === 0) group.tags = ['Core', 'Platform', 'Payments', 'Identity', 'Infrastructure', 'Security', 'Operations', 'Applications'];
            return group;
        });
        await mockProject(page, groups);
        await mockDetails(page, groups);
        await page.setViewportSize({ width: 1900, height: 1000 });
        await page.goto('/project/TestProject');
        await expect(row(page, groups[0]!.id)).toBeVisible({ timeout: 30000 });
        const scroller = page.getByTestId('vuln-list-scroll');
        for (const width of [1900, 1440]) {
            await page.setViewportSize({ width, height: 1000 });
            // Real scrolling takes control from any pending selection-layout correction.
            await scroller.hover();
            await page.mouse.wheel(0, 600);
            await expect.poll(async () => {
                await scroller.evaluate(el => { el.scrollTop = el.scrollHeight; });
                const last = row(page, groups.at(-1)!.id);
                if (!await last.count()) return false;
                const card = (await last.boundingBox())!, list = (await scroller.boundingBox())!;
                return card.y >= list.y && card.y + card.height <= list.y + list.height;
            }, { timeout: 20000 }).toBe(true);
            // End remains stable after ResizeObserver measures the final cards.
            await waitForListPaint(page);
            await expect.poll(() => rowFitsList(page, groups.at(-1)!.id)).toBe(true);
            const last = row(page, groups.at(-1)!.id);
            await last.click();
            await expect(page.getByTestId('finding-review-workspace')).toBeVisible();
            await page.getByRole('button', {name: /Back to findings/}).click();
            await expect.poll(() => rowFitsList(page, groups.at(-1)!.id)).toBe(true);

        }
    });

    test('selecting a vulnerability neither reloads nor scrolls the list', async ({ page }) => {
        test.setTimeout(Math.max(test.info().timeout, 60_000));
        const groups = Array.from({ length: 40 }, (_, index) => makeGroup(index));
        await mockProject(page, groups);
        await mockDetails(page, groups);
        await page.setViewportSize({ width: 1900, height: 1000 });
        const requests = listRequestsOf(page);
        await page.goto('/project/TestProject');
        await expect(row(page, 'CVE-2026-0000')).toBeVisible({ timeout: 30000 });

        await page.getByTestId('vuln-list-scroll').evaluate(element => { element.scrollTop = 1200; });
        await waitForListPaint(page);
        const before = requests.length;
        const targetId = await visibleRowId(page, 2);
        const target = row(page, targetId);
        const targetOffset = await rowOffset(page, targetId);
        await target.click({ position: { x: 20, y: 20 } });
        await expect(target).toHaveAttribute('aria-selected', 'true');
        await expect(page).toHaveURL(new RegExp(`vuln=${targetId}`));
        // The list can change its virtual spacer height as cards reflow. Keep
        // the selected card at the same viewport position rather than comparing
        // scrollTop, which varies across browser engines for the same layout.
        const other = page.getByTestId('open-finding').filter({hasNotText: targetId}).first();
        const otherId = await other.locator('strong').innerText();
        await row(page, otherId).getByTestId('open-finding').click();
        await expect(page).toHaveURL(new RegExp(`vuln=${otherId}`));
        await row(page, targetId).getByTestId('open-finding').click();
        const navigation = page.getByRole('navigation', {name: 'Finding navigation'});
        await navigation.getByRole('button', {name: 'Next', exact: true}).click();
        await expect(page).not.toHaveURL(new RegExp(`vuln=${targetId}`));
        await navigation.getByRole('button', {name: 'Previous', exact: true}).click();
        await expect(page).toHaveURL(new RegExp(`vuln=${targetId}`));
        await navigation.getByRole('button', {name: /Back to findings/}).click();
        const opener = target.getByRole('button', { name: `Open ${targetId}`, exact: true });
        await expect(opener).toBeFocused();
        await expect(opener).toHaveText(targetId);
        await expect.poll(async () => Math.abs(await rowOffset(page, targetId) - targetOffset), {
            message: 'Selecting a card should not jump the list to another position',
        }).toBeLessThanOrEqual(24);
        await opener.press('Enter');
        await expect(page.getByTestId('vuln-detail-inspector')).toBeVisible();
        await expect(page).toHaveURL(new RegExp(`vuln=${targetId}`));
        expect(requests.slice(before)).toEqual([]);
    });

    test('the open finding starts level with the backlog list', async ({ page }) => {
        test.setTimeout(Math.max(test.info().timeout, 60_000));
        const groups = Array.from({ length: 12 }, (_, index) => makeGroup(index));
        await mockProject(page, groups);
        await mockDetails(page, groups);
        const top = async (locator: ReturnType<Page['locator']>) => (await locator.boundingBox())!.y;
        // With the statistics rail beside the finding, and without it.
        for (const width of [2304, 1500]) {
            await page.setViewportSize({ width, height: 1000 });
            await page.goto('/project/TestProject?vuln=CVE-2026-0000');
            const inspector = page.getByTestId('vuln-detail-inspector');
            await expect(inspector).toBeVisible({ timeout: 30000 });
            await expect(page.getByTestId('review-backlog-heading')).toBeVisible();
            const firstCard = page.getByTestId('vuln-list-scroll').locator('.vuln-card[data-group-id]').first();
            await expect(firstCard).toBeVisible();
            // The two boxes start on one line, and so do the rows above them.
            expect(Math.abs(await top(inspector) - await top(firstCard)), `boxes at ${width}px`).toBeLessThanOrEqual(1);
            const heading = await page.getByTestId('review-backlog-heading').boundingBox();
            const navigation = await page.getByRole('navigation', { name: 'Finding navigation' }).boundingBox();
            expect(Math.abs(heading!.y - navigation!.y), `rows at ${width}px`).toBeLessThanOrEqual(1);
            expect(Math.abs(heading!.height - navigation!.height), `row heights at ${width}px`).toBeLessThanOrEqual(1);
            // They also end on one line, with the statistics beside them where it is shown.
            const bottom = async (locator: ReturnType<Page['locator']>) => {
                const box = (await locator.boundingBox())!;
                return box.y + box.height;
            };
            const findingBottom = await bottom(inspector);
            expect(Math.abs(await bottom(page.getByTestId('vuln-list-scroll')) - findingBottom), `list end at ${width}px`).toBeLessThanOrEqual(1);
            const statistics = page.locator('.statistics-rail');
            if (width === 2304) await expect(statistics).toBeVisible();
            if (await statistics.count()) {
                expect(Math.abs(await bottom(statistics) - findingBottom), `statistics end at ${width}px`).toBeLessThanOrEqual(1);
            }
        }
    });

    test('approving in Awaiting review selects the next vulnerability in place', async ({ page }) => {
        const groups = Array.from({ length: 30 }, (_, index) => makeGroup(index));
        await mockProject(page, groups);
        const { findings } = await mockDetails(page, groups);
        // The approval clears the pending status: the vulnerability leaves
        // the Awaiting review list.
        await page.route('**/api/assessment', async route => {
            const payload = route.request().postDataJSON();
            for (const instance of payload.instances || []) {
                const group = groups.find(entry => entry.affected_versions[0].components[0].finding_uuid === instance.finding_uuid);
                if (group) Object.assign(group.list_metadata, { lifecycle: 'ASSESSED', is_pending: false, is_approval_ready: false, is_open: false });
                const finding = findings.get(instance.finding_uuid);
                if (finding) finding.analysis_details = '--- [Team: Core] [State: NOT_AFFECTED] ---\nNot reachable.';
            }
            await route.fulfill(json((payload.instances || []).map((instance: any) => ({
                status: 'success', uuid: instance.finding_uuid, new_state: payload.state || 'NOT_AFFECTED',
                new_details: payload.details || '', revision: 2,
            }))));
        });
        await page.setViewportSize({ width: 1900, height: 1000 });
        await page.goto('/project/TestProject?awaiting_review=true');
        await expect(row(page, 'CVE-2026-0000')).toBeVisible({ timeout: 30000 });

        await page.getByTestId('vuln-list-scroll').evaluate(element => { element.scrollTop = 600; });
        await waitForListPaint(page);
        const selectedId = await visibleRowId(page, 2);
        const selected = row(page, selectedId);
        const nextId = `CVE-2026-${String(Number(selectedId.slice(-4)) + 1).padStart(4, '0')}`;
        await selected.click({ position: { x: 20, y: 20 } });
        await expect(selected).toHaveAttribute('aria-selected', 'true');

        const inspector = page.getByTestId('vuln-detail-inspector');
        await inspector.getByRole('tab', {name: /Assessment/}).click();
        const approve = inspector.getByTestId('assessment-approve-button');
        await expect(approve).toBeVisible({ timeout: 15000 });
        await expect(approve).toBeEnabled({ timeout: 10000 });
        await approve.click();
        await expect(approve).toHaveText('Confirm approval');
        await expect(approve).toBeEnabled({ timeout: 10000 });
        const offset = await rowOffset(page, selectedId);
        await approve.click();

        await expect(row(page, selectedId)).toHaveCount(0, { timeout: 15000 });
        await expect(row(page, nextId)).toHaveAttribute('aria-selected', 'true', { timeout: 10000 });
        await expect(page).toHaveURL(new RegExp(`vuln=${nextId}`));
        await expect(inspector.getByTestId('approval-confirmation')).toHaveCount(0);
        await expect(inspector.getByTestId('assessment-approve-button')).not.toHaveText('Confirm approval');
        await expect(page.getByTestId('list-announcement')).toHaveText(`${selectedId} left the list; selected ${nextId}, the next vulnerability.`);
        await expect.poll(async () => Math.abs(await rowOffset(page, nextId) - offset)).toBeLessThanOrEqual(4);
    });
});
