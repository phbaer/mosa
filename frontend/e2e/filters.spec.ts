import { test, expect, type Page } from '@playwright/test';
import { mockGroupedVulnTask } from './helpers/grouped-task';
import { routeMappingTeams } from './helpers/mapping-teams';

const finding = (id: string, team: string) => ({
    project_name: 'TestProject',
    project_version: '1.0',
    project_uuid: 'p1',
    components: [{
        component_name: `${team.toLowerCase()}-lib`,
        component_version: '1.0',
        component_uuid: `c-${id}`,
        finding_uuid: `f-${id}`,
        vulnerability_uuid: `v-${id}`,
        analysis_state: 'NOT_SET',
        tags: [team],
    }],
});

const group = (id: string, lifecycle: string, pending: boolean, cvss: number) => ({
    id,
    title: `${id} title`,
    description: `${id} description`,
    severity: 'HIGH',
    cvss,
    tags: ['Core'],
    list_metadata: {
        product_components: [id.endsWith('0001') || id.endsWith('0002') ? 'Gateway Module' : 'Worker Module'],
        lifecycle,
        is_pending: pending,
        is_approval_ready: pending && lifecycle === 'NEEDS_APPROVAL',
        is_open: lifecycle === 'OPEN' || pending,
        technical_state: lifecycle === 'OPEN' ? 'NOT_SET' : 'NOT_AFFECTED',
        dependency_relationship: 'DIRECT',
        assessed_teams: lifecycle === 'OPEN' ? [] : ['Core'],
    },
    affected_versions: [finding(id, 'Core')],
});

// A team's submission while another team is open (Incomplete), one ready for
// approval, one open and one approved.
const groups = [
    group('CVE-2026-0001', 'INCOMPLETE', true, 9.1),
    group('CVE-2026-0002', 'NEEDS_APPROVAL', true, 8.1),
    group('CVE-2026-0003', 'OPEN', false, 7.1),
    group('CVE-2026-0004', 'ASSESSED', false, 6.1),
];

async function mockShell(page: Page) {
    await page.route('**/auth/me', route => route.fulfill({ json: { username: 'reviewer', role: 'REVIEWER' } }));
    await page.route('**/api/version', route => route.fulfill({ json: { version: '1.0.0', build: 'test' } }));
    await page.route('**/api/projects?name=TestProject', route => route.fulfill({
        json: [{ name: 'TestProject', uuid: 'p1', version: '1.0', classifier: 'APPLICATION' }],
    }));
    await page.route('**/api/tasks/group-vulns*', route => route.fulfill({ json: { task_id: 'task-filters' } }));
    await mockGroupedVulnTask(page, { taskId: 'task-filters', groups });
    await page.route('**/api/settings/mapping', route => route.fulfill({ json: { 'core-lib': 'Core' } }));
    await routeMappingTeams(page, { 'core-lib': 'Core' });
    await page.route('**/api/cache-status', route => route.fulfill({ json: { fully_cached: true } }));
    await page.route('**/api/settings/rescore-rules', route => route.fulfill({ json: { transitions: [] } }));
    await page.addInitScript(() => {
        window.localStorage.setItem('mosa_last_seen_version', '1.0.0');
    });
}

const cards = (page: Page) => page.locator('.vuln-card');
const cardIds = async (page: Page) => (await cards(page).allTextContents())
    .map(text => text.match(/CVE-\d{4}-\d{4}/)?.[0])
    .filter(Boolean)
    .sort();

test.describe('Project filters', () => {
    test('previews ORed release ranges, combines exact releases, and restores the scope', async ({ page }) => {
        const releases = ['5.9.9', '6.15.5', '6.15.6', '6.15.10', '7.0.0', '7.1.0', '7.1.1'];
        const findings = releases.map((release, index) => {
            const id = `CVE-2026-01${String(index).padStart(2, '0')}`;
            return { ...group(id, 'OPEN', false, 7), affected_versions: [
                { ...finding(id, 'Core'), project_version: release, project_uuid: `p${index}` },
            ] };
        });
        await page.route('**/api/projects?name=TestProject', route => route.fulfill({
            json: releases.map((version, index) => ({ name: 'TestProject', uuid: `p${index}`, version })),
        }));
        await mockGroupedVulnTask(page, { taskId: 'task-filters', groups: findings });
        await page.goto('/project/TestProject?awaiting_review=false');
        await expect(cards(page)).toHaveCount(releases.length);

        const picker = page.getByTestId('stats-sidebar').getByTestId('version-filter');
        await picker.getByRole('button', { name: 'Add range' }).click();
        await picker.getByRole('textbox', { name: 'Version range' }).fill('>7.1.0 <=5.9.9');
        await expect(picker.getByRole('button', { name: 'Apply range' })).toBeDisabled();
        const preview = picker.getByRole('list', { name: 'Matching project releases' });
        await picker.getByRole('textbox', { name: 'Version range' }).fill('>7.1.0 OR <=5.9.9');
        await expect(preview.getByRole('listitem')).toHaveText(['7.1.1', '5.9.9']);
        await picker.getByRole('button', { name: 'Apply ranges', exact: true }).click();
        await expect(cards(page)).toHaveCount(2);
        await picker.getByRole('button', { name: 'Remove range >7.1.0' }).click();
        await picker.getByRole('button', { name: 'Remove range <=5.9.9' }).click();
        await expect(cards(page)).toHaveCount(releases.length);

        await picker.getByRole('button', { name: 'Add range' }).click();
        await picker.getByRole('textbox', { name: 'Version range' }).fill('<=6.15.6 <=7.1.0');
        await expect(preview.getByRole('listitem')).toHaveText(['6.15.6', '6.15.5', '5.9.9']);
        await expect(picker.getByRole('button', { name: 'Apply range' })).toBeEnabled();
        await picker.getByRole('textbox', { name: 'Version range' }).fill('>=6.0.0 <=6.15.6');
        await expect(preview.getByRole('listitem')).toHaveText(['6.15.6', '6.15.5']);
        await expect(cards(page)).toHaveCount(releases.length);
        await picker.getByRole('button', { name: 'Apply range' }).click();
        await expect(cards(page)).toHaveCount(2);

        await picker.getByRole('button', { name: 'Add range' }).click();
        await picker.getByRole('textbox', { name: 'Version range' }).fill('>7.0.0 <7.1.1');
        await expect(preview.getByRole('listitem')).toHaveText(['7.1.0']);
        await picker.getByRole('button', { name: 'Apply range' }).click();
        await expect(cards(page)).toHaveCount(3);

        await picker.getByRole('button', { name: 'Project versions' }).click();
        await page.getByRole('option', { name: '5.9.9' }).click();
        await expect(cards(page)).toHaveCount(4);
        await expect.poll(() => new URL(page.url()).searchParams.get('versions')).toBe('5.9.9');
        await expect.poll(() => new URL(page.url()).searchParams.getAll('version_ranges')).toHaveLength(2);
        await page.reload();
        await expect(cards(page)).toHaveCount(4);
        await expect.poll(() => cardIds(page)).toEqual([0, 1, 2, 5].map(i => findings[i]!.id));
        await picker.getByRole('button', { name: 'Remove range >7.0.0 <7.1.1' }).click();
        await expect(cards(page)).toHaveCount(3);
    });

    test('gives the sort field and its menu the full filter width', async ({ page }) => {
        await page.setViewportSize({ width: 1280, height: 900 });
        await page.goto('/project/TestProject?awaiting_review=false');
        const sidebar = page.getByTestId('stats-sidebar');
        const field = sidebar.getByLabel('Sort by', { exact: true });
        await field.click();
        const menu = page.getByTestId('custom-select-menu');
        const fieldBox = (await field.boundingBox())!;
        expect((await menu.boundingBox())!.width).toBeCloseTo(fieldBox.width, 0);
        const teamBox = (await sidebar.getByTestId('team-filter-select').boundingBox())!;
        expect(fieldBox.width).toBeCloseTo(teamBox.width, 0);
        const option = menu.getByRole('button', { name: 'Affected component name' });
        const selected = menu.getByRole('button', { name: 'Exploitation (KEV, EPSS)' });
        const check = selected.locator('svg');
        await expect(check).toBeVisible();
        const checkBox = (await check.boundingBox())!;
        const labelBox = (await selected.getByText('Exploitation (KEV, EPSS)', { exact: true }).boundingBox())!;
        expect(checkBox.x + checkBox.width).toBeLessThan(labelBox.x);
        expect((await option.getByText('Affected component name').boundingBox())!.x).toBeCloseTo(labelBox.x, 0);
        await option.click();
        await expect(field).toHaveText('Affected component name');
        await sidebar.getByRole('button', { name: 'Sort descending. Switch to ascending' }).click();
        await expect(page).toHaveURL(/order=asc/);
        await expect(page).toHaveURL(/sort=component/);
    });

    test('matches status, flag and analysis option colours to card labels', async ({ page }) => {
        await page.goto('/project/TestProject?awaiting_review=false');
        const card = page.locator('[data-group-id="CVE-2026-0001"].vuln-card');
        for (const [facet, option, badge] of [
            ['status', 'incomplete', 'lifecycle-badge'],
            ['flags', 'review-needed', 'workflow-state-badge'],
            ['analysis-state', 'not-affected', 'analysis-state-badge'],
        ] as const) {
            await page.getByTestId(`facet-${facet}`).click();
            const colour = await card.getByTestId(badge).first().evaluate(el => getComputedStyle(el).color);
            await expect(page.getByTestId(`filter-${option}`).locator('.bg-current')).toHaveCSS('background-color', colour);
        }
    });

    test('product module and affected library filters combine and survive reload', async ({ page }) => {
        await page.emulateMedia({ reducedMotion: 'no-preference' });
        await page.goto('/project/TestProject?awaiting_review=false');
        const sidebar = page.getByTestId('stats-sidebar');
        await expect(cards(page)).toHaveCount(4);
        await expect(cards(page).filter({ hasText: 'CVE-2026-0001' }).getByTestId('product-components')).toHaveText('Gateway Module');
        const list = page.getByTestId('vuln-list-scroll');
        const rowOffset = () => cards(page).first().evaluate(el => {
            const list = el.closest('[data-testid="vuln-list-scroll"]')!;
            return el.getBoundingClientRect().top - list.getBoundingClientRect().top
                - parseFloat(getComputedStyle(list).paddingTop);
        });
        await list.evaluate(el => {
            // Observe the browser starting the opacity transition. A busy runner
            // can finish the fade between two animation-frame callbacks.
            el.addEventListener('transitionstart', event => {
                if (!(event instanceof TransitionEvent) || event.propertyName !== 'opacity') return;
                const row = event.target;
                if (!(row instanceof HTMLElement) || !row.matches('.vuln-card')) return;
                for (const phase of ['enter', 'leave']) {
                    if (row.classList.contains(`finding-${phase}-active`)) {
                        el.setAttribute(`data-observed-${phase}`, 'true');
                    }
                }
            }, true);
        });
        const sortChip = page.getByText('Exploitation (KEV, EPSS) · DESC', { exact: true });
        const sortHeight = (await sortChip.boundingBox())!.height;
        const initialOffset = await rowOffset();
        const retainedCard = await list.locator('[data-group-id="CVE-2026-0001"]').elementHandle();
        let release!: () => void;
        const pending = new Promise<void>(resolve => { release = resolve; });
        await page.route('**/api/tasks/task-filters/groups**', async route => {
            await pending;
            await route.fallback();
        }, { times: 1 });
        const progress = page.getByRole('progressbar', { name: 'Updating filtered results' });
        try {
            await sidebar.getByRole('searchbox', { name: 'Product component', exact: true }).fill('GATEWAY');
            await expect(list).toHaveAttribute('aria-busy', 'true');
            await expect(progress).toHaveCSS('opacity', '1');
            await expect(progress).toHaveCSS('position', 'fixed');
            const rows = cards(page).first().locator('..');
            await expect(rows).toHaveCSS('opacity', '1');
            expect((await progress.boundingBox())?.y).toBe(0);
            await expect(cards(page)).toHaveCount(4);
            expect(await rowOffset()).toBeCloseTo(initialOffset, 0);
        } finally {
            release();
        }
        await expect(cards(page)).toHaveCount(2);
        await expect(progress).toHaveCount(0);
        await expect(list).toHaveAttribute('data-observed-leave', 'true');
        expect(await retainedCard!.evaluate(el => el.isConnected)).toBe(true);
        await expect(page).toHaveURL(/product_component=GATEWAY/);
        const componentChip = page.locator('[data-testid^="filter-chip-"]').filter({ hasText: /gateway/i });
        expect((await componentChip.boundingBox())!.height).toBe(sortHeight);
        await sidebar.getByRole('searchbox', { name: 'Affected component', exact: true }).fill('missing-library');
        await expect(cards(page)).toHaveCount(0);
        await sidebar.getByRole('searchbox', { name: 'Affected component', exact: true }).fill('core-lib');
        await expect(cards(page)).toHaveCount(2);
        await expect(list).toHaveAttribute('data-observed-enter', 'true');
        await page.emulateMedia({ reducedMotion: 'reduce' });
        await expect(page).toHaveURL(/component=core-lib/);
        await page.reload();
        await expect(cards(page)).toHaveCount(2);
        await expect(sidebar.getByRole('searchbox', { name: 'Product component', exact: true })).toHaveValue('GATEWAY');
        await expect(sidebar.getByRole('searchbox', { name: 'Affected component', exact: true })).toHaveValue('core-lib');
        await page.setViewportSize({ width: 390, height: 844 });
        await expect(cards(page).first().getByTestId('product-components')).toBeVisible();
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    });

    test.beforeEach(async ({ page }) => {
        await mockShell(page);
    });

    test('the search filter menu blurs the findings behind the toolbar', async ({ page }) => {
        await page.goto('/project/TestProject');
        const toolbar = page.getByTestId('project-toolbar');
        await toolbar.getByTitle('Insert search filter').click();
        const popup = toolbar.locator('[data-connected-dropdown-panel]').filter({ hasText: 'team:' });
        await expect(popup).toBeVisible();
        const backdrop = (element: Element) => {
            const style = getComputedStyle(element);
            return style.getPropertyValue('backdrop-filter') || style.getPropertyValue('-webkit-backdrop-filter');
        };
        expect(await popup.evaluate(backdrop)).toMatch(/blur\([1-9]/);
        expect(await toolbar.evaluate(backdrop)).toBe('none');
    });

    test('reviewers start on Awaiting review, which lists every submission not yet approved', async ({ page }) => {
        await page.goto('/project/TestProject');
        const sidebar = page.getByTestId('stats-sidebar');
        const toolbar = page.getByTestId('project-toolbar');
        // The reviewer's default view: Ready for approval and the team
        // submission with another team still open.
        await expect(cards(page)).toHaveCount(2, { timeout: 30000 });
        await expect.poll(() => cardIds(page)).toEqual(['CVE-2026-0001', 'CVE-2026-0002']);
        await expect(sidebar.getByTestId('filter-preset-awaiting-review')).toHaveAttribute('aria-pressed', 'true');
        await expect(toolbar.getByText('Awaiting review', { exact: true })).toBeVisible();
        // The status chips count the waiting ones.
        await page.getByTestId('facet-status').click();
        await expect(sidebar.getByRole('button', { name: /^Open\s/ })).toContainText('0');
        await expect(sidebar.getByRole('button', { name: /^Incomplete\s/ })).toContainText('1');
        await expect(sidebar.getByRole('button', { name: /^Ready for approval\s/i })).toContainText('1');

        await sidebar.getByTestId('filter-preset-all').click();
        await expect(cards(page)).toHaveCount(4);
        await expect(page).toHaveURL(/awaiting_review=false/);

        const groupRequest = page.waitForRequest(request =>
            request.url().includes('/groups') && new URL(request.url()).searchParams.get('awaiting_review') === 'true');
        await sidebar.getByTestId('filter-preset-awaiting-review').click();
        await groupRequest;
        await expect(cards(page)).toHaveCount(2);
        await expect(page).toHaveURL(/awaiting_review=true/);

        // Narrowed further by status: only the team submission with another team open.
        await sidebar.getByRole('button', { name: /^Ready for approval/i }).click();
        await sidebar.getByRole('button', { name: /^Assessed/i }).click();
        await sidebar.getByRole('button', { name: /^Open/i }).click();
        await expect(cards(page)).toHaveCount(1);
        await expect.poll(() => cardIds(page)).toEqual(['CVE-2026-0001']);
        await expect(sidebar.getByTestId('filter-preset-awaiting-review')).toHaveAttribute('aria-pressed', 'false');

        // The chip removes the filter; the status choice stays.
        await toolbar.getByRole('button', { name: 'Remove Awaiting review' }).click();
        await expect(page).toHaveURL(/awaiting_review=false/);

        // Reset returns to the reviewer's default.
        await sidebar.getByTestId('sidebar-reset-filters').click();
        await expect(cards(page)).toHaveCount(2);
        await expect(sidebar.getByTestId('filter-preset-awaiting-review')).toHaveAttribute('aria-pressed', 'true');
    });

    test('an old needs-approval link opens Awaiting review', async ({ page }) => {
        await page.goto('/project/TestProject?lifecycle=NEEDS_APPROVAL&sort=id&order=asc');
        await expect(cards(page)).toHaveCount(2, { timeout: 30000 });
        await expect(page).toHaveURL(/awaiting_review=true/);
        await expect(page).not.toHaveURL(/NEEDS_APPROVAL/);
    });

    test('a saved link opens Awaiting review, and presets switch the status part', async ({ page }) => {
        await page.goto('/project/TestProject?awaiting_review=true');
        const sidebar = page.getByTestId('stats-sidebar');
        await expect(cards(page)).toHaveCount(2, { timeout: 30000 });
        await expect(sidebar.getByTestId('filter-preset-awaiting-review')).toHaveAttribute('aria-pressed', 'true');

        await sidebar.getByTestId('filter-preset-needs-assessment').click();
        await expect(cards(page)).toHaveCount(2);
        await expect.poll(() => cardIds(page)).toEqual(['CVE-2026-0001', 'CVE-2026-0003']);
        await expect(page).toHaveURL(/awaiting_review=false/);
        await expect(page).toHaveURL(/lifecycle=OPEN&lifecycle=INCOMPLETE/);

        await sidebar.getByTestId('filter-preset-all').click();
        await expect(cards(page)).toHaveCount(4);
        await expect(sidebar.getByTestId('filter-preset-all')).toHaveAttribute('aria-pressed', 'true');
    });
});
