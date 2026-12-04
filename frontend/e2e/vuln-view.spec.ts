
import { test, expect, type Page } from '@playwright/test';
import { mockGroupedVulnTask } from './helpers/grouped-task';
import { routeMappingTeams } from './helpers/mapping-teams';

const teamAssessmentLabels = {
    ANY: /^Any$/,
    MISSING: /^Not recorded(?: \(|$)/,
    DOCUMENTED: /^Recorded(?: \(|$)/,
};

const selectTeamAssessment = async (page: Page, value: keyof typeof teamAssessmentLabels) => {
    await page.getByTestId('team-assessment-filter').click();
    await page.getByTestId('custom-select-menu').getByRole('button', { name: teamAssessmentLabels[value] }).click();
};

test.describe('Vulnerability View and Rescoring', () => {
    test.beforeEach(async ({ page }) => {
        // Keep optional requests away from any local backend and its session.
        await page.route('**/api/**', route => route.fulfill({ status: 404 }));

        // Mock Session
        await page.route('**/auth/me', async (route) => {
            await route.fulfill({
                status: 200,
                contentType: 'application/json',
                body: JSON.stringify({ username: 'testuser', role: 'REVIEWER' }),
            });
        });

        // Mock Version
        await page.route('**/api/version', async (route) => {
            await route.fulfill({
                status: 200,
                body: JSON.stringify({ version: '1.0.0', build: 'test' }),
            });
        });

        // Mock Cache Status
        await page.route('**/api/cache-status', async (route) => {
            await route.fulfill({
                status: 200,
                body: JSON.stringify({ fully_cached: true, last_refreshed_at: new Date().toISOString(), projects: 1, active_projects: 1, cached_findings: 1, cached_boms: 1, cached_analyses: 0, pending_updates: 0 }),
            });
        });

        // Mock Projects
        await page.route('**/api/projects?name=TestProject', async (route) => {
            // Return extended list immediately for search/filter
            await route.fulfill({
                status: 200,
                body: JSON.stringify([
                    { name: 'TestProject', uuid: 'p1', version: '1.0', classifier: 'APPLICATION' },
                    { name: 'TestProject', uuid: 'p2', version: '1.1', classifier: 'APPLICATION' },
                    { name: 'BackendLib', uuid: 'p3', version: '2.0', classifier: 'LIBRARY' },
                    { name: 'FrontendApp', uuid: 'p4', version: '3.0', classifier: 'APPLICATION' },
                ]),
            });
        });

        // Also mock generic project search if needed
        await page.route('**/api/projects?name=', async (route) => {
            await route.fulfill({
                status: 200,
                body: JSON.stringify([
                    { name: 'TestProject', uuid: 'p1', version: '1.0', classifier: 'APPLICATION' },
                    { name: 'TestProject', uuid: 'p2', version: '1.1', classifier: 'APPLICATION' },
                    { name: 'BackendLib', uuid: 'p3', version: '2.0', classifier: 'LIBRARY' },
                    { name: 'FrontendApp', uuid: 'p4', version: '3.0', classifier: 'APPLICATION' },
                ]),
            });
        });

        const taskGroups = [
            {
                id: 'CVE-2023-1234',
                title: 'Test Vulnerability',
                description: 'A bad vulnerability description.\n\n'.repeat(80) + 'End of the advisory.',
                severity: 'HIGH',
                cvss: 9.8,
                cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                tags: ['Security'],
                affected_versions: [
                    {
                        project_name: 'TestProject',
                        project_version: '1.0',
                        project_uuid: 'p1',
                        components: [
                            {
                                component_name: 'lib-a',
                                component_version: '1.0',
                                component_uuid: 'c-1',
                                finding_uuid: 'f-1',
                                vulnerability_uuid: 'v-1',
                                analysis_state: 'NOT_SET',
                                analysis_details: '',
                                tags: ['Security']
                            }
                        ]
                    }
                ]
            },
            {
                id: 'CVE-2023-ASSESSED',
                title: 'Already Assessed Vulnerability',
                description: 'A vulnerability with a completed assessment.',
                severity: 'MEDIUM',
                cvss: 5.3,
                cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
                tags: ['Security'],
                list_metadata: {
                    lifecycle: 'ASSESSED',
                    is_open: false,
                    is_pending: false,
                    technical_state: 'RESOLVED',
                    component_names: ['lib-b'],
                    versions: ['1.0'],
                    dependency_relationship: 'DIRECT',
                    instance_count: 1,
                    assessed_teams: ['Security'],
                    teams: ['Security'],
                },
                affected_versions: [
                    {
                        project_name: 'TestProject',
                        project_version: '1.0',
                        project_uuid: 'p1',
                        components: [
                            {
                                component_name: 'lib-b',
                                component_version: '1.0',
                                component_uuid: 'c-2',
                                finding_uuid: 'f-2',
                                vulnerability_uuid: 'v-2',
                                analysis_state: 'RESOLVED',
                                analysis_details: '[State: RESOLVED]\nAlready assessed.',
                                tags: ['Security']
                            }
                        ]
                    }
                ]
            }
        ];

        // Explicit server classifications exercise the mutually exclusive UI filters.
        for (const [id, lifecycle, pending] of [
            ['CVE-READY', 'NEEDS_APPROVAL', true],
            ['CVE-PARTIAL', 'INCOMPLETE', true],
            ['CVE-LEGACY', 'ASSESSED_LEGACY', false],
        ] as const) {
            const fixture = structuredClone(taskGroups[1]!);
            fixture.id = id;
            fixture.list_metadata = {
                ...fixture.list_metadata!, lifecycle,
                is_pending: pending,
                // Pending work remains open in team counters, not in the Open filter.
                is_open: pending,
            };
            if (pending) {
                fixture.affected_versions[0]!.components[0]!.analysis_details =
                    '--- [Team: Security] [State: RESOLVED] ---\n[Status: Pending Review]';
            }
            if (lifecycle === 'INCOMPLETE') fixture.tags = ['Security', 'Other'];
            taskGroups.push(fixture);
        }

        // Mock Task Start
        await page.route('**/api/tasks/group-vulns*', async (route) => {
            await route.fulfill({
                status: 200,
                body: JSON.stringify({ task_id: 'task-123' }),
            });
        });

        await mockGroupedVulnTask(page, { taskId: 'task-123', groups: taskGroups });

        // Mock Assessment Details
        await page.route('**/api/assessments/details', async (route) => {
            const body = route.request().postDataJSON();
            const results = (body.instances || []).map((inst: any) => ({
                finding_uuid: inst.finding_uuid,
                project_uuid: inst.project_uuid,
                component_uuid: inst.component_uuid,
                vulnerability_uuid: inst.vulnerability_uuid,
                analysis: {
                    state: 'NOT_SET',
                    analysisState: 'NOT_SET',
                    isSuppressed: false,
                    analysisDetails: '',
                    analysisComments: []
                }
            }));
            await route.fulfill({
                status: 200,
                body: JSON.stringify(results),
            });
        });

        // Mock Team Mapping
        await routeMappingTeams(page, { 'lib-a': 'Security' });
        await page.route('**/api/settings/mapping', async (route) => {
            await route.fulfill({
                status: 200,
                contentType: 'application/json',
                body: JSON.stringify({ 'lib-a': 'Security' }),
            });
        });

        await page.route('**/api/settings/rescore-rules', async (route) => {
            await route.fulfill({
                status: 200,
                contentType: 'application/json',
                body: JSON.stringify({ transitions: [] }),
            });
        });

        await page.route('**/api/projects/*/tmrescore/proposals', async (route) => {
            await route.fulfill({
                status: 200,
                contentType: 'application/json',
                body: JSON.stringify({
                    project_name: 'TestProject',
                    session_id: '',
                    scope: 'merged_versions',
                    latest_version: '1.1',
                    analyzed_versions: [],
                    proposals: {},
                }),
            });
        });

        // Bypass ChangelogModal
        await page.addInitScript(() => {
            window.localStorage.setItem('mosa_last_seen_version', '1.0.0');
        });
    });

    test('should render vulnerability row with lifecycle and team context', async ({ page }) => {
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=ASSESSED');

        const assessedCard = page.locator('.vuln-card').filter({ hasText: /CVE-2023-ASSESSED/ });
        await expect(assessedCard).toBeVisible({ timeout: 20000 });

        // Deselect "Assessed" and verify backend-windowed filtering removes assessed rows.
        await page.getByRole('button', { name: /^Assessed(?!.*Legacy)/ }).click();
        await expect(assessedCard).toHaveCount(0);

        // Wait for row to appear
        const vulnCard = page.locator('.vuln-card').filter({ hasText: /CVE-2023-1234/ }).first();
        await expect(vulnCard).toBeVisible({ timeout: 20000 });

        await expect(vulnCard.getByTestId('team-tag').getByText('Security', { exact: true })).toBeVisible();
        await expect(vulnCard.getByTestId('team-tag').filter({ hasText: 'Security' })).toHaveAttribute('title', 'Security: Missing assessment');
        await expect(vulnCard.getByTestId('missing-team-assessments')).toHaveCount(0);
        await expect(vulnCard.getByTestId('lifecycle-badge')).toHaveText('Open');
        await expect(vulnCard.getByTestId('base-score-value')).toBeVisible();
    });
    test('changing team assessment preserves lifecycle selections and survives reload', async ({ page }) => {
        await page.goto('/project/TestProject?q=team%3ASecurity&lifecycle=INCOMPLETE');
        const cards = page.locator('.vuln-card');
        const coverage = page.getByTestId('team-assessment-filter');
        const partial = cards.filter({ hasText: 'CVE-PARTIAL' });
        await expect(partial).toBeVisible({ timeout: 15000 });
        await selectTeamAssessment(page, 'MISSING');
        await expect(cards).toHaveCount(0);
        await selectTeamAssessment(page, 'DOCUMENTED');
        await expect(page).toHaveURL(/team_assessment=DOCUMENTED/);
        expect(new URL(page.url()).searchParams.getAll('lifecycle')).toEqual(['INCOMPLETE']);
        await page.reload();
        await expect(partial).toBeVisible({ timeout: 15000 });
        await expect(coverage).toHaveText(teamAssessmentLabels.DOCUMENTED);
        await expect(cards).toHaveCount(1);
        expect(new URL(page.url()).searchParams.getAll('lifecycle')).toEqual(['INCOMPLETE']);
    });

    test('Incomplete includes documented teams with Any before and after toggling coverage', async ({ page }) => {
        await page.goto('/project/TestProject?lifecycle=INCOMPLETE&tag=Security');
        const cards = page.locator('.vuln-card');
        const coverage = page.getByTestId('team-assessment-filter');
        const partial = cards.filter({ hasText: 'CVE-PARTIAL' });
        await expect(partial).toBeVisible({ timeout: 15000 });
        await expect(coverage).toHaveText(teamAssessmentLabels.ANY);
        await expect(cards).toHaveCount(1);
        await selectTeamAssessment(page, 'MISSING');
        await expect(cards).toHaveCount(0);
        await selectTeamAssessment(page, 'ANY');
        await expect(partial).toBeVisible();
        await expect.poll(() => new URL(page.url()).searchParams.get('team_assessment') || 'ANY').toBe('ANY');
    });

    test('plain team search keeps assessment inactive; explicit selection enables it', async ({ page }) => {
        test.setTimeout(Math.max(test.info().timeout, 60_000));
        await page.goto('/project/TestProject?q=Security&lifecycle=INCOMPLETE');
        const cards = page.locator('.vuln-card');
        const coverage = page.getByTestId('team-assessment-filter');
        await expect(cards.filter({ hasText: 'CVE-PARTIAL' })).toBeVisible({ timeout: 15000 });
        await expect(coverage).toBeDisabled();
        const teams = page.getByTestId('team-filter-select');
        await teams.locator('summary').focus();
        await page.keyboard.press('Enter');
        await teams.getByRole('checkbox', { name: 'Security', exact: true }).check();
        await expect(coverage).toBeEnabled();
        await selectTeamAssessment(page, 'MISSING');
        await expect(cards).toHaveCount(0);
        await selectTeamAssessment(page, 'DOCUMENTED');
        await expect(cards.filter({ hasText: 'CVE-PARTIAL' })).toBeVisible({ timeout: 15000 });
        await teams.getByRole('checkbox', { name: 'Other', exact: true }).check();
        await expect(coverage).toHaveText(teamAssessmentLabels.DOCUMENTED);
        await expect(cards).toHaveCount(0);
        await selectTeamAssessment(page, 'MISSING');
        await expect(cards.filter({ hasText: 'CVE-PARTIAL' })).toBeVisible({ timeout: 15000 });
        await teams.getByRole('button', { name: 'Clear teams' }).click();
        await expect(coverage).toBeDisabled();
        await expect(coverage).toHaveText(teamAssessmentLabels.ANY);
        await expect(cards.filter({ hasText: 'CVE-PARTIAL' })).toBeVisible({ timeout: 15000 });
    });

    test('analysts default to not recorded only after selecting a team', async ({ page }) => {
        await page.route('**/auth/me', route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ username: 'testuser', role: 'ANALYST' }) }));
        await page.goto('/project/TestProject?q=Security');
        const coverage = page.getByTestId('team-assessment-filter');
        await expect(coverage).toBeDisabled();
        await expect(page.locator('.vuln-card')).toHaveCount(2);
        const teams = page.getByTestId('team-filter-select');
        await teams.locator('summary').click();
        await teams.getByRole('checkbox', { name: 'Security', exact: true }).check();
        await expect(coverage).toHaveText(teamAssessmentLabels.MISSING);
        await expect(page.locator('.vuln-card')).toHaveCount(1);
        await selectTeamAssessment(page, 'DOCUMENTED');
        await expect(page.locator('.vuln-card').filter({ hasText: 'CVE-PARTIAL' })).toBeVisible();
        await expect(page.locator('.vuln-card')).toHaveCount(1);
        await expect(page).toHaveURL(/team_assessment=DOCUMENTED/);
        await expect.poll(() => new URL(page.url()).searchParams.getAll('teams')).toEqual(['Security']);
        await page.reload();
        await expect(coverage).toHaveText(teamAssessmentLabels.DOCUMENTED);
        await expect(page.locator('.vuln-card')).toHaveCount(1);
        // The All preset sets every status and clears the selected teams'
        // assessment restriction; the team selection stays.
        await page.getByTestId('filter-preset-all').click();
        await expect(coverage).toHaveText(teamAssessmentLabels.ANY);
        await expect.poll(() => new URL(page.url()).searchParams.getAll('teams')).toEqual(['Security']);
        await expect(page.locator('.vuln-card')).toHaveCount(5);
    });

    test('ambiguous team tokens require an explicit choice', async ({ page }) => {
        test.setTimeout(Math.max(test.info().timeout, 60_000));
        await page.goto('/project/TestProject?q=team%3Ae');
        const choice = page.getByRole('status').filter({ hasText: 'Choose a team for team:e:' });
        await expect(choice).toBeVisible({ timeout: 15000 });
        await expect(page.locator('.vuln-card')).toHaveCount(0);
        await choice.getByRole('button', { name: 'Security', exact: true }).click();
        await expect(page.getByTestId('team-filter-select').locator('summary')).toContainText('Security');
        await expect.poll(() => new URL(page.url()).searchParams.getAll('teams')).toEqual(['Security']);
        await expect(choice).toHaveCount(0);
        await expect(page.locator('.vuln-card').filter({ hasText: 'CVE-PARTIAL' })).toBeVisible({ timeout: 15000 });
    });

    test('reviewers start on Awaiting review and can explicitly select approval-ready work', async ({ page }) => {
        await page.goto('/project/TestProject');
        const cards = page.locator('.vuln-card');
        const ready = cards.filter({ hasText: 'CVE-READY' });
        await expect(ready.getByTestId('lifecycle-badge')).toHaveText('Ready for approval');
        await expect(page.getByTestId('filter-preset-awaiting-review')).toHaveAttribute('aria-pressed', 'true');
        await page.getByTestId('filter-preset-all').click();
        await expect(cards).toHaveCount(5);
        const sidebar = page.getByTestId('stats-sidebar');
        for (const status of [/^Open\s/, /^Assessed\s/]) await sidebar.getByRole('button', { name: status }).click();
        await sidebar.getByRole('button').and(sidebar.getByTitle('Missing assessment coverage or conflicting data that needs repair', { exact: true })).click();
        await expect(cards).toHaveCount(1);
        await expect(page.getByRole('button', { name: /^Needs Approval/ })).toHaveCount(0);
        await expect(page.getByRole('button', { name: /^Assessed \(Legacy\)/ })).toHaveCount(0);

        await page.getByRole('button').and(page.getByTitle('Missing assessment coverage or conflicting data that needs repair', { exact: true })).click();
        await expect(cards.filter({ hasText: 'CVE-PARTIAL' }).getByTestId('lifecycle-badge')).toHaveText('Incomplete');
        await expect(cards).toHaveCount(2);
        await page.getByRole('button', { name: /^Ready for approval\s/i }).click();
        await expect(ready).toHaveCount(0);
        await expect(cards).toHaveCount(1);

        await sidebar.getByRole('button', { name: /^Open\s/ }).click();
        await page.getByRole('button').and(page.getByTitle('Missing assessment coverage or conflicting data that needs repair', { exact: true })).click();
        await expect(cards.filter({ hasText: 'CVE-2023-1234' })).toBeVisible();
        await expect(cards).toHaveCount(1);

        await sidebar.getByRole('button', { name: /^Open\s/ }).click();
        await page.getByRole('button', { name: /^Assessed\s/ }).click();
        const assessed = cards.filter({ hasText: 'CVE-2023-ASSESSED' });
        const corner = assessed.getByTestId('assessed-corner');
        await expect(corner).toBeVisible();
        await expect(assessed.getByTestId('lifecycle-badge')).toHaveText('Assessed');
        const cardBounds = (await assessed.boundingBox())!;
        const cornerBounds = (await corner.boundingBox())!;
        const reloadBounds = (await assessed.getByTestId('reload-vulnerability').boundingBox())!;
        expect(cardBounds.x + cardBounds.width - cornerBounds.x - cornerBounds.width).toBeCloseTo(1);
        expect(cornerBounds.y - cardBounds.y).toBeCloseTo(1);
        expect(cornerBounds.x).toBeGreaterThanOrEqual(reloadBounds.x + reloadBounds.width);
        const legacy = cards.filter({ hasText: 'CVE-LEGACY' });
        await expect(legacy.getByTestId('assessed-corner')).toBeVisible();
        await expect(legacy.getByTestId('lifecycle-badge')).toHaveText('Assessed');
        await expect(legacy.getByTestId('legacy-assessment-badge')).toHaveText('Legacy');
        await expect(cards).toHaveCount(2);

        await assessed.click();
        const header = page.getByTestId('expanded-vulnerability-header');
        await expect(header.getByTestId('lifecycle-badge')).toHaveText('Assessed');
        await expect(header.getByTestId('assessed-corner')).toHaveCount(0);
        await expect(header.getByRole('heading', { name: 'CVE-2023-ASSESSED', exact: true })).toBeVisible();
        await expect(page.getByRole('tab', { name: 'Assessment', exact: true })).toBeVisible();
        await expect(page.getByTestId('review-backlog-heading')).toBeVisible();
        await expect(page.locator('.vuln-card[data-group-id="CVE-2023-ASSESSED"]').getByTestId('assessed-corner')).toBeVisible();
    });

    test('compacts the list and the detail toolbar at their own widths', async ({ page }) => {
        await page.setViewportSize({ width: 1800, height: 900 });
        await page.goto('/project/TestProject?lifecycle=OPEN');
        const row = page.locator('.vuln-card[data-group-id="CVE-2023-1234"]');
        const metrics = row.getByTestId('header-cvss-block');
        const status = (await metrics.getByTestId('lifecycle-badge').boundingBox())!;
        const verdict = (await metrics.locator('.vuln-header-verdict dd').boundingBox())!;
        expect(Math.abs(status.y + status.height / 2 - verdict.y - verdict.height / 2)).toBeLessThanOrEqual(1);
        expect(status.x).toBeLessThan(verdict.x);
        await expect(row.getByTestId('header-cvss-block').locator('dt')).toHaveText(['Status', 'Effective verdict', 'Flags', 'Original severity', 'Current severity']);
        await expect(row.locator('.vuln-severity-arrow')).toBeHidden();
        await expect(row.getByTestId('base-score-value')).toBeVisible();
        await row.click();
        const header = page.getByTestId('expanded-vulnerability-header');
        await expect(header).toBeVisible();
        await expect(header).toHaveAttribute('data-header-layout', 'full');
        await expect(header.getByTestId('header-cvss-block')).toBeVisible();
        const expectModuleUnderId = async () => {
            const id = (await header.getByTestId('vuln-primary-id').boundingBox())!;
            const module = (await header.getByText('lib-a', { exact: true }).boundingBox())!;
            expect(module.x).toBeCloseTo(id.x);
            expect(module.y).toBeGreaterThanOrEqual(id.y + id.height);
        };
        await expectModuleUnderId();

        // Constrain the inspector independently; the desktop viewport stays wide.
        await header.evaluate(el => { (el.closest('.vuln-card') as HTMLElement).style.width = '380px'; });
        await expectModuleUnderId();
        const actionToolbar = header.getByTestId('header-action-toolbar');
        await expect(actionToolbar).toHaveCSS('display', 'flex');
        await expect(actionToolbar.locator('button')).toHaveCount(2);
        const actionBounds = (await actionToolbar.boundingBox())!;
        const metricBounds = (await header.getByTestId('header-cvss-block').boundingBox())!;
        expect(metricBounds.x + metricBounds.width).toBeLessThanOrEqual(actionBounds.x);
        await expect(actionToolbar.getByTestId('close-vulnerability-details')).toHaveClass(/border-rose-400/);
        const tabs = page.getByRole('tablist', { name: 'Vulnerability detail sections' });
        await expect(tabs).toHaveCSS('display', 'grid');
        const top = (await tabs.getByRole('tab').first().boundingBox())!.y;
        for (const tab of await tabs.getByRole('tab').all()) {
            expect((await tab.boundingBox())!.y).toBeCloseTo(top);
        }
        await tabs.getByRole('tab', { name: /Assessment/ }).click();
        await expect(tabs.getByRole('tab', { name: /Assessment/ })).toHaveAttribute('aria-selected', 'true');
        await expect(page.getByTestId('assessment-more-button')).toBeInViewport();
        await expect(page.getByTestId('assessment-submit-button')).toBeInViewport();
        expect(await header.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
    });

    test('scrolls long vulnerability details under fixed tabs on phone and desktop', async ({ page }) => {
        await page.setViewportSize({ width: 390, height: 760 });
        await page.goto('/project/TestProject?lifecycle=OPEN');
        await page.locator('.vuln-card').filter({ hasText: 'CVE-2023-1234' }).click();
        const header = page.getByTestId('expanded-vulnerability-header');
        const tabs = page.getByRole('tablist', { name: 'Vulnerability detail sections' });
        const content = page.getByTestId('vulnerability-tab-content-scroll');
        await expect(content.getByText('End of the advisory.', { exact: true })).toBeAttached();
        for (const width of [390, 1440, 1800]) {
            await test.step(`Scroll the advisory at ${width}px`, async () => {
                await page.setViewportSize({ width, height: 760 });
                await content.evaluate(element => { element.scrollTop = 0; });
                await expect.poll(() => content.evaluate(element => element.scrollTop)).toBe(0);
                const headerBefore = await header.boundingBox();
                const tabsBefore = await tabs.boundingBox();
                // WebKit rounds intersections at fractional grid tracks.
                await expect(header).toBeInViewport({ ratio: 0.9999 });
                await expect(tabs).toBeInViewport({ ratio: 0.9999 });

                await content.focus();
                await page.keyboard.press('End');
                await expect.poll(() => content.evaluate(el => el.scrollTop)).toBeGreaterThan(0);
                await expect.poll(() => content.evaluate(el => el.scrollHeight - el.clientHeight - el.scrollTop)).toBeLessThan(2);
                expect((await content.boundingBox())!.y + (await content.boundingBox())!.height).toBeLessThanOrEqual(760);
                expect(await header.boundingBox()).toEqual(headerBefore);
                expect(await tabs.boundingBox()).toEqual(tabsBefore);
            });
        }
    });
});
