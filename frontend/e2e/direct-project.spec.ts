import { expect, test } from '@playwright/test'
import { mockGroupedVulnTask } from './helpers/grouped-task'
import { routeMappingTeams } from './helpers/mapping-teams'
import { mockTeamMappingApi } from './helpers/team-mapping'

// The page of a direct project manages its uploads only. The dependency tree
// of a version is on the SBOM page every project has.
test('the page of a direct project leads to the SBOM tree of the selected version', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    await page.route('**/auth/me', route => route.fulfill({
        json: { username: 'operator', role: 'REVIEWER', sysadmin: false },
    }))
    const uploaded = '2026-12-13T10:00:00+00:00'
    await page.route('**/api/direct/projects/shop/versions', route => route.fulfill({
        json: { versions: [
            { version: '2.0', sources: 1, last_uploaded_at: uploaded },
            { version: '1.0', sources: 1, last_uploaded_at: uploaded },
        ] },
    }))
    await page.route('**/api/direct/projects/shop/versions/*/sources', route => route.fulfill({
        json: { sources: [{
            key: 'app@1', source: 'ci/app', upload_id: 'u1', digest: 'sha256:abc', size_bytes: 10,
            components: 2, uploaded_at: uploaded, uploader: 'ci',
        }] },
    }))
    await page.route('**/api/direct/projects/shop/versions/*/sbom', route => route.fulfill({
        json: {
            project: 'shop', version: '1.0', sources: 1, bom: { components: [], dependencies: [] },
            conflicts: [], skipped: [], unresolved_refs: 0, roots: [],
        },
    }))
    await page.route('**/api/projects?**', route => route.fulfill({
        json: [
            { name: 'direct:shop', version: '2.0', uuid: 'd2' },
            { name: 'direct:shop', version: '1.0', uuid: 'd1' },
        ],
    }))
    const tree = (version: string) => ({
        root: 'app',
        findings_available: true,
        nodes: [
            { ref: 'app', name: 'shop', version, purl: '', depth: 0, tree_parent: null, parents: [], children: ['lib'], findings: null },
            { ref: 'lib', name: `lib-of-${version}`, version: '1', purl: '', depth: 1, tree_parent: 'app', parents: ['app'], children: [], findings: null },
        ],
    })
    await page.route('**/api/project/d2/sbom-hierarchy', route => route.fulfill({ json: tree('2.0') }))
    await page.route('**/api/project/d1/sbom-hierarchy', route => route.fulfill({ json: tree('1.0') }))

    await page.goto('/direct-projects/shop')
    await expect(page.getByTestId('direct-project-sources')).toContainText('ci/app')
    await expect(page.getByTestId('direct-project-versions')).toBeVisible()
    await expect(page.getByRole('tab')).toHaveCount(0)
    await expect(page.getByTestId('direct-inventory')).toHaveAttribute(
        'href', /\/api\/cyclonedx\?name=direct%3Ashop&version=2\.0&variant=inventory&download=true$/,
    )

    await page.getByTestId('direct-version-select').selectOption('1.0')
    await page.getByTestId('direct-open-sbom-tree').click()

    await expect(page).toHaveURL(/\/project\/direct%3Ashop\/sbom\?version=1\.0$/)
    await expect(page.getByTestId('sbom-row-lib')).toContainText('lib-of-1.0')
})

// What the vulnerability check of a version left open is said where its
// findings are read: on the project view, for a version whose list entry has
// the `checkReport` capability.
test('the project view says which versions were not checked completely', async ({ page }) => {
    const json = (body: unknown) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(body) })
    const capabilities = { sync: true, assessments: true, archive: true, sbomUpload: true }
    const asked: string[] = []
    await page.route('**/auth/me', route => route.fulfill(json({ username: 'testuser', role: 'ANALYST' })))
    await page.route('**/api/version', route => route.fulfill(json({ version: '1.0.0', build: 'test' })))
    await page.route('**/api/cache-status', route => route.fulfill(json({
        fully_cached: true, last_refreshed_at: new Date().toISOString(), projects: 1, active_projects: 1,
        cached_findings: 1, cached_boms: 1, cached_analyses: 0, pending_updates: 0,
    })))
    await page.route('**/api/projects?name=*', route => route.fulfill(json([
        { name: 'direct:shop', uuid: 'd2', version: '2.0', classifier: 'APPLICATION', mosaLocalName: 'shop', mosaExternalSystem: null, mosaCapabilities: { ...capabilities, checkReport: true } },
        { name: 'direct:shop', uuid: 'd1', version: '1.0', classifier: 'APPLICATION', mosaLocalName: 'shop', mosaExternalSystem: null, mosaCapabilities: { ...capabilities, checkReport: false } },
    ])))
    await page.route('**/api/project/*/vulnerability-check', route => {
        asked.push(new URL(route.request().url()).pathname)
        return route.fulfill(json({ report: {
            coverage: { checked: ['npm'], unchecked: ['Go'] },
            uncomparable: { no_purl: 1, unsupported_ecosystem: 0, no_version: 0 },
            unknown: [{ ref: 'tz@1', name: 'tz', version: '1', purl: 'pkg:npm/tz@1', advisory: 'GHSA-1', reason: 'git_range_only' }],
        } }))
    })
    await page.route('**/api/tasks/group-vulns*', route => route.fulfill(json({ task_id: 'task-direct' })))
    await mockGroupedVulnTask(page, { taskId: 'task-direct', groups: [] })
    await routeMappingTeams(page, {})
    await page.route('**/api/settings/mapping', route => route.fulfill(json({})))
    await page.route('**/api/settings/rescore-rules', route => route.fulfill(json({ transitions: [] })))
    await page.route('**/api/gone-findings?*', route => route.fulfill(json({ name: 'direct:shop', versions: [] })))
    await page.addInitScript(() => window.localStorage.setItem('mosa_last_seen_version', '1.0.0'))

    await page.goto('/project/direct%3Ashop')

    // The header names the project by its label, with its type; the ID stays in the address.
    const header = page.getByTestId('header-project')
    await expect(header.getByTestId('header-project-label')).toHaveText('shop')
    await expect(header.getByTestId('project-type')).toHaveAttribute('data-project-type', 'direct')
    await expect(page.locator('body')).not.toContainText('direct:shop')

    const notice = page.getByTestId('vulnerability-check-notice')
    await expect(notice).toContainText('Not everything was checked in these versions: 2.0.')
    await expect(notice.getByTestId('coverage-unchecked')).toBeHidden()
    await notice.locator('summary').first().click()
    await expect(notice.getByTestId('vulnerability-check-version')).toContainText('Version 2.0')
    await expect(notice.getByTestId('coverage-unchecked')).toContainText('Not checked: Go.')
    await expect(notice.getByTestId('coverage-uncomparable')).toContainText('No package URL: 1')
    await expect(notice.getByTestId('coverage-unknown')).toContainText('Undecided: 1.')
    // Only the version that says it has a report was asked for one.
    expect(asked).toEqual(['/api/project/d2/vulnerability-check'])
})

// A project another system holds keeps that system's findings. The feeds are
// matched against it as well, and the same notice says where the two differ.
// A reviewer can ask for a new check from there.
test('the project view compares the feeds with the findings of a managed project', async ({ page }) => {
    const json = (body: unknown) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(body) })
    const requested: unknown[] = []
    await page.route('**/auth/me', route => route.fulfill(json({ username: 'reviewer', role: 'REVIEWER' })))
    await page.route('**/api/version', route => route.fulfill(json({ version: '1.0.0', build: 'test' })))
    await page.route('**/api/cache-status', route => route.fulfill(json({
        fully_cached: true, last_refreshed_at: new Date().toISOString(), projects: 1, active_projects: 1,
        cached_findings: 1, cached_boms: 1, cached_analyses: 0, pending_updates: 0,
    })))
    await page.route('**/api/projects?name=*', route => route.fulfill(json([
        {
            name: 'legacy', uuid: 'r1', version: '9', classifier: 'APPLICATION', mosaLocalName: 'legacy',
            mosaProjectType: 'managed', mosaExternalSystem: 'Dependency-Track',
            mosaCapabilities: { sync: true, assessments: true, archive: true, sbomUpload: false, checkReport: true },
        },
    ])))
    await page.route('**/api/project/r1/vulnerability-check', route => route.fulfill(json({ report: {
        coverage: { checked: ['Maven'], unchecked: ['npm'] },
        uncomparable: { no_purl: 0, unsupported_ecosystem: 0, no_version: 0 },
        unknown: [],
        comparison: {
            system: 'Dependency-Track', remote: 3, feeds: 3, agreement: 2,
            feed_only_count: 1, feed_only_reasons: { remote_does_not_list: 1 },
            feed_only: [{
                name: 'team-test-lib', version: '1.0.0', purl: 'pkg:maven/org.example/team-test-lib@1.0.0',
                vulnerability: 'MOSA-TEST-0001', severity: 'HIGH', reason: 'remote_does_not_list', rule: 'range',
                sources: ['test:local'], fixed_in: '1.0.1',
            }],
            remote_only_count: 1, remote_only_reasons: { not_in_feeds: 1 },
            remote_only: [{
                name: 'misc-lib', version: '1.0.0', purl: 'pkg:maven/com.example/misc-lib@1.0.0',
                vulnerability: 'CVE-2025-NEW-03', severity: 'CRITICAL', reason: 'not_in_feeds',
            }],
            listed: 200,
        },
    } })))
    await page.route('**/api/sync/requests', route => {
        requested.push(route.request().postDataJSON())
        return route.fulfill(json({ requests: [], requested: ['r1'], already_requested: [] }))
    })
    await page.route('**/api/tasks/group-vulns*', route => route.fulfill(json({ task_id: 'task-managed' })))
    await mockGroupedVulnTask(page, { taskId: 'task-managed', groups: [] })
    await routeMappingTeams(page, {})
    await page.route('**/api/settings/mapping', route => route.fulfill(json({})))
    await page.route('**/api/settings/rescore-rules', route => route.fulfill(json({ transitions: [] })))
    await page.route('**/api/gone-findings?*', route => route.fulfill(json({ name: 'legacy', versions: [] })))
    await page.addInitScript(() => window.localStorage.setItem('mosa_last_seen_version', '1.0.0'))

    await page.goto('/project/legacy')

    const notice = page.getByTestId('vulnerability-check-notice')
    await expect(notice).toHaveAttribute('data-warns', 'false')
    await expect(notice).toContainText('compared with Dependency-Track: 9.')
    await expect(notice).toContainText('The comparison uses the original findings from Dependency-Track.')
    // A gap of the feed check is no gap of Dependency-Track's findings.
    await expect(notice.getByTestId('vulnerability-check-gaps')).toHaveCount(0)
    await expect(notice.getByTestId('feed-comparison-agreement')).toBeHidden()

    await notice.locator('summary').first().click()
    await expect(notice.getByTestId('feed-comparison-agreement'))
        .toHaveText('2 of 3 findings of Dependency-Track are also found by the vulnerability feeds.')
    await notice.getByTestId('feed-comparison-feed-only').locator('summary').click()
    await expect(notice.getByTestId('feed-comparison-feed-only').getByTestId('compared-finding'))
        .toContainText('MOSA-TEST-0001')
    await notice.getByTestId('feed-comparison-remote-only').locator('summary').click()
    await expect(notice.getByTestId('feed-comparison-remote-only').getByTestId('compared-finding'))
        .toContainText('No record in the feeds names this vulnerability.')

    await notice.getByTestId('vulnerability-check-again').click()
    await expect(notice.getByTestId('vulnerability-check-again-message')).toHaveText('Checking 1 version(s) again.')
    expect(requested).toEqual([{ product: 'legacy' }])
})
