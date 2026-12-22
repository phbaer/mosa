import { mkdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { test, expect, type Locator, type Page } from '@playwright/test'
import { mockTeamMappingApi } from './helpers/team-mapping'
import { routeMappingTeams } from './helpers/mapping-teams'
import ssvcModel from '../../mosa/resources/ssvc/deployer-1.0.0.json' with { type: 'json' }

const mockProjects = [
    { name: 'TestProject', uuid: 'p1', version: '2.0.0', classifier: 'APPLICATION' },
    { name: 'TestProject', uuid: 'p2', version: '1.1.0', classifier: 'APPLICATION' },
    { name: 'TestProject', uuid: 'p3', version: '1.0.0', classifier: 'APPLICATION' },
    { name: 'BillingAPI', uuid: 'p4', version: '3.4.1', classifier: 'APPLICATION' },
    { name: 'BillingAPI', uuid: 'p5', version: '3.3.0', classifier: 'APPLICATION' },
    { name: 'shared-runtime', uuid: 'p6', version: '5.2.0', classifier: 'LIBRARY' },
    { name: 'shared-runtime', uuid: 'p7', version: '5.1.4', classifier: 'LIBRARY' },
]

const mockStatistics = {
    severity_counts: {
        CRITICAL: 4,
        HIGH: 8,
        MEDIUM: 4,
        LOW: 1,
        INFO: 1,
        UNKNOWN: 0,
    },
    state_counts: {
        EXPLOITABLE: 3,
        IN_TRIAGE: 6,
        FALSE_POSITIVE: 2,
        NOT_AFFECTED: 3,
        RESOLVED: 2,
        NOT_SET: 3,
        MIXED: 2,
    },
    total_unique: 18,
    total_findings: 32,
    affected_projects_count: 3,
    version_counts: {
        '1.0.0': 9,
        '1.1.0': 8,
        '2.0.0': 10,
    },
    major_version_counts: {
        '1': 17,
        '2': 10,
    },
    major_version_details: {
        '1': {
            '1.0.0': 9,
            '1.1.0': 8,
        },
        '2': {
            '2.0.0': 10,
        },
    },
    major_version_severity_counts: {
        '1': { CRITICAL: 2, HIGH: 4, MEDIUM: 2, LOW: 1, INFO: 0, UNKNOWN: 0 },
        '2': { CRITICAL: 2, HIGH: 2, MEDIUM: 1, LOW: 0, INFO: 1, UNKNOWN: 0 },
    },
    version_severity_counts: {
        '1.0.0': { CRITICAL: 1, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0, UNKNOWN: 0 },
        '1.1.0': { CRITICAL: 1, HIGH: 1, MEDIUM: 1, LOW: 0, INFO: 0, UNKNOWN: 0 },
        '2.0.0': { CRITICAL: 2, HIGH: 2, MEDIUM: 0, LOW: 0, INFO: 1, UNKNOWN: 0 },
    },
}

const DOCS_THEME = process.env.MOSA_DOCS_THEME === 'light' ? 'light' : 'dark'
const DOCS_SCREENSHOTS_DIR = DOCS_THEME === 'light' ? '../docs/screenshots/light' : '../docs/screenshots'
const README_CAPTURE_BACKGROUND = DOCS_THEME === 'light' ? '#e6e3dc' : '#26282c'

function docsScreenshot(name: string) {
    return `${DOCS_SCREENSHOTS_DIR}/${name}.png`
}

const docsAgentEvidence = {
    kind: 'agent',
    evidence_id: 'ev_3f9c2a71d4e84b0f9a6c1e2d7b5a8c40',
    project_name: 'TestProject',
    vuln_id: 'CVE-2024-9999',
    scope: 'components',
    targets: [
        { component: 'platform-gateway', component_version: '2.5.0', project_version: '2.0.0', finding_uuid: 'f3' },
    ],
    title: 'Parser initialization is reachable only behind authentication',
    body_markdown: [
        '## What I checked',
        '',
        '- `GatewayBootstrap.configure()` registers the vulnerable parser for every `/api/v2/*` route.',
        '- `AuthFilter` runs before the parser; anonymous requests are rejected with 401.',
        '',
        '| File | Line | Finding |',
        '|---|---|---|',
        '| `src/boot/GatewayBootstrap.java` | 88 | parser registered |',
        '| `src/security/AuthFilter.java` | 41 | authentication required |',
        '',
        'The vulnerable path stays reachable to any signed-in user, so the finding is **exploitable** with low privileges.',
    ].join('\n'),
    references: ['https://github.com/example/platform-gateway/blob/main/src/boot/GatewayBootstrap.java#L88'],
    suggested_state: 'EXPLOITABLE',
    suggested_justification: null,
    confidence: 'medium',
    author: { username: 'analyst', agent_label: 'triage-bot', token_id: 'tok_7d2e', authority: 'ANALYST' },
    created_at: '2026-05-02T12:20:00Z',
    withdrawn: null,
    applications: [],
}

async function captureWithPadding(
    locator: Locator,
    path: string,
    padding = 24,
    extraBottomSpace = 0,
) {
    await locator.waitFor({ state: 'visible', timeout: 10000 })
    const ssvc = locator.getByTestId('ssvc-calculator')
    if (await ssvc.isVisible()) {
        await expect(ssvc.getByText(/^CERT\/CC /)).toBeVisible()
    }
    await locator.scrollIntoViewIfNeeded({ timeout: 5000 }).catch(() => undefined)
    await locator.evaluate((element, { background, capturePadding, extraBottomSpace }) => {
        const htmlElement = element as HTMLElement
        htmlElement.dataset.docsOriginalStyle = htmlElement.getAttribute('style') ?? ''
        htmlElement.style.border = `${capturePadding}px solid ${background}`
        htmlElement.style.boxSizing = 'content-box'
        htmlElement.style.backgroundClip = 'padding-box'
        if (extraBottomSpace > 0) htmlElement.style.paddingBottom = `${extraBottomSpace}px`
    }, { background: README_CAPTURE_BACKGROUND, capturePadding: padding, extraBottomSpace })

    try {
        await locator.screenshot({ path, timeout: 20000 })
    } finally {
        await locator.evaluate((element) => {
            const htmlElement = element as HTMLElement
            const originalStyle = htmlElement.dataset.docsOriginalStyle ?? ''
            if (originalStyle) {
                htmlElement.setAttribute('style', originalStyle)
            } else {
                htmlElement.removeAttribute('style')
            }
            delete htmlElement.dataset.docsOriginalStyle
        })
    }
}

async function openProjectCard(page: Page, groupId: string) {
    const listCard = page.locator(`.vuln-card[data-group-id="${groupId}"]`)
    await expect(listCard).toBeVisible({ timeout: 20000 })
    await listCard.click()

    const inspector = page.getByTestId('vuln-detail-inspector')
    await expect(inspector).toBeVisible({ timeout: 10000 })

    const detailCard = inspector.locator('.vuln-card').first()
    await expect(detailCard.getByRole('tab', { name: 'Context' })).toBeVisible({ timeout: 10000 })
    await detailCard.getByRole('tab', { name: 'Context' }).click()
    await expect(detailCard.getByTestId('finding-context')).toBeVisible({ timeout: 10000 })
    return detailCard
}

/** Capture the review pane together with the backlog and filtered statistics. */
async function captureWorkspace(card: Locator, path: string) {
    const page = card.page()
    await expect(page.getByTestId('review-backlog-heading')).toBeInViewport()
    await expect(page.getByRole('complementary', { name: 'Filtered statistics' })).toBeInViewport()
    await page.screenshot({ path, animations: 'disabled' })
}

async function selectDetailTab(card: Locator, name: string) {
    const tab = card.getByRole('tab', { name })
    await expect(tab).toBeVisible({ timeout: 10000 })
    await tab.click()
    await expect(tab).toHaveAttribute('aria-selected', 'true', { timeout: 10000 })
}

async function mockCommonShell(page: Page) {
    await page.setViewportSize({ width: 1800, height: 1400 })

    await page.route('**/api/ssvc/models', route => route.fulfill({ json: { models: [ssvcModel] } }))
    await page.route('**/api/ssvc/exploitation**', route => route.fulfill({ json: {
        enabled: true, auto_fill: false, retry_after: 0, suggestion: null, sources: [],
    } }))
    await page.route('**/api/settings/team-groups', route => route.fulfill({ json: {} }))
    // Saved views (ADR 0015): a personal and a shared view, the shared one the
    // reviewers' default for all projects.
    const docsView = (code: string, name: string, scope: string, project: string | null, query: string, editable = true) => ({
        code, name, scope, project, query, owner: 'reviewer', created_at: '', updated_at: '', updated_by: 'reviewer', editable,
    })
    await page.route('**/api/views?**', route => route.fulfill({ json: {
        views: [
            docsView('k7m2p9qa', 'Release 7.2 freeze', 'personal', 'TestProject', 'awaiting_review=false&cutoff=2026-03-01&versions=2.0.0'),
            docsView('r4t8w2ze', 'Platform triage', 'global', null, 'awaiting_review=false&lifecycle=OPEN&lifecycle=INCOMPLETE&teams=PlatformTeam'),
        ],
        defaults: {
            user_project: null, user_all: null, role_project: null, role_all: null,
            roles: { REVIEWER: { project: null, all: null }, ANALYST: { project: null, all: 'r4t8w2ze' } },
            effective: { source: 'builtin', code: null, query: null },
        },
        role: 'REVIEWER',
        can_manage_global: true,
        limits: {},
    } }))

    await page.route('**/auth/me', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ username: 'reviewer', role: 'REVIEWER' }),
        })
    })

    await page.route('**/api/version', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ version: '1.0.0', build: 'docs', ticket_required_states: ['EXPLOITABLE', 'RESOLVED', 'IN_TRIAGE'] }),
        })
    })

    await page.route('**/api/metadata', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({
                authors: ['phbaer <phbaer@example.invalid>'],
                urls: {
                    'Main repo': 'https://git.baer.one/phbaer/dtvp',
                    GitHub: 'https://github.com/phbaer/dtvp',
                },
            }),
        })
    })

    await page.route('**/api/changelog', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ content: '## Changelog\n\nDocumentation screenshot refresh.' }),
        })
    })

    await page.route('**/api/cache-status', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({
                fully_cached: true,
                last_refreshed_at: '2026-05-02T12:00:00Z',
                projects: 3,
                active_projects: 3,
                cached_findings: 32,
                cached_boms: 7,
                cached_analyses: 18,
                pending_updates: 0,
            }),
        })
    })

    await page.route('**/api/projects*', async (route) => {
        const url = new URL(route.request().url())
        const name = (url.searchParams.get('name') || '').toLowerCase()
        const filtered = name
            ? mockProjects.filter((project) => project.name.toLowerCase().includes(name))
            : mockProjects
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify(filtered),
        })
    })

    const selectorMapping = {
        'platform-gateway': ['PlatformTeam', 'LegacyPlatformAlias'],
        'service-shell': ['PlatformTeam', 'OldShellTeam'],
        'api-gateway': ['EdgeTeam', 'LegacyEdgeAlias'],
        'parser-wrapper': ['RuntimeTeam', 'LegacyRuntimeAlias'],
        'validation-core': ['RuntimeTeam', 'HistoricRuntimeAlias'],
        'frontend-shell': ['UXTeam', 'LegacyUXAlias'],
        '*': 'Unassigned',
    }
    await routeMappingTeams(page, selectorMapping)
    await page.route('**/api/settings/mapping', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify(selectorMapping),
        })
    })

    await page.route('**/api/settings/roles', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({
                reviewer: 'REVIEWER',
                analyst: 'ANALYST',
                release_manager: 'REVIEWER',
            }),
        })
    })

    await page.route('**/api/settings/rescore-rules', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({
                transitions: [
                    { trigger: { state: 'IN_TRIAGE' }, to: 'RESOLVED', requiresJustification: true },
                    { trigger: { state: 'EXPLOITABLE' }, to: 'NOT_AFFECTED', requiresJustification: true },
                ],
            }),
        })
    })

    await page.route('**/api/settings/auto-analysis-guidance', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({
                components: {
                    'keycloak-extension': 'Also consider the surrounding Keycloak runtime when evaluating reachability.',
                },
            }),
        })
    })

    await page.route('**/api/project-archives/snapshots', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify([
                {
                    filename: 'TestProject-2026-05-02.mosa-project-archive.zip',
                    size: 245760,
                    modified_at: '2026-05-02T12:00:00Z',
                    project_name: 'TestProject',
                    created_at: '2026-05-02T12:00:00Z',
                    version_count: 3,
                },
                {
                    filename: 'BillingAPI-2026-05-01.mosa-project-archive.zip',
                    size: 184320,
                    modified_at: '2026-05-01T18:30:00Z',
                    project_name: 'BillingAPI',
                    created_at: '2026-05-01T18:30:00Z',
                    version_count: 2,
                },
            ]),
        })
    })

    await page.route('**/api/known-users', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify(['reviewer', 'analyst', 'release_manager', 'dev_lead', 'security_team']),
        })
    })

    // Code evidence an AI agent added through MCP (see docs/ai-access.md).
    await page.route('**/api/projects/*/vulnerabilities/*/code-evidence**', async (route) => {
        const url = new URL(route.request().url())
        const pathParts = url.pathname.split('/').map(part => decodeURIComponent(part))
        const vulnId = pathParts[pathParts.indexOf('vulnerabilities') + 1] || ''
        const items = vulnId === 'CVE-2024-9999' ? [docsAgentEvidence] : []
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ items, withdrawn_count: 0 }),
        })
    })

    await page.route('**/api/statistics*', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify(mockStatistics),
        })
    })

    await page.route('**/api/tasks/group-vulns**', async (route) => {
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ task_id: 'task-docs' }),
        })
    })

    const docsGroupedVulns = [
                    {
                        id: 'CVE-2024-9999',
                        title: 'Critical dependency issue in shared parser',
                        description: [
                            'A crafted document makes `shared-parser` read past the end of its input buffer while it resolves nested entity references.',
                            'An unauthenticated remote attacker who can submit documents to a service using the parser can leak process memory or crash the process.',
                            '',
                            'Versions before 4.3.0 are affected. The `platform-gateway` bundles the parser directly; other components reach it transitively.',
                        ].join('\n'),
                        cwes: [{ id: 125, name: 'Out-of-bounds Read' }],
                        recommendation: 'Upgrade shared-parser to 4.3.0 or later, or disable entity resolution in the parser configuration.',
                        severity: 'CRITICAL',
                        cvss: 9.8,
                        cvss_score: 9.8,
                        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                        rescored_cvss: 8.8,
                        rescored_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MPR:L',
                        tags: ['PlatformTeam', 'LegacyPlatformAlias'],
                        affected_versions: [
                            {
                                project_name: 'TestProject',
                                project_version: '1.0.0',
                                project_uuid: 'p3',
                                components: [
                                    {
                                        component_name: 'shared-parser',
                                        component_version: '4.2.1',
                                        component_uuid: 'c1',
                                        finding_uuid: 'f1',
                                        vulnerability_uuid: 'v1',
                                        published_ms: Date.UTC(2024, 1, 8),
                                        attributed_on: Date.UTC(2026, 3, 6),
                                        analysis_state: 'IN_TRIAGE',
                                        analysis_details: '--- [Team: LegacyPlatformAlias] [State: IN_TRIAGE] [Assessed By: reviewer] [Date: 1710000000000] [Justification: CODE_NOT_PRESENT] ---\nLegacy alias assessment block retained for compatibility.',
                                        tags: ['LegacyPlatformAlias'],
                                        dependency_chains: [
                                            'TestProject -> platform-gateway -> shared-parser',
                                            'TestProject -> service-shell -> api-gateway -> parser-wrapper -> shared-parser',
                                            'TestProject -> service-shell -> gateway-facade -> parser-wrapper -> shared-parser',
                                            'TestProject -> service-shell -> request-router -> parser-wrapper -> shared-parser',
                                            'TestProject -> service-shell -> telemetry-bridge -> parser-wrapper -> validation-core -> shared-parser',
                                            'TestProject -> batch-runner -> import-pipeline -> parser-wrapper -> validation-core -> shared-parser',
                                        ],
                                        is_direct_dependency: false,
                                    },
                                ],
                            },
                            {
                                project_name: 'TestProject',
                                project_version: '1.1.0',
                                project_uuid: 'p2',
                                components: [
                                    {
                                        component_name: 'shared-parser',
                                        component_version: '4.2.2',
                                        component_uuid: 'c2',
                                        finding_uuid: 'f2',
                                        vulnerability_uuid: 'v1',
                                        analysis_state: 'IN_TRIAGE',
                                        analysis_details: '--- [Team: PlatformTeam] [State: IN_TRIAGE] [Assessed By: reviewer] [Date: 1711000000000] [Justification: CODE_NOT_PRESENT] [Ticket: PLAT-42] ---\nPrimary assessment block.',
                                        tags: ['PlatformTeam'],
                                        dependency_chains: [
                                            'TestProject -> service-shell -> api-gateway -> parser-wrapper -> shared-parser',
                                        ],
                                        is_direct_dependency: false,
                                    },
                                ],
                            },
                            {
                                project_name: 'TestProject',
                                project_version: '2.0.0',
                                project_uuid: 'p1',
                                components: [
                                    {
                                        component_name: 'platform-gateway',
                                        component_version: '2.5.0',
                                        component_uuid: 'c3',
                                        finding_uuid: 'f3',
                                        vulnerability_uuid: 'v1',
                                        analysis_state: 'NOT_SET',
                                        analysis_details: '',
                                        tags: ['PlatformTeam'],
                                        dependency_chains: [
                                            'TestProject -> platform-gateway',
                                        ],
                                        is_direct_dependency: true,
                                    },
                                ],
                            },
                        ],
                    },
                    {
                        id: 'CVE-2023-1111',
                        title: 'Secondary issue for filter counts',
                        description: 'Used to show dashboarded counts and additional project data.',
                        severity: 'HIGH',
                        cvss: 7.4,
                        cvss_score: 7.4,
                        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N',
                        tags: ['UXTeam'],
                        affected_versions: [
                            {
                                project_name: 'TestProject',
                                project_version: '2.0.0',
                                project_uuid: 'p1',
                                components: [
                                    {
                                        component_name: 'frontend-shell',
                                        component_version: '8.4.0',
                                        component_uuid: 'c4',
                                        finding_uuid: 'f4',
                                        vulnerability_uuid: 'v2',
                                        analysis_state: 'NOT_SET',
                                        analysis_details: '',
                                        tags: ['UXTeam'],
                                        dependency_chains: [
                                            'TestProject -> frontend-shell',
                                        ],
                                        is_direct_dependency: true,
                                    },
                                ],
                            },
                        ],
                    },
                    {
                        id: 'CVE-2022-5555',
                        title: 'Fully assessed low-severity issue in logging library',
                        description: 'A vulnerability that has been fully assessed and approved via the structured workflow.',
                        severity: 'LOW',
                        cvss: 3.1,
                        cvss_score: 3.1,
                        cvss_vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:L',
                        tags: ['PlatformTeam'],
                        affected_versions: [
                            {
                                project_name: 'TestProject',
                                project_version: '2.0.0',
                                project_uuid: 'p1',
                                components: [
                                    {
                                        component_name: 'logging-core',
                                        component_version: '1.8.3',
                                        component_uuid: 'c5',
                                        finding_uuid: 'f5',
                                        vulnerability_uuid: 'v3',
                                        analysis_state: 'NOT_AFFECTED',
                                        analysis_details: '--- [Team: General] [State: NOT_AFFECTED] [Assessed By: reviewer] [Date: 1712000000000] [Justification: VULNERABLE_CODE_NOT_IN_EXECUTION_PATH] ---\nLogging path not reachable in production configuration.\n\n--- [Team: PlatformTeam] [State: NOT_AFFECTED] [Assessed By: analyst] [Date: 1711500000000] [Justification: VULNERABLE_CODE_NOT_IN_EXECUTION_PATH] ---\nConfirmed: logging only used in debug mode.',
                                        tags: ['PlatformTeam'],
                                        dependency_chains: [
                                            'TestProject -> platform-gateway -> logging-core',
                                        ],
                                        is_direct_dependency: false,
                                    },
                                ],
                            },
                        ],
                    },
                    {
                        id: 'CVE-2024-3001',
                        title: 'Review the revised gateway assessment',
                        description: 'The application gateway loads the affected parser only when the optional document import feature is enabled.',
                        reopening: [{
                            team: 'EdgeTeam', reason_code: 'assessment_changed', reason: 'Assessment changed: rationale.',
                            author: 'analyst', reviewer: 'reviewer', reviewed_at_ms: 1712900000000,
                            created_at: '2024-04-13T10:40:00Z', component_name: 'api-gateway', project_version: '2.0.0',
                        }],
                        cwes: [{ id: 400, name: 'Uncontrolled Resource Consumption' }],
                        severity: 'HIGH',
                        cvss: 7.5,
                        cvss_score: 7.5,
                        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
                        tags: ['EdgeTeam'],
                        assignees: ['analyst', 'dev_lead'],
                        affected_versions: [
                            {
                                project_name: 'TestProject',
                                project_version: '2.0.0',
                                project_uuid: 'p1',
                                components: [
                                    {
                                        component_name: 'api-gateway',
                                        component_version: '3.1.0',
                                        component_uuid: 'c6',
                                        finding_uuid: 'f6',
                                        vulnerability_uuid: 'v4',
                                        analysis_state: 'FALSE_POSITIVE',
                                        analysis_details: '--- [Team: EdgeTeam] [State: FALSE_POSITIVE] [Assessed By: analyst] [Date: 1713000000000] [Justification: REQUIRES_ENVIRONMENT] [Assigned: analyst, dev_lead] [Status: Pending Review] ---\nAffected code path is behind a feature flag not enabled in production.',
                                        tags: ['EdgeTeam'],
                                        dependency_chains: [
                                            'TestProject -> api-gateway',
                                        ],
                                        is_direct_dependency: true,
                                    },
                                ],
                            },
                        ],
                    },
                    {
                        id: 'CVE-2024-4002',
                        code_assessment_status: 'auto',
                        title: 'Incomplete assessment — RuntimeTeam has not yet assessed',
                        description: 'Some teams have assessed this vulnerability but others have not, leaving it in an incomplete state.',
                        severity: 'MEDIUM',
                        cvss: 5.3,
                        cvss_score: 5.3,
                        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N',
                        tags: ['PlatformTeam', 'RuntimeTeam'],
                        assignees: ['security_team'],
                        affected_versions: [
                            {
                                project_name: 'TestProject',
                                project_version: '2.0.0',
                                project_uuid: 'p1',
                                components: [
                                    {
                                        component_name: 'parser-wrapper',
                                        component_version: '2.0.5',
                                        component_uuid: 'c7',
                                        finding_uuid: 'f7',
                                        vulnerability_uuid: 'v5',
                                        analysis_state: 'IN_TRIAGE',
                                        analysis_details: '--- [Team: PlatformTeam] [State: IN_TRIAGE] [Assessed By: reviewer] [Date: 1713100000000] [Assigned: security_team] ---\nUnder investigation by platform team.',
                                        tags: ['PlatformTeam', 'RuntimeTeam'],
                                        dependency_chains: [
                                            'TestProject -> service-shell -> parser-wrapper',
                                        ],
                                        is_direct_dependency: false,
                                    },
                                ],
                            },
                        ],
                    },
                    {
                        id: 'CVE-2024-5003',
                        title: 'Request validation varies by deployment',
                        description: 'The service shell uses validation-core to process requests. Exposure depends on which validation path the deployment enables.',
                        severity: 'HIGH',
                        cvss: 8.1,
                        cvss_score: 8.1,
                        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N',
                        tags: ['PlatformTeam', 'EdgeTeam'],
                        affected_versions: [
                            {
                                project_name: 'TestProject',
                                project_version: '2.0.0',
                                project_uuid: 'p1',
                                components: [
                                    {
                                        component_name: 'validation-core',
                                        component_version: '1.3.0',
                                        component_uuid: 'c8',
                                        finding_uuid: 'f8',
                                        vulnerability_uuid: 'v6',
                                        analysis_state: 'IN_TRIAGE',
                                        analysis_details: '--- [Team: PlatformTeam] [State: IN_TRIAGE] [Assessed By: reviewer] [Date: 1713200000000] ---\nStill evaluating impact.\n\n--- [Team: EdgeTeam] [State: NOT_AFFECTED] [Assessed By: analyst] [Date: 1713100000000] [Justification: REQUIRES_ENVIRONMENT] ---\nNot reachable via our edge configuration.',
                                        tags: ['PlatformTeam', 'EdgeTeam'],
                                        dependency_chains: [
                                            'TestProject -> service-shell -> validation-core',
                                        ],
                                        is_direct_dependency: false,
                                    },
                                ],
                            },
                        ],
                    },
                    {
                        id: 'CVE-2024-6004',
                        title: 'Rescored vulnerability — CVSS adjusted after contextual analysis',
                        description: 'This vulnerability has been rescored from a high base score to a lower contextual score after environment analysis.',
                        severity: 'HIGH',
                        cvss: 7.2,
                        cvss_score: 7.2,
                        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H',
                        rescored_cvss: 4.1,
                        rescored_vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H/MAV:L/MAC:H/MPR:H',
                        tags: ['UXTeam'],
                        assignees: ['reviewer'],
                        affected_versions: [
                            {
                                project_name: 'TestProject',
                                project_version: '2.0.0',
                                project_uuid: 'p1',
                                components: [
                                    {
                                        component_name: 'frontend-shell',
                                        component_version: '8.4.0',
                                        component_uuid: 'c9',
                                        finding_uuid: 'f9',
                                        vulnerability_uuid: 'v7',
                                        analysis_state: 'NOT_AFFECTED',
                                        analysis_details: '--- [Team: General] [State: NOT_AFFECTED] [Assessed By: reviewer] [Date: 1713300000000] [Justification: VULNERABLE_CODE_NOT_IN_EXECUTION_PATH] [Rescored: 4.1] [Rescored Vector: CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H/MAV:L/MAC:H/MPR:H] [Assigned: reviewer] ---\nAttack vector requires local access which is not applicable in our deployment.',
                                        tags: ['UXTeam'],
                                        dependency_chains: [
                                            'TestProject -> frontend-shell',
                                        ],
                                        is_direct_dependency: true,
                                    },
                                ],
                            },
                        ],
                    },
    ]
    // Served at request time: a test may adjust a group before it opens the page.
    currentDocsGroups = docsGroupedVulns

    const docsGroupCounts = {
        total: docsGroupedVulns.length,
        lifecycle: {
            OPEN: 1,
            ASSESSED: 2,
            ASSESSED_LEGACY: 0,
            INCOMPLETE: 1,
            INCONSISTENT: 2,
            NEEDS_APPROVAL: 1,
            READY_FOR_APPROVAL: 1,
        },
        analysis: {
            NOT_SET: 1,
            EXPLOITABLE: 0,
            IN_TRIAGE: 3,
            RESOLVED: 0,
            FALSE_POSITIVE: 1,
            NOT_AFFECTED: 2,
        },
        dependency_relationship: {
            direct: 4,
            transitive: 3,
            unknown: 0,
        },
        cvss_version_mismatch: 0,
        awaiting_review: 1,
        ids: Object.fromEntries(docsGroupedVulns.map((group) => [group.id, 1])),
        versions: { '1.0.0': 1, '1.1.0': 1, '2.0.0': docsGroupedVulns.length },
        tags: { PlatformTeam: 4, EdgeTeam: 2, RuntimeTeam: 1, UXTeam: 2 },
        assignees: { analyst: 1, dev_lead: 1, security_team: 1, reviewer: 1 },
        components: {
            'platform-gateway': 1,
            'frontend-shell': 2,
            'logging-core': 1,
            'api-gateway': 1,
            'parser-wrapper': 1,
            'validation-core': 1,
        },
        team_tags: {
            PlatformTeam: { open: 2, assessed: 1 },
            EdgeTeam: { open: 1, assessed: 1 },
            RuntimeTeam: { open: 1, assessed: 0 },
            UXTeam: { open: 1, assessed: 1 },
        },
        cutoff: 30,
        cutoff_unknown: 0,
    }
    const docsTaskLog = [
        'Starting...',
        'Fetching projects...',
        'Found 3 versions. Fetching vulnerabilities...',
        'Processed version 1.0.0 (1/3)...',
        'Processed version 1.1.0 (2/3)...',
        'Processed version 2.0.0 (3/3)...',
        'Grouping vulnerabilities...',
    ]
    // Status and analysis state of each fixture vulnerability, as the cards
    // show them; the mock counts the listed ones the way the server does.
    const docsListStates: Record<string, [string, string]> = {
        'CVE-2024-9999': ['INCONSISTENT', 'IN_TRIAGE'],
        'CVE-2023-1111': ['OPEN', 'NOT_SET'],
        'CVE-2022-5555': ['ASSESSED', 'NOT_AFFECTED'],
        'CVE-2024-3001': ['NEEDS_APPROVAL', 'FALSE_POSITIVE'],
        'CVE-2024-4002': ['INCOMPLETE', 'IN_TRIAGE'],
        'CVE-2024-5003': ['ASSESSED', 'IN_TRIAGE'],
        'CVE-2024-6004': ['ASSESSED', 'NOT_AFFECTED'],
    }
    // Recorded coverage in the screenshot dataset, keyed by canonical team name.
    const docsTeamCoverage: Record<string, Record<string, 'open' | 'assessed'>> = {
        'CVE-2024-9999': { PlatformTeam: 'assessed' },
        'CVE-2023-1111': { UXTeam: 'open' },
        'CVE-2022-5555': { PlatformTeam: 'assessed' },
        'CVE-2024-3001': { EdgeTeam: 'assessed' },
        'CVE-2024-4002': { PlatformTeam: 'assessed', RuntimeTeam: 'open' },
        'CVE-2024-5003': { PlatformTeam: 'assessed', EdgeTeam: 'assessed' },
        'CVE-2024-6004': { UXTeam: 'assessed' },
    }
    const statusCountsFor = (items: typeof docsGroupedVulns) => {
        const lifecycle: Record<string, number> = { OPEN: 0, ASSESSED: 0, ASSESSED_LEGACY: 0, INCOMPLETE: 0, INCONSISTENT: 0, NEEDS_APPROVAL: 0, READY_FOR_APPROVAL: 0 }
        const analysis: Record<string, number> = { NOT_SET: 0, EXPLOITABLE: 0, IN_TRIAGE: 0, RESOLVED: 0, FALSE_POSITIVE: 0, NOT_AFFECTED: 0 }
        const originalSeverity: Record<string, number> = {}
        const dependency = { direct: 0, transitive: 0, unknown: 0 }
        const teamCounts: Record<string, { open: number; assessed: number }> = {}
        for (const item of items) {
            const flags = item.affected_versions.flatMap(version => version.components.map(component => component.is_direct_dependency))
            if (flags.includes(true)) dependency.direct++
            else if (flags.includes(false)) dependency.transitive++
            else dependency.unknown++
            for (const [team, coverage] of Object.entries(docsTeamCoverage[item.id] || {})) {
                const counts = teamCounts[team] ||= { open: 0, assessed: 0 }
                counts[coverage]++
            }
            const severity = item.severity
            originalSeverity[severity] = (originalSeverity[severity] || 0) + 1
            const [status, state] = docsListStates[item.id] || ['OPEN', 'NOT_SET']
            lifecycle[status] = (lifecycle[status] || 0) + 1
            if (status === 'NEEDS_APPROVAL') lifecycle.READY_FOR_APPROVAL! += 1
            analysis[state] = (analysis[state] || 0) + 1
        }
        return {
            lifecycle, analysis, original_severity: originalSeverity,
            dependency_relationship: dependency, team_tags: teamCounts,
        }
    }
    const isAwaitingReview = (group: any) => group.list_metadata?.is_pending
        ?? (group.affected_versions || []).some((version: any) => (version.components || [])
            .some((component: any) => String(component.analysis_details || '').includes('[Status: Pending Review]')))
    const docsTaskWindowResponse = (url: URL, allItems = docsGroupedVulns) => {
        const awaitingItems = url.searchParams.get('awaiting_review') === 'true'
            ? allItems.filter(isAwaitingReview)
            : allItems
        const assignee = url.searchParams.get('assignee')
        const items = assignee ? awaitingItems.filter(group => group.assignees?.includes(assignee)) : awaitingItems
        const filteredCounts = {
            ...docsGroupCounts,
            ...statusCountsFor(items),
            total: items.length,
        }

        return {
            items: items,
            total: docsGroupedVulns.length,
            filtered: items.length,
            counts: {
                all: docsGroupCounts,
                filtered: filteredCounts,
            },
            offset: Number(url.searchParams.get('offset') || 0),
            limit: Number(url.searchParams.get('limit') || 250),
            cursor: null,
            next_cursor: null,
            has_more: false,
            sort: url.searchParams.get('sort') || 'exploitation',
            order: url.searchParams.get('order') === 'asc' ? 'asc' : 'desc',
            result_mode: 'summary',
            source_result_mode: 'summary',
            partial: false,
            partial_versions_completed: null,
            partial_total_versions: null,
        }
    }

    await page.route('**/api/tasks/task-docs**', async (route) => {
        const url = new URL(route.request().url())
        const groupMatch = url.pathname.match(/\/groups\/([^/]+)$/)

        if (groupMatch) {
            const groupId = decodeURIComponent(groupMatch[1] || '')
            const group = docsGroupedVulns.find((entry) => entry.id === groupId)
            await route.fulfill({
                status: group ? 200 : 404,
                contentType: 'application/json',
                body: JSON.stringify(group || { detail: 'Not found' }),
            })
            return
        }

        if (url.pathname.endsWith('/groups') || url.pathname.endsWith('/group-details')) {
            await route.fulfill({
                status: 200,
                contentType: 'application/json',
                body: JSON.stringify(docsTaskWindowResponse(url)),
            })
            return
        }

        if (url.pathname.endsWith('/events')) {
            await route.fulfill({
                contentType: 'application/x-ndjson',
                body: JSON.stringify({ status: 'completed', result_mode: 'summary' }) + '\n',
            })
            return
        }

        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({
                status: 'completed',
                progress: 100,
                message: 'Grouping vulnerabilities...',
                result_mode: 'summary',
                partial_result_available: true,
                partial_versions_completed: 3,
                partial_total_versions: 3,
                log: docsTaskLog,
                result: docsGroupedVulns,
            }),
        })
    })

    await page.route('**/api/assessments/details', async (route) => {
        const body = route.request().postDataJSON()

        const detailsMap: Record<string, { state: string; details: string }> = {
            c1: {
                state: 'IN_TRIAGE',
                details: '--- [Team: LegacyPlatformAlias] [State: IN_TRIAGE] [Assessed By: reviewer] [Date: 1710000000000] [Justification: CODE_NOT_PRESENT] ---\nLegacy alias assessment block retained for compatibility.',
            },
            c2: {
                state: 'IN_TRIAGE',
                details: '--- [Team: PlatformTeam] [State: IN_TRIAGE] [Assessed By: reviewer] [Date: 1711000000000] [Justification: CODE_NOT_PRESENT] [Ticket: PLAT-42] ---\nPrimary assessment block.',
            },
            c5: {
                state: 'NOT_AFFECTED',
                details: '--- [Team: General] [State: NOT_AFFECTED] [Assessed By: reviewer] [Date: 1712000000000] [Justification: VULNERABLE_CODE_NOT_IN_EXECUTION_PATH] ---\nLogging path not reachable in production configuration.\n\n--- [Team: PlatformTeam] [State: NOT_AFFECTED] [Assessed By: analyst] [Date: 1711500000000] [Justification: VULNERABLE_CODE_NOT_IN_EXECUTION_PATH] ---\nConfirmed: logging only used in debug mode.',
            },
            c6: {
                state: 'FALSE_POSITIVE',
                details: '--- [Team: EdgeTeam] [State: FALSE_POSITIVE] [Assessed By: analyst] [Date: 1713000000000] [Justification: REQUIRES_ENVIRONMENT] [Assigned: analyst, dev_lead] [Status: Pending Review] ---\nAffected code path is behind a feature flag not enabled in production.',
            },
            c7: {
                state: 'IN_TRIAGE',
                details: '--- [Team: PlatformTeam] [State: IN_TRIAGE] [Assessed By: reviewer] [Date: 1713100000000] [Assigned: security_team] ---\nUnder investigation by platform team.',
            },
            c8: {
                state: 'IN_TRIAGE',
                details: '--- [Team: PlatformTeam] [State: IN_TRIAGE] [Assessed By: reviewer] [Date: 1713200000000] ---\nStill evaluating impact.\n\n--- [Team: EdgeTeam] [State: NOT_AFFECTED] [Assessed By: analyst] [Date: 1713100000000] [Justification: REQUIRES_ENVIRONMENT] ---\nNot reachable via our edge configuration.',
            },
            c9: {
                state: 'NOT_AFFECTED',
                details: '--- [Team: General] [State: NOT_AFFECTED] [Assessed By: reviewer] [Date: 1713300000000] [Justification: VULNERABLE_CODE_NOT_IN_EXECUTION_PATH] [Rescored: 4.1] [Rescored Vector: CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H/MAV:L/MAC:H/MPR:H] [Assigned: reviewer] ---\nAttack vector requires local access which is not applicable in our deployment.',
            },
        }

        const results = (body.instances || []).map((inst: any) => {
            const entry = detailsMap[inst.component_uuid] || { state: 'NOT_SET', details: '' }
            return {
                finding_uuid: inst.finding_uuid,
                project_uuid: inst.project_uuid,
                component_uuid: inst.component_uuid,
                vulnerability_uuid: inst.vulnerability_uuid,
                analysis: {
                    state: entry.state,
                    analysisState: entry.state,
                    isSuppressed: false,
                    analysisDetails: entry.details,
                    analysisComments: [],
                },
            }
        })
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify(results),
        })
    })

    await page.addInitScript(() => {
        globalThis.localStorage.setItem('mosa_last_seen_version', '1.0.0')
    })
}


// The fixture groups of the current test (set up in mockApis).
let currentDocsGroups: any[] = []

// CVE-2024-5003 with a real conflict: PlatformTeam contradicts itself. Teams
// that decide differently are not a conflict, so the shared fixture (two
// teams that disagree, used by the team overview) does not show one.
const routeSelfContradictingConflict = async (page: Page) => {
    const details = '--- [Team: PlatformTeam] [State: IN_TRIAGE] [Assessed By: reviewer] [Date: 1713200000000] ---\nStill evaluating impact.\n\n'
        + '--- [Team: PlatformTeam] [State: NOT_AFFECTED] [Assessed By: analyst] [Date: 1713100000000] [Justification: REQUIRES_ENVIRONMENT] ---\nNot reachable via our edge configuration.'
    for (const group of currentDocsGroups.filter(entry => entry.id === 'CVE-2024-5003')) {
        for (const version of group.affected_versions) {
            for (const component of version.components) component.analysis_details = details
        }
    }
    await page.route('**/api/assessments/details', async (route) => {
        const body = route.request().postDataJSON()
        if (!(body.instances || []).some((instance: any) => instance.component_uuid === 'c8')) {
            await route.fallback()
            return
        }
        await route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify((body.instances || []).map((instance: any) => ({
                ...instance,
                analysis: { state: 'IN_TRIAGE', analysisState: 'IN_TRIAGE', isSuppressed: false, analysisDetails: details, analysisComments: [] },
            }))),
        })
    })
}

test.describe('Capture README screenshots', () => {
    test.beforeAll(() => {
        mkdirSync(resolve(process.cwd(), DOCS_SCREENSHOTS_DIR), { recursive: true })
    })

    test.beforeEach(async ({ page }) => {
        await page.addInitScript((theme) => {
            localStorage.setItem('mosa_theme', theme)
        }, DOCS_THEME)
        await mockCommonShell(page)
    })

    test('capture login screenshot', async ({ page }) => {
        await page.goto('/login')
        await expect(page.getByRole('button', { name: 'Sign in with SSO' })).toBeVisible()

        await captureWithPadding(page.getByTestId('login-card'), docsScreenshot('login'), 16)
    })

    test('capture about mosa dialog screenshot', async ({ page }) => {
        await page.goto('/')
        await page.getByTestId('app-menu-toggle').click()
        await page.getByTestId('menu-about').click()
        const dialog = page.getByTestId('about-dialog')
        await expect(dialog).toBeVisible()
        await expect(dialog.getByTestId('about-version')).toContainText('mosa v1.0.0 (build docs)')
        await expect(dialog.getByTestId('about-backend-sbom')).toHaveAttribute('href', '/api/sbom/backend')
        await expect(dialog.getByTestId('about-frontend-sbom')).toHaveAttribute('href', '/api/sbom/frontend')
        await expect(dialog.getByTestId('about-melo')).toBeVisible()
        await expect(dialog.getByTestId('about-ecosystem')).toBeVisible()
        await captureWithPadding(dialog, docsScreenshot('about-mosa'))
    })

    test('capture dashboard screenshot', async ({ page }) => {
        await page.goto('/')
        await expect(page.getByRole('link', { name: 'TestProject' }).first()).toBeVisible({ timeout: 10000 })
        await expect(page.getByRole('link', { name: 'BillingAPI' }).first()).toBeVisible({ timeout: 10000 })
        await expect(page.getByText('LIBRARY')).toBeVisible({ timeout: 10000 })

        await captureWithPadding(page.locator('main > div').first(), docsScreenshot('dashboard'))
    })

    test('capture project view screenshot', async ({ page }) => {
        await page.setViewportSize({ width: 1800, height: 1100 })
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        const card = await openProjectCard(page, 'CVE-2024-5003')
        const context = card.getByTestId('finding-context')
        await expect(context.getByRole('heading', { name: 'Decision and rationale' })).toBeVisible()
        await captureWorkspace(card, docsScreenshot('project-view'))
        await context.screenshot({ path: docsScreenshot('vuln-card-overview'), animations: 'disabled' })

        await page.getByRole('button', { name: /Back to findings/ }).click()
        const differing = await openProjectCard(page, 'CVE-2024-9999')
        await differing.getByTestId('card-differences-open').click()
        // The comparison opens in a dropdown on the page, outside the card.
        const differences = page.getByTestId('finding-differences')
        await expect(differences).toBeVisible()
        await captureWithPadding(differences, docsScreenshot('assessment-differences'))
    })

    test('capture global review CVSS and rescoring screenshot', async ({ page }) => {
        await page.setViewportSize({ width: 2200, height: 2600 })
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        const card = await openProjectCard(page, 'CVE-2024-6004')
        await selectDetailTab(card, 'Assessment')
        await expect(card.getByRole('heading', { name: 'CVSS Calculator', exact: true })).toBeVisible({ timeout: 10000 })
        await expect(card.getByRole('heading', { name: 'SSVC · Deployment priority' })).toBeVisible()
        await expect(card.locator('#cvss-vector-input')).toBeVisible({ timeout: 10000 })

        const tools = card.getByTestId('global-cvss-rescoring')
        const cvss = await tools.getByTestId('cvss-tool').boundingBox()
        const ssvc = await tools.getByTestId('ssvc-calculator').boundingBox()
        expect(cvss && ssvc && ssvc.x >= cvss.x + cvss.width).toBeTruthy()
        await tools.screenshot({ path: docsScreenshot('vuln-card-cvss-rescoring'), animations: 'disabled' })
    })

    test('capture assessment workspace screenshot', async ({ page }) => {
        await page.route('**/auth/me', route => route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ username: 'analyst', role: 'ANALYST' }),
        }))
        await page.setViewportSize({ width: 1800, height: 1100 })
        await page.goto('/project/TestProject?teams=PlatformTeam&lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        const card = await openProjectCard(page, 'CVE-2024-9999')
        await expect(card.getByTestId('finding-context')).toBeVisible()
        await captureWorkspace(card, docsScreenshot('assessment-workspace'))
    })

    test('capture assessment workspace approval screenshot', async ({ page }) => {
        await page.setViewportSize({ width: 1800, height: 1100 })
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        const card = await openProjectCard(page, 'CVE-2024-3001')
        await expect(card.getByRole('button', { name: 'Review Global decision' })).toBeVisible()
        const attention = card.getByTestId('assessment-attention')
        await expect(attention).toContainText('Reopened after approval')
        await expect(attention.getByTestId('review-reopening-cause')).toBeInViewport()
        await expect(card.getByTestId('finding-context')).toBeVisible()

        await captureWorkspace(card, docsScreenshot('assessment-workspace-approval'))
    })

    test('capture assessment workspace differences screenshot', async ({ page }) => {
        await page.setViewportSize({ width: 1800, height: 1100 })
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        const card = await openProjectCard(page, 'CVE-2024-9999')
        // The comparison opens in a dropdown on the page, outside the card.
        await card.getByTestId('card-differences-open').click()
        await expect(page.getByTestId('finding-differences')).toBeVisible({ timeout: 10000 })

        await captureWorkspace(card, docsScreenshot('assessment-workspace-differences'))
    })

    test('capture statistics screenshot', async ({ page }) => {
        await page.goto('/statistics?name=TestProject&id=CVE-2024-9999')
        await expect(page.getByText('Stacked vulnerability totals by severity (per version) for v1')).toBeVisible({ timeout: 10000 })

        await captureWithPadding(page.locator('main > div').first(), docsScreenshot('statistics'))
    })

    test('capture settings screenshot', async ({ page }) => {
        await mockTeamMappingApi(page, [], { catchAll: false })
        await page.setViewportSize({ width: 1440, height: 1400 })
        await page.goto('/settings')
        await expect(page.getByTestId('team-mapping-editor')).toBeVisible({ timeout: 10000 })
        await expect(page.getByRole('tab', { name: 'User Roles' })).toBeVisible({ timeout: 10000 })
        // The projects view with a component picked, the team chosen and
        // the effect previewed, and a fix applied before (the save bar).
        await page.getByRole('tab', { name: /Checks/ }).click()
        await page.getByTestId('check-group-stale').getByRole('button', { name: 'Remove entry' }).first().click()
        await page.getByRole('tab', { name: /Projects/ }).click()
        await page.getByTestId('coverage-project-ViewPoint_Product').click()
        const core = page.getByRole('treeitem', { name: /^core,/ })
        await core.click()
        await core.press('ArrowRight')
        await expect(page.getByTestId('coverage-node-zlib')).toBeVisible({ timeout: 10000 })
        await page.getByRole('combobox', { name: 'Team' }).fill('Core')
        await page.getByRole('combobox', { name: 'Team' }).press('Enter')
        await expect(page.getByTestId('assign-preview-result')).toContainText('change owner', { timeout: 10000 })
        await expect(page.getByTestId('team-mapping-save-bar')).toContainText('change owner', { timeout: 10000 })

        await captureWithPadding(page.locator('main > div').first(), docsScreenshot('settings'))
    })

    test('capture settings archives screenshot', async ({ page }) => {
        await page.goto('/settings')

        await page.getByRole('tab', { name: 'Archives' }).click()
        await expect(page.getByText('Project Archives')).toBeVisible({ timeout: 10000 })
        await expect(page.getByText('Stored Archives')).toBeVisible({ timeout: 10000 })
        await expect(page.getByRole('cell', { name: 'TestProject' })).toBeVisible({ timeout: 10000 })

        await captureWithPadding(page.locator('main > div').first(), docsScreenshot('settings-archives'))
    })

    test('capture settings access tokens screenshot', async ({ page }) => {
        await page.route('**/api/settings/tokens', route => route.fulfill({
            json: {
                enabled: true,
                scopes: ['read', 'write'],
                default_expiry_days: 90,
                max_expiry_days: 365,
                tokens: [
                    {
                        id: 'docs-token-1',
                        name: 'triage agent',
                        scopes: ['read', 'write'],
                        created_at: '2026-11-02T08:15:00+00:00',
                        expires_at: '2027-01-31T08:15:00+00:00',
                        last_used_at: '2026-11-16T14:42:00+00:00',
                        revoked_at: null,
                    },
                    {
                        id: 'docs-token-2',
                        name: 'reporting script',
                        scopes: ['read'],
                        created_at: '2026-10-20T09:00:00+00:00',
                        expires_at: '2027-01-18T09:00:00+00:00',
                        last_used_at: null,
                        revoked_at: null,
                    },
                ],
            },
        }))
        await page.route('**/api/settings/tokens/audit**', route => route.fulfill({
            json: [
                {
                    id: 2,
                    occurred_at: '2026-11-16T14:42:00+00:00',
                    username: 'reviewer',
                    token_id: 'docs-token-1',
                    agent: 'triage agent',
                    action: 'save_assessment',
                    outcome: 'success',
                    target: { project: 'TestProject', vulnerability: 'CVE-2026-0001', team: 'Team Alpha' },
                    detail: '',
                },
                {
                    id: 1,
                    occurred_at: '2026-11-16T14:40:00+00:00',
                    username: 'reviewer',
                    token_id: 'docs-token-1',
                    agent: 'triage agent',
                    action: 'save_assessment',
                    outcome: 'conflict',
                    target: { project: 'TestProject', vulnerability: 'CVE-2026-0002', team: 'Team Alpha' },
                    detail: 'stale revisions',
                },
            ],
        }))
        await page.goto('/settings')

        await page.getByRole('tab', { name: 'Access Tokens' }).click()
        await expect(page.getByTestId('mcp-url')).toBeVisible({ timeout: 10000 })
        await expect(page.getByTestId('token-row')).toHaveCount(2)
        await expect(page.getByTestId('audit-row')).toHaveCount(2)
        await page.getByTestId('token-name').fill('triage agent on my laptop')
        // The URL follows the capture host; show a representative deployment.
        await page.getByTestId('mcp-url').evaluate((element) => {
            element.textContent = 'https://mosa.example.com/mosa/mcp'
        })

        await captureWithPadding(page.locator('main > div').first(), docsScreenshot('settings-access-tokens'))
    })


    test('capture lifecycle badges screenshot', async ({ page }) => {
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        await expect(page.locator('.vuln-card')).toHaveCount(7)

        // Capture the full vulnerability list showing various lifecycle badges
        // (OPEN, NEEDS_APPROVAL, INCOMPLETE, INCONSISTENT, ASSESSED, rescored scores)
        await captureWithPadding(page.locator('main > div').first(), docsScreenshot('lifecycle-badges'))
    })

    test('capture ready for approval card screenshot', async ({ page }) => {
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        // CVE-2024-3001 has assignees ['analyst', 'dev_lead'] and NEEDS_APPROVAL state
        const needsApprovalCard = page.locator('.vuln-card').filter({ hasText: /CVE-2024-3001/ }).first()
        await expect(needsApprovalCard).toBeVisible({ timeout: 20000 })

        await expect(needsApprovalCard.getByTestId('lifecycle-badge')).toHaveText('Ready for approval')

        await captureWithPadding(needsApprovalCard, docsScreenshot('assignee-chips-approve'))
    })

    test('capture rescored CVSS display screenshot', async ({ page }) => {
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        // CVE-2024-6004 has rescored_cvss: 4.1 (base: 7.2)
        const rescoredCard = page.locator('.vuln-card').filter({ hasText: /CVE-2024-6004/ }).first()
        await expect(rescoredCard).toBeVisible({ timeout: 20000 })

        await expect(rescoredCard.getByTestId('base-score-value')).toHaveText('7.2', { timeout: 5000 })
        await expect(rescoredCard.getByTestId('rescored-value-badge')).toHaveText('4.1', { timeout: 5000 })

        await captureWithPadding(rescoredCard, docsScreenshot('rescored-cvss'))
    })

    test('capture user assignment form screenshot', async ({ page }) => {
        await page.setViewportSize({ width: 2200, height: 2600 })
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        // Expand the NEEDS_APPROVAL card to see the assignment form
        const card = await openProjectCard(page, 'CVE-2024-3001')
        await selectDetailTab(card, 'Assessment')

        // Wait for the expanded section
        await expect(page.getByText('Assigned Users').first()).toBeVisible({ timeout: 10000 })
        // Verify existing assignee chips are shown in the form
        await expect(page.locator('text=analyst').first()).toBeVisible({ timeout: 5000 })

        // Click the assignee input and type to show suggestions
        const assigneeInput = page.locator('input[placeholder="Type username and press Enter..."]').first()
        await assigneeInput.click()
        await assigneeInput.fill('re')
        await expect(card.getByRole('button', { name: 'reviewer', exact: true })).toBeVisible()

        // Capture with the suggestion dropdown visible
        await captureWithPadding(assigneeInput.locator('xpath=../..'), docsScreenshot('user-assignment-form'), 24, 56)
    })

    test('capture statistics sidebar screenshot', async ({ page }) => {
        await page.setViewportSize({ width: 1800, height: 1100 })
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        await expect(page.locator('.vuln-card').first()).toBeVisible({ timeout: 20000 })

        const sidebar = page.getByRole('complementary', { name: 'Filtered statistics' })
        await expect(sidebar).toBeInViewport()
        const filters = page.getByRole('complementary', { name: 'Finding filters' })
        const filterFrame = await filters.boundingBox()
        const statisticsFrame = await sidebar.boundingBox()
        expect(statisticsFrame?.width).toBe(filterFrame?.width)
        expect(statisticsFrame?.y).toBe(filterFrame?.y)
        const resultsPanel = sidebar.getByTestId('stats-sidebar-results')
        await expect(resultsPanel).toBeVisible({ timeout: 5000 })
        await expect(resultsPanel.getByText('7 Vulnerabilities', { exact: true })).toBeVisible({ timeout: 5000 })
        await expect(resultsPanel.getByText('Per Team')).toBeVisible({ timeout: 5000 })
        await expect(resultsPanel.getByText('Cache Status')).toBeVisible({ timeout: 5000 })

        await sidebar.screenshot({ path: docsScreenshot('statistics-sidebar'), animations: 'disabled' })
    })

    test('capture filter sidebar and drawer screenshots', async ({ page }) => {
        await page.setViewportSize({ width: 1800, height: 2200 })
        await page.goto('/project/TestProject')
        await expect(page.locator('.vuln-card').first()).toBeVisible({ timeout: 20000 })

        const sidebar = page.getByTestId('stats-sidebar')
        await captureWithPadding(sidebar, docsScreenshot('filter-sidebar'), 0)

        await sidebar.getByText('More filters', { exact: true }).click()
        await expect(sidebar.getByTestId('filter-reopened')).toBeVisible()
        await captureWithPadding(sidebar, docsScreenshot('filter-sidebar-more'), 0)
        await sidebar.getByText('More filters', { exact: true }).click()

        // The reviewer's preset: everything submitted and not yet approved.
        await sidebar.getByTestId('filter-preset-awaiting-review').click()
        await expect(page.getByTestId('project-toolbar').getByText('Awaiting review', { exact: true })).toBeVisible({ timeout: 10000 })
        await expect(page.locator('.vuln-card')).toHaveCount(1)
        await page.screenshot({
            path: docsScreenshot('filter-awaiting-review'),
            clip: { x: 0, y: 0, width: 1800, height: 800 },
            animations: 'disabled',
        })
        await sidebar.getByTestId('filter-preset-all').click()

        // Saved views (ADR 0015), opened from the sidebar header.
        await sidebar.getByTestId('saved-views-trigger').click()
        const viewsMenu = page.getByTestId('saved-views-menu')
        await expect(viewsMenu).toContainText('Release 7.2 freeze', { timeout: 10000 })
        const sidebarBox = (await sidebar.boundingBox())!
        const menuBox = (await viewsMenu.boundingBox())!
        const left = Math.min(sidebarBox.x, menuBox.x) - 16
        const top = Math.max(0, sidebarBox.y - 16)
        await page.screenshot({
            path: docsScreenshot('saved-views'),
            clip: {
                x: Math.max(0, left),
                y: top,
                width: Math.max(sidebarBox.x + sidebarBox.width, menuBox.x + menuBox.width) + 16 - Math.max(0, left),
                height: Math.min(menuBox.y + menuBox.height + 16, sidebarBox.y + 700) - top,
            },
        })
        await page.keyboard.press('Escape')

        // The cutoff with the purpose of each date (ADR 0015).
        await page.goto('/project/TestProject?cutoff=2026-03-01')
        await sidebar.getByTestId('cutoff-help-toggle').click()
        await expect(sidebar.getByTestId('cutoff-help')).toBeVisible()
        await captureWithPadding(sidebar.getByTestId('cutoff-filter'), docsScreenshot('cutoff-help'), 12)
        await sidebar.getByTestId('cutoff-help-toggle').click()
        await sidebar.getByTestId('cutoff-clear').click()

        // Below the rail breakpoint the same panel opens as a drawer.
        await page.setViewportSize({ width: 900, height: 1300 })
        await page.getByTitle('Open filters').click()
        await expect(page.locator('aside').getByTestId('stats-sidebar')).toBeVisible({ timeout: 10000 })
        await page.screenshot({ path: docsScreenshot('filter-drawer') })
    })

    test('capture assignee filter screenshot', async ({ page }) => {
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        await expect(page.locator('.vuln-card').first()).toBeVisible({ timeout: 20000 })

        const search = page.getByRole('searchbox')
        await search.fill('assignee:analyst')
        await search.blur()
        await expect(page.locator('.vuln-card')).toHaveCount(1)
        await expect(page.locator('.vuln-card')).toHaveAttribute('data-group-id', 'CVE-2024-3001')

        await captureWithPadding(page.locator('main > div').first(), docsScreenshot('assignee-filter'))
    })


    test('capture expanded card with assessment details screenshot', async ({ page }) => {
        await routeSelfContradictingConflict(page)
        await page.setViewportSize({ width: 2200, height: 1800 })
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        // Expand the inconsistent card to show conflicting team assessments
        const card = await openProjectCard(page, 'CVE-2024-5003')
        await selectDetailTab(card, 'Context')

        // Should show the conflicting team blocks (PlatformTeam contradicts itself: IN_TRIAGE vs NOT_AFFECTED)
        await expect(card.getByText('PlatformTeam').first()).toBeVisible({ timeout: 10000 })

        await expect(card.getByTestId('card-differences-banner')).toBeVisible({ timeout: 10000 })
        await captureWithPadding(card.getByTestId('assessment-attention'), docsScreenshot('inconsistent-assessment'))
    })

    test('capture CVSS calculator modal screenshot', async ({ page }) => {
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        // Expand the rescored card to access the calculator
        const card = await openProjectCard(page, 'CVE-2024-6004')
        await selectDetailTab(card, 'Assessment')

        await card.getByRole('button', { name: 'Visual Calculator' }).click()
        const modal = page.locator('.fixed.inset-0').filter({ hasText: 'CVSS v3.1 Calculator' }).first()
        await expect(modal).toBeVisible()
        await captureWithPadding(modal, docsScreenshot('cvss-calculator'))
    })

    test('capture bulk sync modal screenshot', async ({ page }) => {
        const workflow = {
            id: 'assessment-repair',
            label: 'Repair Assessments',
            description: 'Synchronize partial assessments, keep assessments of former teams as historical, restore lost CVSS vectors, and repair rule-based rescoring.',
            supports_apply: true,
            supports_document: false,
            version: 1,
        }
        await page.route('**/api/bulk-workflows/summary', route => route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({
                task_id: 'task-docs',
                workflows: [{ ...workflow, candidate_count: 1, summary: { groups: 1 } }],
            }),
        }))
        await page.route('**/api/bulk-workflows/assessment-repair/preview-task', route => route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ task_id: 'docs-bulk-preview' }),
        }))
        await page.route('**/api/bulk-workflows/tasks/docs-bulk-preview', route => route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({
                task_id: 'docs-bulk-preview',
                status: 'completed',
                progress: 100,
                result: {
                    task_id: 'task-docs',
                    workflow,
                    preview_token: 'docs-preview-token',
                    selectable_group_ids: ['CVE-2024-4002', 'CVE-2024-5003'],
                    items: [{
                        group_id: 'CVE-2024-4002',
                        title: 'Prototype pollution in request parser',
                        finding_count: 2,
                        repairable: true,
                        repairs: [
                            { id: 'sync_findings', label: 'Synchronize assessment to 1 finding' },
                            { id: 'former_teams', label: 'Keep former team assessment as historical: Platform' },
                        ],
                        review: [],
                        rescore_findings: [],
                    }, {
                        group_id: 'CVE-2024-5003',
                        title: 'Conflicting team assessments',
                        finding_count: 3,
                        repairable: true,
                        requires_review: true,
                        repairs: [{
                            id: 'combine_conflict',
                            label: 'Combine conflicting assessments into one global decision (IN_TRIAGE): former teams EdgeTeam, PlatformTeam; sources disagree, pending review, Security still to assess',
                        }],
                        review: [],
                        rescore_findings: [],
                    }],
                    topics: [
                        { id: 'sync_findings', label: 'Synchronize', groups: 1 },
                        { id: 'former_teams', label: 'Former teams', groups: 1 },
                        { id: 'combine_conflict', label: 'Combine conflicts', groups: 1 },
                    ],
                    summary: { groups: 1, findings: 2 },
                },
            }),
        }))

        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')
        await expect(page.locator('.vuln-card').first()).toBeVisible({ timeout: 20000 })

        await page.getByTestId('app-menu-toggle').click()
        await page.getByTestId('menu-bulk-changes').click()
        const modal = page.locator('.fixed.inset-0').filter({ hasText: 'Bulk Changes' }).first()
        await expect(modal).toBeVisible({ timeout: 10000 })
        await modal.getByTestId('bulk-workflow-assessment-repair').click()
        await expect(modal.getByRole('heading', { name: 'Repair Assessments' })).toBeVisible({ timeout: 10000 })

        await captureWithPadding(modal, docsScreenshot('bulk-sync-modal'))
    })

    test('capture vulnerability repair dialog screenshot', async ({ page }) => {
        await routeSelfContradictingConflict(page)
        const workflow = { id: 'assessment-repair', label: 'Repair Assessments', description: 'Every safe, rule-based repair in one operation.', supports_apply: true, supports_document: false, version: 1 }
        const item = {
            group_id: 'CVE-2024-5003',
            title: 'Request validation varies by deployment',
            finding_count: 1,
            new_finding_count: 1,
            new_finding_places: ['2.1.0 (validation-core@1.3.0)'],
            repairable: true,
            requires_review: false,
            repairs: [
                { id: 'combine_conflict', label: 'Combine conflicting assessments into one global decision (IN_TRIAGE): former teams EdgeTeam, PlatformTeam; sources disagree, pending review' },
                { id: 'rescoring', label: 'Repair rescoring on 1 finding' },
            ],
            review: [],
            rescore_findings: [],
        }
        const preview = {
            task_id: 'task-docs', workflow, preview_token: 'docs-repair-token',
            group_fingerprints: { 'CVE-2024-5003': 'fp' },
            selectable_group_ids: ['CVE-2024-5003'],
            items: [item],
            topics: [{ id: 'combine_conflict', label: 'Combine conflicts', groups: 1 }, { id: 'rescoring', label: 'Rescoring', groups: 1 }],
            summary: { groups: 1, findings: 1 },
        }
        const json = (body: unknown) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(body) })
        await page.route('**/api/bulk-workflows/assessment-repair/preview', route => route.fulfill(json(preview)))
        await page.route('**/api/bulk-workflows/summary', route => route.fulfill(json({ task_id: 'task-docs', workflows: [{ ...workflow, candidate_count: null, summary: {} }] })))
        await page.route('**/api/bulk-workflows/assessment-repair/preview-task', route => route.fulfill(json({ task_id: 'docs-repair-preview' })))
        await page.route('**/api/bulk-workflows/tasks/docs-repair-preview', route => route.fulfill(json({
            task_id: 'docs-repair-preview', status: 'completed', progress: 100, result: preview,
        })))
        await page.setViewportSize({ width: 1600, height: 1000 })
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        const card = await openProjectCard(page, 'CVE-2024-5003')
        await selectDetailTab(card, 'Context')
        await card.getByTestId('card-differences-repair').click()
        const modal = page.locator('.fixed.inset-0').filter({ hasText: 'Repair CVE-2024-5003' }).first()
        await expect(modal.getByTestId('bulk-workflow-apply')).toBeVisible({ timeout: 10000 })

        await captureWithPadding(modal.locator(':scope > div').first(), docsScreenshot('vulnerability-repair'))
    })

    test('capture conflict resolution modal screenshot', async ({ page }) => {
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')
        await expect(page.locator('.vuln-card').first()).toBeVisible({ timeout: 20000 })

        // Expand the inconsistent card and force a conflict via the API response.
        const card = await openProjectCard(page, 'CVE-2024-5003')
        await selectDetailTab(card, 'Assessment')

        await page.route('**/api/assessment', async (route) => {
            await route.fulfill({
                status: 409,
                contentType: 'application/json',
                body: JSON.stringify({
                    conflicts: [
                        {
                            finding_uuid: 'test-finding',
                            project_name: 'TestProject',
                            project_version: '2.0.0',
                            component_name: 'api-gateway',
                            component_version: '1.0.0',
                            current: {
                                analysisState: 'NOT_AFFECTED',
                                isSuppressed: false,
                                analysisDetails: '--- [Team: EdgeTeam] [State: NOT_AFFECTED] [Assessed By: release_manager] [Date: 1713500000000] ---\nApproved by release manager after review.',
                            },
                            your_change: {
                                analysisState: 'FALSE_POSITIVE',
                                isSuppressed: false,
                                analysisDetails: '--- [Team: EdgeTeam] [State: FALSE_POSITIVE] [Assessed By: analyst] [Date: 1713400000000] ---\nMarked as false positive — feature flag disabled.',
                            },
                        },
                    ],
                }),
            })
        })

        const analysisDetails = card.locator('#analysis-details-textarea')
        const existingDetails = await analysisDetails.inputValue()
        await analysisDetails.fill(`${existingDetails}\nConflict screenshot edit.`.trim())

        const saveButton = card.getByTestId('assessment-submit-button')
        await expect(saveButton).toBeEnabled({ timeout: 10000 })
        await saveButton.click()

        const submitButton = page.getByRole('button', { name: 'Submit' }).first()
        await expect(submitButton).toBeVisible({ timeout: 10000 })
        await submitButton.click()

        const modalOverlay = page.locator('.fixed.inset-0').filter({ hasText: 'Conflict Detected' }).first()
        await expect(modalOverlay).toBeVisible({ timeout: 10000 })

        const dialog = modalOverlay.locator(':scope > div').first()
        await expect(dialog).toBeVisible({ timeout: 10000 })
        await captureWithPadding(dialog, docsScreenshot('conflict-resolution'))
    })

    test('capture review context screenshot', async ({ page }) => {
        await page.setViewportSize({ width: 2200, height: 2600 })
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        const card = await openProjectCard(page, 'CVE-2024-9999')
        await selectDetailTab(card, 'Assessment')
        await card.locator('#analysis-state-select').click()
        await page.locator('.select-option').filter({ hasText: 'Not Affected' }).first().click()
        await card.locator('#assessment-ticket').fill('SEC-1234')
        await card.locator('#assessment-ticket').blur()
        await expect(card.getByTestId('global-team-tickets')).toContainText('PLAT-42')
        await expect(card.getByTestId('ticket-requirement-badge')).toHaveText('Optional')

        await captureWithPadding(card.getByTestId('review-context'), docsScreenshot('vuln-card-review-context'))
    })

    test('capture team overview screenshot', async ({ page }) => {
        // CVE-2024-5003: PlatformTeam is in triage, EdgeTeam says not affected.
        await page.setViewportSize({ width: 1600, height: 1400 })
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        const card = await openProjectCard(page, 'CVE-2024-5003')
        await selectDetailTab(card, 'Assessment')
        await card.getByRole('button', { name: 'Global', exact: true }).click()
        const overview = card.getByTestId('team-assessment-overview')
        await expect(overview.getByTestId('team-overview-row')).toHaveCount(2)
        await expect(overview.locator('[data-disagrees="true"]')).toHaveCount(2)

        await captureWithPadding(card.getByTestId('team-assessment-overview'), docsScreenshot('team-overview'))
    })

    test('capture team assessment tab screenshot', async ({ page }) => {
        await page.route('**/auth/me', route => route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ username: 'analyst', role: 'ANALYST' }),
        }))
        await page.setViewportSize({ width: 1600, height: 1600 })
        await page.goto('/project/TestProject?teams=PlatformTeam&lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        const card = await openProjectCard(page, 'CVE-2024-9999')
        await selectDetailTab(card, 'Assessment')
        await expect(card.getByTestId('assessment-decision-section')).toBeVisible({ timeout: 10000 })

        await captureWithPadding(card.getByRole('tabpanel').last(), docsScreenshot('vuln-card-team-assessment'))
    })

    test('capture clear assessment dialog screenshot', async ({ page }) => {
        await page.route('**/auth/me', route => route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ username: 'analyst', role: 'ANALYST' }),
        }))
        await page.setViewportSize({ width: 1600, height: 1000 })
        await page.goto('/project/TestProject?teams=PlatformTeam&lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        const card = await openProjectCard(page, 'CVE-2024-9999')
        await selectDetailTab(card, 'Assessment')
        await card.getByTestId('assessment-more-button').click()
        await card.getByTestId('assessment-clear-button').click()
        const dialog = page.getByTestId('clear-assessment-modal').locator(':scope > div').first()
        await expect(dialog).toContainText('Only the PlatformTeam assessment')

        await captureWithPadding(dialog, docsScreenshot('clear-assessment'))
    })

    test('capture assessment cleanup dialog screenshot', async ({ page }) => {
        // Two findings of CVE-2024-9999 carry different assessments: one has
        // a block under the mapping's old alias of PlatformTeam.
        const texts: Record<string, string> = {
            c1: '--- [Team: LegacyPlatformAlias] [State: IN_TRIAGE] [Assessed By: reviewer] [Date: 1710000000000] [Justification: CODE_NOT_PRESENT] ---\nLegacy alias assessment block retained for compatibility.',
            c2: '--- [Team: PlatformTeam] [State: IN_TRIAGE] [Assessed By: reviewer] [Date: 1711000000000] [Justification: CODE_NOT_PRESENT] [Ticket: PLAT-42] ---\nPrimary assessment block.',
        }
        await page.route('**/api/assessment/cleanup', async (route) => {
            const body = route.request().postDataJSON()
            const kept = texts[body.source?.component_uuid] ?? ''
            await route.fulfill({
                status: 200,
                contentType: 'application/json',
                body: JSON.stringify((body.instances || []).map((instance: any) => ({
                    ...instance,
                    revision: 3,
                    source_revision: 4,
                    changed: texts[instance.component_uuid] !== kept,
                    before: { state: texts[instance.component_uuid] ? 'IN_TRIAGE' : 'NOT_SET', details: texts[instance.component_uuid] ?? '', suppressed: false },
                    after: texts[instance.component_uuid] !== kept ? { state: 'IN_TRIAGE', details: kept, suppressed: false } : null,
                }))),
            })
        })
        await page.setViewportSize({ width: 1600, height: 1100 })
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        const card = await openProjectCard(page, 'CVE-2024-9999')
        await selectDetailTab(card, 'Context')
        await card.getByTestId('card-differences-cleanup').click()
        const modal = page.getByTestId('cleanup-assessment-modal')
        await expect(modal.getByTestId('cleanup-version')).toHaveCount(3)
        await modal.getByTestId('cleanup-preview-button').click()
        await expect(modal.getByTestId('cleanup-preview-row')).toHaveCount(2)

        await captureWithPadding(modal.locator(':scope > div').first(), docsScreenshot('assessment-cleanup'))
    })




    test('capture code evidence reader screenshot', async ({ page }) => {
        await page.setViewportSize({ width: 2200, height: 2600 })
        await page.goto('/project/TestProject?lifecycle=OPEN&lifecycle=INCOMPLETE&lifecycle=INCONSISTENT&lifecycle=READY_FOR_APPROVAL&lifecycle=ASSESSED')

        const card = await openProjectCard(page, 'CVE-2024-9999')
        await selectDetailTab(card, 'Code Evidence')
        const row = card.locator('[data-testid="evidence-row"][data-kind="agent"]').first()
        await expect(row).toContainText('Agent: triage-bot', { timeout: 10000 })
        await row.click()
        const reader = card.getByTestId('evidence-reader')
        await expect(reader.getByRole('heading', { name: 'What I checked' })).toBeVisible({ timeout: 10000 })
        await expect(reader.getByTestId('evidence-apply-box')).toBeVisible()

        await captureWithPadding(card.getByTestId('code-evidence-panel'), docsScreenshot('code-evidence-reader'))
    })

})
