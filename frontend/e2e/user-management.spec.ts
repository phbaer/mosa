import { expect, test } from '@playwright/test'
import { mockTeamMappingApi } from './helpers/team-mapping'

test('a system administrator can assign review rights and teams independently', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    await page.route('**/auth/me', route => route.fulfill({
        json: { username: 'operator', role: 'ANALYST', sysadmin: true },
    }))
    let directory = {}
    await page.route('**/api/settings/roles', async route => {
        if (route.request().method() === 'PUT') {
            directory = route.request().postDataJSON()
            return route.fulfill({ json: { status: 'success' } })
        }
        return route.fulfill({ json: directory })
    })
    await page.goto('/settings')
    await page.getByRole('tab', { name: 'User Roles' }).click()
    await page.getByRole('button', { name: 'Add user' }).click()
    await page.getByLabel('User ID (OIDC subject)').fill('rina')
    const subjectBox = (await page.getByLabel('User ID (OIDC subject)').boundingBox())!
    const teamsBox = (await page.getByRole('button', { name: 'Teams', exact: true }).boundingBox())!
    expect(subjectBox.x).toBeCloseTo(teamsBox.x, 0)
    await page.getByLabel('User ID (OIDC subject)').press('Enter')
    await page.getByRole('button', { name: 'Edit user ID for rina' }).click()
    await expect(page.getByLabel('User ID (OIDC subject)')).toBeFocused()
    const reviewer = page.getByRole('button', { name: 'Reviewer', exact: true })
    await reviewer.click()
    await reviewer.click()
    await expect(page.getByRole('button', { name: 'Analyst', exact: true })).toHaveAttribute('aria-pressed', 'true')
    await page.getByRole('button', { name: 'Reviewer', exact: true }).click()
    await page.getByRole('button', { name: 'Teams', exact: true }).click()
    await page.getByRole('checkbox', { name: 'Core', exact: true }).click()
    await page.keyboard.press('Escape')
    // The User Roles tab also renders the assessment email panel's own "Save Changes" button.
    await page.locator('form').filter({ has: page.getByRole('button', { name: 'Add user' }) }).getByRole('button', { name: 'Save Changes' }).click()
    await expect.poll(() => directory).toEqual({ rina: { role: 'REVIEWER', sysadmin: false, teams: ['Core'] } })
    await expect(page.getByRole('button', { name: 'Reviewer', exact: true })).toHaveAttribute('aria-pressed', 'true')
})

test('find an SSO user by email and assign a team without entering their subject', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    await page.route('**/api/settings/sso-users', route => route.fulfill({ json: {
        users: [{ username: 'sub-123', email: 'alex@example.test', first_login_at: '2026-01-01T10:00:00Z', last_login_at: '2026-01-02T10:00:00Z' }],
        bootstrap_sysadmin: 'operator',
    } }))
    let saved = {}
    await page.route('**/api/settings/roles', route => {
        if (route.request().method() === 'GET') return route.fulfill({ json: saved })
        saved = route.request().postDataJSON()
        return route.fulfill({ json: { status: 'success' } })
    })
    await page.goto('/settings')
    await page.getByRole('tab', { name: 'User Roles' }).click()
    await page.getByRole('searchbox').fill('alex@')
    await expect(page.getByText('sub-123', { exact: true })).toBeVisible()
    await page.getByRole('button', { name: 'Teams', exact: true }).click()
    await page.getByRole('checkbox', { name: 'Core', exact: true }).click()
    await page.keyboard.press('Escape')
    await page.locator('form').filter({ has: page.getByRole('button', { name: 'Add user' }) }).getByRole('button', { name: 'Save Changes' }).click()
    await expect.poll(() => saved).toEqual({ 'sub-123': { role: 'ANALYST', sysadmin: false, teams: ['Core'] } })
})

test('edit group membership and CVSS overrides through the settings forms', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    const transition = { from: 'NOT_AFFECTED', actions: { '3.1': { MC: 'N' }, '4.0': { MVC: 'N' } } }
    const metricRule = { metric_order: ['C', 'MC', 'CR'], base_metrics: ['C'], undefined_values: ['X'], relationships: [{ base: 'C', modified: 'MC', requirement: 'CR' }] }
    const config = { transitions: [transition], metric_rules: { '3.1': metricRule, '4.0': { ...metricRule, metric_order: ['VC', 'MVC'] } } }
    let rules = config
    let groups = {}
    await page.route('**/api/settings/team-groups', async route => {
        if (route.request().method() === 'GET') return route.fulfill({ json: groups })
        groups = route.request().postDataJSON()
        return route.fulfill({ json: { status: 'success' } })
    })
    await page.route('**/api/settings/rescore-rules', async route => {
        if (route.request().method() === 'GET') return route.fulfill({ json: rules })
        rules = route.request().postDataJSON()
        return route.fulfill({ json: { status: 'success' } })
    })
    await page.route('**/api/settings/rescore-rules/catalog', route => route.fulfill({ json: {
        '3.1': { metrics: {
            MC: { name: 'Modified Confidentiality', values: { N: 'None', L: 'Low' } },
            CR: { name: 'Confidentiality Requirement', values: { H: 'High' } },
        }, defaults: metricRule },
    } }))
    await page.goto('/settings')
    await page.getByRole('tab', { name: 'Team Groups' }).click()
    await page.getByRole('button', { name: 'Add team group' }).click()
    await page.getByLabel('Group name').fill('Platform')
    await page.getByRole('button', { name: 'Direct teams', exact: true }).click()
    await page.getByRole('checkbox', { name: 'Core', exact: true }).click()
    await page.keyboard.press('Escape')
    await expect(page.getByRole('button', { name: 'Direct teams', exact: true })).toContainText('Core')
    const search = page.getByRole('searchbox', { name: 'Search groups or members' })
    await search.fill('missing')
    await expect(page.getByText('No matching groups.')).toBeVisible()
    await search.fill('core')
    await expect(page.getByLabel('Group name')).toHaveValue('Platform')
    await page.getByRole('button', { name: 'Add team group' }).click()
    const cards = page.getByTestId('team-group-editor').getByRole('article')
    const parent = cards.last()
    await parent.getByLabel('Group name').fill('Engineering')
    await parent.getByRole('button', { name: 'Nested groups', exact: true }).click()
    await page.getByRole('checkbox', { name: 'Platform', exact: true }).click()
    await page.keyboard.press('Escape')
    const assertPickersAligned = async () => {
        const direct = (await parent.getByRole('button', { name: 'Direct teams', exact: true }).boundingBox())!
        const nested = (await parent.getByRole('button', { name: 'Nested groups', exact: true }).boundingBox())!
        expect(direct.x).toBeCloseTo(nested.x, 0)
        expect(direct.width).toBeCloseTo(nested.width, 0)
    }
    await assertPickersAligned()
    const firstBox = await cards.first().boundingBox()
    const secondBox = await parent.boundingBox()
    expect(firstBox?.y).toBe(secondBox?.y)
    expect(firstBox?.height).toBe(secondBox?.height)
    await page.setViewportSize({ width: 390, height: 844 })
    await assertPickersAligned()
    const mobileFirst = await cards.first().boundingBox()
    const mobileSecond = await parent.boundingBox()
    expect(mobileSecond!.y).toBeGreaterThan(mobileFirst!.y)
    expect(mobileSecond!.x + mobileSecond!.width).toBeLessThanOrEqual(390)
    await page.getByTestId('save-team-groups').click()
    await expect.poll(() => groups).toEqual({ Platform: { teams: ['Core'], groups: [] }, Engineering: { teams: [], groups: ['Platform'] } })
    await page.getByRole('tab', { name: 'Rescore Rules' }).click()
    await page.getByLabel('CVSS version').selectOption('3.1')
    await page.getByLabel('Modified Confidentiality (MC)', { exact: true }).selectOption('L')
    await page.getByLabel('Add metric').selectOption('CR')
    await page.getByLabel('Value', { exact: true }).selectOption('H')
    await page.getByRole('button', { name: 'Save Changes' }).click()
    await expect.poll(() => rules.transitions).toEqual([{ from: 'NOT_AFFECTED', actions: { '3.1': { MC: 'L', CR: 'H' }, '4.0': { MVC: 'N' } } }])
})

test('combine directory filters and keep edits to hidden users', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    const identity = { username: 'operator', email: 'ops@example.test', first_login_at: '2026-01-01', last_login_at: '2026-01-02' }
    await page.route('**/api/settings/sso-users', route => route.fulfill({ json: { users: [identity], bootstrap_sysadmin: 'operator' } }))
    let saved: Record<string, unknown> = { rina: { role: 'REVIEWER', teams: ['Core'] } }
    await page.route('**/api/settings/roles', route => {
        if (route.request().method() === 'GET') return route.fulfill({ json: saved })
        saved = route.request().postDataJSON()
        return route.fulfill({ json: { status: 'success' } })
    })
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto('/settings')
    await page.getByRole('tab', { name: 'User Roles' }).click()
    const rows = page.locator('.directory-grid fieldset')
    await expect(rows).toHaveCount(2)
    const operator = rows.filter({ hasText: 'ops@example.test' })
    await expect(operator.locator('.user-card-identity')).toContainText('operator')
    await expect(operator.locator('.user-card-identity')).not.toContainText('ops@example.test')
    await expect(operator.getByRole('button', { name: 'Analyst', exact: true })).toHaveAttribute('aria-pressed', 'true')
    await expect(operator.getByRole('button', { name: 'System administrator', exact: true })).toBeDisabled()
    await expect(page.getByRole('region', { name: 'OIDC-managed users' })).toContainText('operator')
    await expect(page.getByRole('region', { name: 'Preconfigured users' })).toContainText('rina')
    const boxes = await rows.evaluateAll(elements => elements.map(el => {
        const { top, height, width } = el.getBoundingClientRect()
        const icons = Array.from(el.querySelectorAll('.role-icon'), button => button.getBoundingClientRect())
        for (const [index, icon] of icons.entries()) {
            const previous = icons[index - 1]
            if (previous && (icon.top < previous.bottom || icon.left !== previous.left)) throw Error('Role buttons must stack vertically')
        }
        const signIn = el.querySelector('.user-card-signin')!.getBoundingClientRect()
        return { height, width: Math.round(width), signInOffset: signIn.top - top }
    }))
    expect(boxes[0]).toEqual(boxes[1])
    await page.getByLabel('All roles').selectOption('REVIEWER')
    await expect(rows).toHaveCount(1)
    await page.getByRole('button', { name: 'System administrator', exact: true }).click()
    await expect(rows.getByRole('button', { name: 'Reviewer', exact: true })).toHaveAttribute('aria-pressed', 'true')
    await expect(rows.getByRole('button', { name: 'System administrator', exact: true })).toHaveAttribute('aria-pressed', 'true')
    await page.getByLabel('All roles').selectOption('sysadmin')
    await page.getByLabel('All teams').selectOption({ label: 'No team assigned' })
    await page.getByLabel('Sign-in status').selectOption('signed-in')
    await expect(rows).toHaveCount(1)
    await expect(rows).toContainText('ops@example.test')
    await page.getByRole('searchbox').fill('absent')
    await expect(page.getByText('No users match these filters.')).toBeVisible()
    await page.locator('form').filter({ has: page.getByRole('button', { name: 'Add user' }) }).getByRole('button', { name: 'Save Changes' }).click()
    await expect.poll(() => saved.rina).toMatchObject({ sysadmin: true, teams: ['Core'] })
    await page.getByRole('button', { name: 'Reset' }).click()
    await expect(rows).toHaveCount(2)
    await page.setViewportSize({ width: 375, height: 800 })
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
})

test('an analyst manages their own picture and backlog preferences from the account menu', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    const profile = {
        username: 'alice.smith', role: 'ANALYST', sysadmin: false, email: 'alice@example.test',
        teams: ['Core'], available_teams: ['Core', 'Phoenix'], backlog_teams: null as string[] | null,
        picture_png: null as string | null,
    }
    await page.route('**/auth/me', route => route.fulfill({ json: profile }))
    await page.route('**/auth/profile', route => route.fulfill({ json: profile }))
    await page.route('**/auth/profile/teams', route => {
        profile.backlog_teams = route.request().postDataJSON().teams
        return route.fulfill({ json: { backlog_teams: profile.backlog_teams } })
    })
    const png = await page.evaluate(() => document.createElement('canvas').toDataURL('image/png').split(',')[1]!)
    await page.route('**/auth/profile/picture', route => {
        if (route.request().method() === 'PUT') {
            expect(route.request().postDataBuffer()?.length).toBe(96 * 96 * 4)
            profile.picture_png = png
        } else {
            profile.picture_png = null
        }
        return route.fulfill({ json: { picture_png: profile.picture_png } })
    })
    await page.setViewportSize({ width: 390, height: 844 })
    await page.addInitScript(() => Object.defineProperty(navigator, 'clipboard', {
        configurable: true, value: { writeText: async (id: string) => { document.documentElement.dataset.copiedId = id } },
    }))
    await page.goto('/settings')
    await page.getByTestId('app-menu-toggle').click()
    await page.getByRole('button', { name: 'My profile' }).click()
    await expect(page.getByText('alice@example.test')).toBeVisible()
    await page.getByRole('button', { name: 'Copy user ID' }).click()
    await expect(page.locator('html')).toHaveAttribute('data-copied-id', profile.username)
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
    await page.getByRole('button', { name: 'Teams', exact: true }).click()
    await page.getByRole('checkbox', { name: 'Phoenix', exact: true }).click()
    await page.keyboard.press('Escape')
    await page.getByRole('button', { name: 'Save Changes' }).click()
    await expect.poll(() => profile.backlog_teams).toEqual(['Core', 'Phoenix'])
    await page.getByRole('button', { name: 'Reset to assigned teams' }).click()
    await expect.poll(() => profile.backlog_teams).toBeNull()
    await page.getByLabel('Profile picture').setInputFiles({ name: 'picture.png', mimeType: 'image/png', buffer: Buffer.from(png, 'base64') })
    await expect(page.getByTestId('app-menu-toggle').locator('img')).toBeVisible()
    await page.getByRole('button', { name: 'Remove picture' }).click()
    await expect(page.getByTestId('app-menu-toggle')).toContainText('AS')
})

// ADR 0042: signing in no longer grants access.
test('a signed-in user without access sees the pending page and nothing else', async ({ page }) => {
    const requests: string[] = []
    page.on('request', request => { if (request.url().includes('/api/')) requests.push(new URL(request.url()).pathname) })
    await page.route('**/auth/me', route => route.fulfill({ json: { username: 'newcomer', access: 'pending' } }))
    await page.goto('/project/Example')
    await expect(page).toHaveURL(/\/pending$/)
    await expect(page.getByRole('heading', { name: 'Your access is pending' })).toBeVisible()
    await expect(page.getByText('You are signed in as newcomer')).toBeVisible()
    await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible()
    // No application frame, and nothing of mosa is asked for.
    await expect(page.getByTestId('app-menu-toggle')).toHaveCount(0)
    expect(requests).toEqual([])
})

test('a system administrator grants a waiting user a role', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    const newcomer = { username: 'newcomer', email: 'new@example.test', first_login_at: '2026-12-22T09:00:00Z', last_login_at: '2026-12-22T10:00:00Z' }
    let directory: Record<string, unknown> = {}
    let pending = [newcomer]
    const overview = () => ({ mode: 'assigned', pending, blocked: {}, bootstrap_sysadmin: 'rita' })
    await page.route('**/api/settings/sso-users', route => route.fulfill({ json: { users: [newcomer], bootstrap_sysadmin: 'rita' } }))
    await page.route('**/api/settings/roles', route => route.fulfill({ json: directory }))
    await page.route('**/api/settings/access', route => route.fulfill({ json: overview() }))
    await page.route('**/api/settings/access/grant', route => {
        const body = route.request().postDataJSON()
        directory = { [body.username]: { role: body.role } }
        pending = []
        return route.fulfill({ json: overview() })
    })
    await page.goto('/settings')
    await page.getByRole('tab', { name: 'User Roles' }).click()
    const waiting = page.getByRole('region', { name: 'Waiting for access' })
    await expect(waiting.getByText('new@example.test')).toBeVisible()
    await expect(page.getByTestId('user-access').filter({ hasText: 'No access' })).toBeVisible()
    await waiting.getByRole('button', { name: 'Grant reviewer' }).click()
    await expect(waiting).toHaveCount(0)
    expect(directory).toEqual({ newcomer: { role: 'REVIEWER' } })
    await expect(page.getByTestId('user-access').filter({ hasText: 'Has access' })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Reviewer', exact: true })).toHaveAttribute('aria-pressed', 'true')
})

test('a system administrator grants a group from the identity provider a role', async ({ page }) => {
    await mockTeamMappingApi(page, [])
    const newcomer = { username: 'newcomer', email: 'new@example.test', first_login_at: '2026-12-22T09:00:00Z', last_login_at: '2026-12-22T10:00:00Z' }
    let grants: { group: string; role: string; granted_by: string; granted_at: string; members: string[] }[] = []
    const overview = () => ({
        mode: 'assigned',
        pending: grants.length ? [] : [{ ...newcomer, groups: ['mosa-newcomers'] }],
        blocked: {},
        bootstrap_sysadmin: 'rita',
        groups: {
            claim: 'groups',
            grants,
            seen: [{ group: 'mosa-newcomers', members: 1 }],
            by_user: grants.length ? { newcomer: { role: grants[0].role, groups: ['mosa-newcomers'] } } : {},
        },
    })
    await page.route('**/api/settings/sso-users', route => route.fulfill({ json: { users: [newcomer], bootstrap_sysadmin: 'rita' } }))
    await page.route('**/api/settings/roles', route => route.fulfill({ json: {} }))
    await page.route('**/api/settings/access', route => route.fulfill({ json: overview() }))
    await page.route('**/api/settings/access/groups/grant', route => {
        const body = route.request().postDataJSON()
        grants = [{ group: body.group, role: body.role, granted_by: 'rita', granted_at: '2026-12-23T09:00:00Z', members: ['newcomer'] }]
        return route.fulfill({ json: overview() })
    })
    await page.route('**/api/settings/access/groups/remove', route => {
        grants = []
        return route.fulfill({ json: overview() })
    })
    await page.goto('/settings')
    await page.getByRole('tab', { name: 'User Roles' }).click()
    await expect(page.getByRole('region', { name: 'Waiting for access' }).getByText('Groups: mosa-newcomers')).toBeVisible()

    const groups = page.getByRole('region', { name: 'Groups from the identity provider' })
    await expect(groups).toContainText('mosa reads the groups claim at each sign-in')
    await groups.getByLabel('Group', { exact: true }).fill('mosa-newcomers')
    await groups.getByRole('combobox', { name: 'Role' }).selectOption('REVIEWER')
    await groups.getByLabel('Group', { exact: true }).press('Enter')
    await expect(page.getByRole('region', { name: 'Waiting for access' })).toHaveCount(0)
    await expect(groups.getByTestId('access-group')).toContainText('mosa-newcomers')
    await expect(page.getByTestId('user-access').filter({ hasText: 'Access through mosa-newcomers as Reviewer' })).toBeVisible()

    await groups.getByRole('button', { name: 'Remove', exact: true }).click()
    await groups.getByRole('button', { name: 'Remove access' }).click()
    await expect(groups).toContainText('No group has access yet.')
    await expect(page.getByTestId('user-access').filter({ hasText: 'No access' })).toBeVisible()
})
