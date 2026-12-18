import { beforeEach, describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import { ref } from 'vue'
import VulnRowCompact from '../VulnRowCompact.vue'
import { buildVulnListItem } from '../../lib/vulnListIndex'
import type { GroupedVuln } from '../../types'

const group: GroupedVuln = {
    id: 'CVE-2026-RELOAD',
    title: 'Reloadable vulnerability',
    cvss_score: 7.5,
    affected_versions: [
        {
            project_name: 'Project',
            project_version: '1.0.0',
            project_uuid: 'project-uuid',
            components: [
                {
                    project_name: 'Project',
                    project_version: '1.0.0',
                    project_uuid: 'project-uuid',
                    component_name: 'library-a',
                    component_version: '1.0.0',
                    component_uuid: 'component-uuid',
                    vulnerability_uuid: 'vulnerability-uuid',
                    finding_uuid: 'finding-uuid',
                    analysis_state: 'NOT_SET',
                    is_suppressed: false,
                },
            ],
        },
    ],
}

describe('VulnRowCompact', () => {
    it('shows affected libraries and owning modules together in the review backlog', () => {
        const item = buildVulnListItem({ ...group, list_metadata: { product_components: ['Gateway'] } }, {})
        const wrapper = mount(VulnRowCompact, { props: { item, backlog: true } })
        expect(wrapper.text()).toContain(group.id)
        expect(wrapper.get('[data-testid="component-summary"]').text()).toBe('library-a')
        expect(wrapper.get('[data-testid="product-components"]').text()).toBe('Gateway')
        expect(wrapper.find('[aria-label="Product components"]').exists()).toBe(true)
        wrapper.unmount()
    })
    beforeEach(() => {
    })

    it('emits reload without selecting the vulnerability card', async () => {
        const wrapper = mount(VulnRowCompact, {
            props: { item: buildVulnListItem(group, {}) },
        })

        await wrapper.get('[data-testid="reload-vulnerability"]').trigger('click')

        expect(wrapper.emitted('reload')).toEqual([[group]])
        expect(wrapper.emitted('select')).toBeUndefined()
        expect(wrapper.get('[data-testid="reload-vulnerability"]').attributes('aria-label')).toBe(`Reload ${group.id}`)
        expect(wrapper.get('[data-testid="workflow-state-badge"]').text()).toBe('Needs mapping')
    })

    it('says where the reload reads from: the external system of the project, when it has one', () => {
        const titleIn = (provide: Record<string, unknown>) => mount(VulnRowCompact, {
            props: { item: buildVulnListItem(group, {}) },
            global: { provide },
        }).get('[data-testid="reload-vulnerability"]').attributes('title')

        // Without a project view around it no project is known.
        expect(titleIn({})).toBe('Reload vulnerability assessments from Dependency-Track')
        expect(titleIn({ externalSystem: ref('Another tracker') })).toBe('Reload vulnerability assessments from Another tracker')
        // A project mosa holds itself.
        expect(titleIn({ externalSystem: ref(null) })).toBe('Reload vulnerability assessments')
    })

    it('shows publication and discovery ages on the compact list card', () => {
        const published = Date.UTC(2026, 2, 1)
        const discovered = Date.UTC(2026, 2, 5)
        const item = buildVulnListItem({
            ...group,
            tags: ['Core', 'Web', 'Platform'],
            affected_versions: [{
                ...group.affected_versions[0],
                components: [{
                    ...group.affected_versions[0].components[0],
                    published_ms: published,
                    first_seen_ms: discovered,
                    attributed_on: new Date(discovered).toISOString(),
                }],
            }],
        }, {})
        const wrapper = mount(VulnRowCompact, { props: { item } })

        const dates = wrapper.get('[data-testid="vulnerability-dates"]')
        expect(dates.text()).toContain('Published')
        expect(dates.text()).toContain('Discovered')
        expect(dates.findAll('time')).toHaveLength(2)
        expect(wrapper.find('[data-testid="team-tag-summary"]').exists()).toBe(false)
        expect(wrapper.findAll('[data-testid="team-tag"]')).toHaveLength(3)
    })

    it('disables and labels the reload button while loading or after an error', async () => {
        const wrapper = mount(VulnRowCompact, {
            props: {
                item: buildVulnListItem(group, {}),
                reloading: true,
            },
        })
        const button = wrapper.get('[data-testid="reload-vulnerability"]')

        expect(button.attributes('disabled')).toBeDefined()
        expect(button.attributes('aria-label')).toBe('Reloading CVE-2026-RELOAD')

        await wrapper.setProps({ reloading: false, reloadError: 'Reload failed' })
        expect(button.attributes('title')).toBe('Reload failed')
        expect(wrapper.text()).toContain('Reload failed')
    })




    it('uses the original severity for the rail and current score until a rescore is saved', async () => {
        const original = { ...group, original_severity: 'CRITICAL' }
        const wrapper = mount(VulnRowCompact, { props: { item: buildVulnListItem(original, {}) } })
        expect(wrapper.get('[data-testid="current-severity-rail"]').attributes('aria-label')).toBe('Current severity: critical (original)')
        expect(wrapper.get('[data-testid="current-severity-badge"]').text()).toBe('Critical')
        expect(wrapper.find('[data-testid="rescore-indicator"]').exists()).toBe(false)

        await wrapper.setProps({ item: buildVulnListItem({ ...original, rescored_cvss: 5.4 }, {}) })
        expect(wrapper.get('[data-testid="current-severity-rail"]').attributes('aria-label')).toBe('Current severity: medium (saved rescore)')
        expect(wrapper.get('[data-testid="severity-badge"]').text()).toBe('Critical')
        expect(wrapper.get('[data-testid="rescored-severity-badge"]').text()).toBe('Medium')
        expect(wrapper.get('[data-testid="rescore-indicator"]').attributes('aria-label')).toBe('Current severity: saved rescore')

        await wrapper.setProps({ item: buildVulnListItem({ ...original, rescored_cvss: 0 }, {}) })
        expect(wrapper.get('[data-testid="current-severity-rail"]').text()).toBe('INFO')
        expect(wrapper.get('[data-testid="rescored-value-badge"]').text()).toBe('0.0')
    })

    it('attributes MCP submissions to the matching team only', () => {
        const wrapper = mount(VulnRowCompact, {
            props: {
                item: buildVulnListItem({
                    ...group,
                    tags: ['Core', 'Web'],
                    list_metadata: { assessed_teams: ['Core'], mcp_assessment_teams: ['Core'] },
                }, {}),
            },
        })
        const [core, web] = wrapper.findAll('[data-testid="team-tag"]')
        expect(core.get('[data-testid="team-mcp"]').text()).toBe('MCP')
        expect(web.attributes('aria-label')).toBe('Web: Missing assessment')
        expect(web.find('[data-testid="team-mcp"]').exists()).toBe(false)
    })
    it.each([
        { id: 'case-insensitive-team', pending: false, teams: ['Phoenix', 'Web'], assessed: ['phoenix'], missing: 'Web' },
        { id: 'GHSA-G2V6-RQMX-R4W6', pending: true, teams: ['I-Web', 'DE-Core', 'Core'], assessed: ['I-Web'], missing: 'Core' },
        { id: 'GHSA-FF3F-86QR-9CV3', pending: false, teams: ['Core', 'DE-Core', 'Phoenix', 'S-Web', 'IN-Core', 'C-Web', 'I-Web'], assessed: ['Core', 'Phoenix', 'S-Web', 'C-Web'], missing: 'I-Web' },
    ])('shows review work and missing coverage independently for $id', ({ id, pending, teams, assessed, missing }) => {
        const mapping = { lib: ['Core', 'DE-Core'], router: ['S-Web', 'IN-Core'] }
        const item = buildVulnListItem({ ...group, id, tags: teams, list_metadata: {
            lifecycle: 'INCOMPLETE', technical_state: 'NOT_AFFECTED', is_pending: pending,
            is_approval_ready: false, is_assessed: false, covers_all_teams: false, assessed_teams: assessed,
        } }, mapping)
        const wrapper = mount(VulnRowCompact, { props: { item } })
        expect(wrapper.get('[data-testid="workflow-state-badge"]').text()).toBe('Review needed')
        expect(wrapper.get('[data-testid="workflow-state-badge"]').attributes('title')).toContain('A reviewer decision is still needed')
        expect(wrapper.get('[data-testid="workflow-state-badge"]').classes()).toContain('text-violet-300')
        expect(wrapper.find('[data-testid="missing-team-assessments"]').exists()).toBe(false)
        expect(wrapper.text()).not.toContain('Missing assessments:')
        const missingTag = wrapper.findAll('[data-testid="team-tag"]').find(tag => tag.attributes('aria-label') === `${missing}: Missing assessment`)
        const hiddenTeams = wrapper.find('[data-testid="team-tag-summary"]')
        expect(missingTag?.exists() || hiddenTeams.attributes('title')?.includes(missing)).toBe(true)
        expect(wrapper.text()).not.toContain('Needs assessment')
        expect(wrapper.text()).not.toContain('Awaiting review')
    })

    it('reserves Ready for approval for complete coverage and hides missing-team work covered by Global', () => {
        const item = buildVulnListItem({ ...group, tags: ['Core', 'I-Web'], list_metadata: {
            lifecycle: 'NEEDS_APPROVAL', technical_state: 'NOT_AFFECTED', is_pending: true,
            is_approval_ready: true, covers_all_teams: true, assessed_teams: ['Core'],
        } }, {})
        const wrapper = mount(VulnRowCompact, { props: { item } })
        expect(wrapper.get('[data-testid="lifecycle-badge"]').text()).toBe('Ready for approval')
        expect(wrapper.text().match(/Ready for approval/g)).toHaveLength(1)
        expect(wrapper.find('[data-testid="missing-team-assessments"]').exists()).toBe(false)
    })

    it('moves selection between complete cards without framing their IDs', async () => {
        const first = mount(VulnRowCompact, { props: { item: buildVulnListItem(group, {}), selected: true } })
        const second = mount(VulnRowCompact, { props: { item: buildVulnListItem({ ...group, id: 'CVE-OTHER' }, {}), selected: false } })
        expect(first.classes()).toContain('vuln-row-selected')
        expect(second.classes()).not.toContain('vuln-row-selected')
        expect(first.get('[data-testid="vuln-primary-id"]').classes().some(name => /ring|bg-/.test(name))).toBe(false)

        await first.setProps({ selected: false })
        await second.setProps({ selected: true })
        expect(first.attributes('aria-selected')).toBe('false')
        expect(first.classes()).not.toContain('vuln-row-selected')
        expect(second.attributes('aria-selected')).toBe('true')
        expect(second.classes()).toContain('vuln-row-selected')
    })

})
