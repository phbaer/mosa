import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import AdvisoryFacts from '../AdvisoryFacts.vue'

describe('AdvisoryFacts', () => {
    it('says that no description is available when a group has none', () => {
        const wrapper = mount(AdvisoryFacts, { props: { group: { id: 'CVE-1', affected_versions: [] } as any } })
        expect(wrapper.get('[data-testid="advisory-description-empty"]').text()).toBe('No description available.')
        expect(wrapper.find('[data-testid="advisory-descriptions"]').exists()).toBe(false)
    })

    it('shows each description with its feed, every severity statement, sources and references', async () => {
        const wrapper = mount(AdvisoryFacts, {
            props: {
                group: {
                    id: 'CVE-2023-1000',
                    affected_versions: [],
                    descriptions: [
                        { source: 'NVD', text: 'Remote code execution.' },
                        { source: 'EUVD', text: 'Remote code execution in the worker.' },
                    ],
                    severities: [
                        { source: 'NVD', version: '3.1', vector: 'CVSS:3.1/AV:N', score: 9.8, severity: 'CRITICAL', primary: true },
                        { source: 'EUVD', version: '2.0', vector: 'AV:N/AC:L', score: 7.5, severity: 'HIGH' },
                    ],
                    links: [{ url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-1000', source: 'NVD' }],
                    mitigations: [{ kind: 'Mitigation', text: 'Upgrade to 2.0.', url: null, source: 'NVD' }],
                    cpes: [{ criteria: 'cpe:2.3:a:x:y:*:*:*:*:*:*:*:*', range: '<2.0', source: 'NVD' }],
                    products: ['y'],
                } as any,
            },
        })
        expect(wrapper.findAll('[data-testid="advisory-description-tab"]')).toHaveLength(2)
        expect(wrapper.findAll('[data-testid="advisory-severity"]')).toHaveLength(2)
        expect(wrapper.get('[data-testid="advisory-severity"]').text()).toContain('CRITICAL')
        expect(wrapper.get('[data-testid="advisory-links"]').find('a').attributes('href')).toBe('https://nvd.nist.gov/vuln/detail/CVE-2023-1000')
        expect(wrapper.get('[data-testid="advisory-mitigations"]').text()).toContain('Upgrade to 2.0.')
        await wrapper.get('[data-testid="advisory-cpes-tab"]').trigger('click')
        expect(wrapper.get('[data-testid="advisory-cpes"]').text()).toContain('<2.0')
        expect(wrapper.get('[data-testid="advisory-products"] p').text()).toBe('y')
    })

    it('lists at most 20 CPEs and says how many are left out', async () => {
        const cpes = Array.from({ length: 23 }, (_, index) => ({ criteria: `cpe:${index}`, source: 'NVD' }))
        const wrapper = mount(AdvisoryFacts, { props: { group: { id: 'X', affected_versions: [], cpes } as any } })
        await wrapper.get('[data-testid="advisory-cpes-tab"]').trigger('click')
        expect(wrapper.findAll('[data-testid="advisory-cpes"] li')).toHaveLength(20)
        expect(wrapper.get('[data-testid="advisory-cpes"]').text()).toContain('and 3 more')
    })

    it('lists a rating that several sources state once, with every source', async () => {
        const wrapper = mount(AdvisoryFacts, {
            props: {
                group: {
                    id: 'X', affected_versions: [],
                    severities: [
                        { source: 'NVD', version: '3.1', vector: 'CVSS:3.1/AV:N', score: 9.1, severity: 'CRITICAL' },
                        { source: 'OSV', version: '3.1', vector: 'CVSS:3.1/AV:N', score: 9.1, severity: 'CRITICAL' },
                        { source: 'OSV', version: '4.0', vector: 'CVSS:4.0/AV:N', score: 9.3, severity: 'CRITICAL', primary: true },
                    ],
                } as any,
            },
        })
        const rows = wrapper.findAll('[data-testid="advisory-severity"]')
        expect(rows).toHaveLength(2)
        expect(rows[0]!.findAll('[data-feed]').map(badge => badge.attributes('data-feed'))).toEqual(['NVD', 'OSV'])
    })

    it('marks a rating of a record that covers several CVEs, and keeps it apart from the same rating of an own record', () => {
        const rating = { version: '3.1', vector: 'CVSS:3.1/AV:N', score: 9.8, severity: 'CRITICAL' }
        const wrapper = mount(AdvisoryFacts, {
            props: {
                group: {
                    id: 'CVE-2026-5',
                    affected_versions: [],
                    severities: [
                        { source: 'NVD', ...rating, primary: true, shared: false },
                        { source: 'OSV', ...rating, shared: true },
                        { source: 'BSI WID', ...rating, shared: true },
                    ],
                } as any,
            },
        })
        const rows = wrapper.findAll('[data-testid="advisory-severity"]')
        expect(rows.map(row => row.findAll('[data-feed]').map(badge => badge.attributes('data-feed')))).toEqual([['NVD'], ['OSV', 'BSI WID']])
        expect(rows[0]!.find('[data-testid="advisory-severity-shared"]').exists()).toBe(false)
        const mark = rows[1]!.get('[data-testid="advisory-severity-shared"]')
        expect(mark.text()).toBe('shared record')
        expect(mark.attributes('title')).toContain('It may belong to another one of them.')
    })

    it('names the CVEs that a record shares with this one, to be reviewed together', () => {
        const group = (sharedWith?: string[]) => ({ id: 'CVE-2026-5', affected_versions: [], sharedWith }) as any
        const wrapper = mount(AdvisoryFacts, { props: { group: group(['CVE-2026-6', 'CVE-2026-7']) } })
        const shared = wrapper.get('[data-testid="advisory-shared-with"]')
        expect(shared.get('h3').text()).toBe('May be the same issue')
        expect(shared.text()).toContain('CVE-2026-6, CVE-2026-7')
        expect(shared.text()).toContain('Review them together.')

        for (const none of [[], undefined]) {
            const without = mount(AdvisoryFacts, { props: { group: group(none) } })
            expect(without.find('[data-testid="advisory-shared-with"]').exists()).toBe(false)
        }
    })

    it('lists every feed the records come from as its own label', () => {
        const group = (advisory_sources?: string[]) => ({ id: 'CVE-2026-5', affected_versions: [], advisory_sources }) as any
        const wrapper = mount(AdvisoryFacts, { props: { group: group(['OSV', 'NVD', 'BSI WID']) } })
        expect(wrapper.findAll('[data-testid="advisory-sources"] [data-feed]').map(badge => badge.text())).toEqual(['OSV', 'NVD', 'BSI WID'])

        expect(mount(AdvisoryFacts, { props: { group: group() } }).find('[data-testid="advisory-sources"]').exists()).toBe(false)
    })

    it('shows the cached CISA SSVC exploitation values in words, with their source', () => {
        const wrapper = mount(AdvisoryFacts, {
            props: { group: { id: 'X', affected_versions: [], ssvc_advisories: [
                { source: 'CISA KEV', value: 'A', assessed_at: '2024-05-01T00:00:00Z' },
                { source: 'CISA Vulnrichment', value: 'P', assessed_at: '2024-06-01T00:00:00Z' },
            ] } as any },
        })
        const entries = wrapper.findAll('[data-testid="advisory-ssvc-entry"]')
        expect(entries.map(entry => entry.text())).toEqual([
            expect.stringContaining('known exploited'),
            expect.stringContaining('proof of concept'),
        ])
        expect(entries[1]!.text()).toContain('assessed 2024-06-01')
    })

    it('is one column by default and, in a wide card, puts descriptions beside the sidebar with severities below them', () => {
        const wrapper = mount(AdvisoryFacts, {
            props: {
                group: {
                    id: 'CVE-2023-1001',
                    affected_versions: [],
                    descriptions: [{ source: 'NVD', text: 'Remote code execution.' }],
                    severities: [{ source: 'NVD', version: '3.1', vector: 'CVSS:3.1/AV:N', score: 9.8, severity: 'CRITICAL' }],
                    links: [{ url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-1001', source: 'NVD' }],
                } as any,
            },
        })
        const descriptions = wrapper.get('[data-testid="advisory-descriptions"]')
        const sidebar = wrapper.get('[data-testid="advisory-sidebar"]')
        const severities = wrapper.get('[data-testid="advisory-severities"]')
        // Columns exist only from the container breakpoint on; below it the cells stack.
        const grid = wrapper.get('[data-testid="advisory-grid"]')
        expect(grid.classes().filter(name => name.includes('grid-cols'))).toEqual(['@2xl:grid-cols-[minmax(0,1fr)_minmax(13rem,16rem)]'])
        expect(wrapper.get('[data-testid="advisory-facts"]').classes()).toEqual(expect.arrayContaining(['@container', 'overflow-y-auto']))
        expect(descriptions.classes()).toEqual(expect.arrayContaining(['@2xl:col-start-1', '@2xl:row-start-1']))
        expect(sidebar.classes()).toEqual(expect.arrayContaining(['@2xl:col-start-2', '@2xl:row-start-1', '@2xl:overflow-y-auto']))
        expect(severities.classes()).toEqual(expect.arrayContaining(['@2xl:col-start-1', '@2xl:row-start-2']))
        expect(severities.findAll('[data-testid="advisory-severity"]')).toHaveLength(1)
        expect(sidebar.find('[data-testid="advisory-links"]').exists()).toBe(true)
        expect(sidebar.find('[data-testid="advisory-descriptions"]').exists()).toBe(false)
    })

    it('lists the references in the sidebar with shortened labels and the full address as tooltip', () => {
        const url = 'https://www.example.org/advisories/2023/very/long/path/CVE-2023-1002'
        const wrapper = mount(AdvisoryFacts, {
            props: {
                references: [{ label: 'NVD', url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-1002' }],
                group: { id: 'CVE-2023-1002', affected_versions: [], links: [{ url, source: 'OSV' }] } as any,
            },
        })
        const items = wrapper.get('[data-testid="advisory-links"]').findAll('a')
        expect(items.map(a => a.text())).toEqual(['example.org / … / CVE-2023-1002'])
        expect(wrapper.get('[data-testid="advisory-pages"]').findAll('a').map(a => a.text())).toEqual(['NVD'])
        expect(items[0]!.attributes('title')).toBe(url)
        expect(wrapper.get('[data-testid="advisory-sidebar"]').find('[data-testid="advisory-links"]').exists()).toBe(true)
    })

    it('renders the description of a Markdown feed as Markdown, with HTML in it as text', () => {
        const wrapper = mount(AdvisoryFacts, {
            props: {
                group: {
                    id: 'CVE-2023-1003',
                    affected_versions: [],
                    descriptions: [{ source: 'OSV', text: 'Use **after free** in `parser`.<script>alert(1)</script>' }],
                } as any,
            },
        })
        const text = wrapper.get('[data-testid="advisory-description-text"]')
        expect(text.find('strong').text()).toBe('after free')
        expect(text.find('code').text()).toBe('parser')
        expect(text.find('script').exists()).toBe(false)
        expect(text.text()).toContain('<script>alert(1)</script>')
    })

    it.each(['NVD', 'EUVD', 'BSI WID'])('shows a %s description as plain text, complete and with its line breaks', (source) => {
        const description = 'inject a <script> element via the name parameter.\nThe type List<String> and __proto__ are affected. Fixed in 2.0.'
        const wrapper = mount(AdvisoryFacts, {
            props: { group: { id: 'CVE-2023-1007', affected_versions: [], descriptions: [{ source, text: description }] } as any },
        })
        const text = wrapper.get('[data-testid="advisory-description-text"]')
        expect(text.element.textContent).toBe(description)
        expect(text.classes()).toContain('whitespace-pre-line')
        expect(text.findAll('*')).toHaveLength(0)
    })

    it('reads a Dependency-Track description in the format of the source the record came from', () => {
        const mountWith = (advisory_sources: string[]) => mount(AdvisoryFacts, {
            props: { group: { id: 'CVE-2023-1008', affected_versions: [], description: 'Affects **__proto__** in List<String>.', advisory_sources } as any },
        })
        const plain = mountWith(['NVD']).get('[data-testid="advisory-description-text"]')
        expect(plain.element.textContent).toBe('Affects **__proto__** in List<String>.')
        expect(plain.find('strong').exists()).toBe(false)

        for (const source of ['GITHUB', 'SNYK']) {
            const markdown = mountWith([source]).get('[data-testid="advisory-description-text"]')
            expect(markdown.find('strong').exists()).toBe(true)
            expect(markdown.text()).toContain('List<String>')
        }
        expect(mountWith(['GITHUB']).get('[data-testid="advisory-description-tab"]').text()).toBe('Dependency-Track')
    })

    it('numbers the tabs of a feed that states two descriptions', async () => {
        const wrapper = mount(AdvisoryFacts, {
            props: {
                group: {
                    id: 'CVE-2023-1009',
                    affected_versions: [],
                    descriptions: [{ source: 'NVD', text: 'First.' }, { source: 'NVD', text: 'Second.' }, { source: 'EUVD', text: 'Third.' }],
                } as any,
            },
        })
        const tabs = wrapper.findAll('[data-testid="advisory-description-tab"]')
        expect(tabs.map(tab => tab.text())).toEqual(['NVD1', 'NVD2', 'EUVD'])
        await tabs[1]!.trigger('click')
        expect(wrapper.get('[data-testid="advisory-description"]').text()).toBe('Second.')
    })

    it('keeps references apart that differ only in the query, and shows the query in the label', () => {
        const wrapper = mount(AdvisoryFacts, {
            props: {
                group: {
                    id: 'CVE-2023-1010',
                    affected_versions: [],
                    links: [
                        { url: 'https://bugzilla.redhat.com/show_bug.cgi?id=111', source: 'NVD' },
                        { url: 'https://bugzilla.redhat.com/show_bug.cgi?id=222', source: 'NVD' },
                        { url: 'http://www.bugzilla.redhat.com/show_bug.cgi/?id=111', source: 'OSV' },
                    ],
                } as any,
            },
        })
        const items = wrapper.findAll('[data-testid="advisory-links"] li')
        expect(items.map(item => item.get('a').text())).toEqual([
            'bugzilla.redhat.com / … / show_bug.cgi?id=111',
            'bugzilla.redhat.com / … / show_bug.cgi?id=222',
        ])
        expect(items[0]!.findAll('[data-feed]').map(badge => badge.attributes('data-feed'))).toEqual(['NVD', 'OSV'])
    })

    it('links only plain http(s) addresses and shows any other address as text', () => {
        const wrapper = mount(AdvisoryFacts, {
            props: {
                references: [{ label: 'NVD', url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-1011' }, { label: 'Bad', url: 'javascript:alert(1)' }],
                group: {
                    id: 'CVE-2023-1011',
                    affected_versions: [],
                    links: [{ url: 'javascript:alert(2)', source: 'OSV' }, { url: 'https://example.org/fix', source: 'OSV' }],
                    mitigations: [{ kind: 'fix', text: 'Upgrade.', url: 'https://user:secret@example.org/patch', source: 'NVD' }],
                } as any,
            },
        })
        const hrefs = wrapper.findAll('a').map(a => a.attributes('href'))
        expect(hrefs).toEqual(['https://nvd.nist.gov/vuln/detail/CVE-2023-1011', 'https://example.org/fix'])
        expect(wrapper.get('[data-testid="advisory-links"]').text()).toContain('javascript:alert(2)')
        expect(wrapper.get('[data-testid="advisory-mitigations"]').text()).toContain('https://user:secret@example.org/patch')
    })

    it('lists two SSVC entries of one source, as a group with two CVEs has them', () => {
        const wrapper = mount(AdvisoryFacts, {
            props: { group: { id: 'X', affected_versions: [], ssvc_advisories: [
                { source: 'CISA KEV', value: 'A', assessed_at: '2024-05-01T00:00:00Z' },
                { source: 'CISA KEV', value: 'A', assessed_at: '2024-07-01T00:00:00Z' },
            ] } as any },
        })
        expect(wrapper.findAll('[data-testid="advisory-ssvc-entry"]').map(entry => entry.text())).toEqual([
            expect.stringContaining('2024-05-01'),
            expect.stringContaining('2024-07-01'),
        ])
    })

    it('shows one tab per source and the selected description in its panel', async () => {
        const wrapper = mount(AdvisoryFacts, {
            props: {
                group: {
                    id: 'CVE-2023-1004',
                    affected_versions: [],
                    descriptions: [{ source: 'NVD', text: 'First.' }, { source: 'EUVD', text: 'Second.' }],
                } as any,
            },
        })
        const tabs = wrapper.findAll('[data-testid="advisory-description-tab"]')
        expect(tabs).toHaveLength(2)
        expect(wrapper.get('[data-testid="advisory-description"]').text()).toContain('First.')
        await tabs[1]!.trigger('click')
        expect(wrapper.get('[data-testid="advisory-description"]').text()).toContain('Second.')
        expect(wrapper.get('[data-testid="advisory-description"]').text()).not.toContain('First.')
        expect(tabs[1]!.attributes('aria-selected')).toBe('true')
    })

    it('puts the summary slot at the top of the sidebar', () => {
        const wrapper = mount(AdvisoryFacts, {
            props: { group: { id: 'CVE-2023-1005', affected_versions: [] } as any },
            slots: { summary: '<p data-testid="summary-slot">Attack: network</p>' },
        })
        expect(wrapper.get('[data-testid="advisory-sidebar"]').find('[data-testid="summary-slot"]').exists()).toBe(true)
    })

    it('shows a link and a mitigation stated by several sources once, with every source', () => {
        const url = 'https://example.org/advisory/CVE-2023-1006'
        const wrapper = mount(AdvisoryFacts, {
            props: {
                group: {
                    id: 'CVE-2023-1006',
                    affected_versions: [],
                    links: [{ url, source: 'NVD' }, { url, source: 'OSV' }],
                    mitigations: [
                        { kind: 'mitigation', text: 'Upgrade.', url: null, source: 'NVD' },
                        { kind: 'mitigation', text: 'Upgrade.', url: null, source: 'OSV' },
                    ],
                } as any,
            },
        })
        const links = wrapper.findAll('[data-testid="advisory-links"] li')
        expect(links).toHaveLength(1)
        expect(links[0]!.findAll('[data-feed]').map(badge => badge.attributes('data-feed'))).toEqual(['NVD', 'OSV'])
        const mitigations = wrapper.findAll('[data-testid="advisory-mitigations"] li')
        expect(mitigations).toHaveLength(1)
        expect(mitigations[0]!.findAll('[data-feed]').map(badge => badge.attributes('data-feed'))).toEqual(['NVD', 'OSV'])
    })
})
