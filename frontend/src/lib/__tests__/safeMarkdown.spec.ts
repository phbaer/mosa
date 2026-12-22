// @vitest-environment jsdom
import { describe, expect, it } from 'vitest'
import { markdownToPlainText, renderSafeMarkdown, safeLinkUrl } from '../safeMarkdown'

const render = (markdown: string) => {
    const host = document.createElement('div')
    host.innerHTML = renderSafeMarkdown(markdown)
    return host
}

describe('safe Markdown', () => {
    it('shows HTML written in the source as text, never as elements', () => {
        const source = 'Text<script>alert(1)</script><img src=x onerror=alert(1)><iframe src="https://x"></iframe><b onclick="x()">bold</b>'
        const html = render(source)
        expect(html.querySelector('script,img,iframe,b')).toBeNull()
        expect(html.querySelector('[onclick],[onerror]')).toBeNull()
        expect(html.textContent?.trim()).toBe(source)
    })

    it('keeps the words around something that only looks like a tag', () => {
        expect(render('inject a <script> element via the name parameter. Fixed in 2.0.').textContent?.trim())
            .toBe('inject a <script> element via the name parameter. Fixed in 2.0.')
        expect(render('The type List<String> is deserialized unsafely.').textContent?.trim())
            .toBe('The type List<String> is deserialized unsafely.')
    })

    it('shows a block of HTML as a paragraph of text', () => {
        const html = render('<div onclick="x()">\nblock\n</div>\n\nafter')
        expect(html.querySelector('div')).toBeNull()
        expect([...html.querySelectorAll('p')].map(p => p.textContent)).toEqual(['<div onclick="x()">\nblock\n</div>', 'after'])
    })

    it('still removes a Markdown image, which is not on the allow-list', () => {
        const html = render('before ![alt](https://example.org/pixel.png) after')
        expect(html.querySelector('img')).toBeNull()
        expect(html.textContent).toContain('before')
        expect(html.textContent).toContain('after')
    })

    it('links only http(s) URLs without credentials', () => {
        const html = render([
            '[ok](https://example.org/a)',
            '[js](javascript:alert(1))',
            '[data](data:text/html;base64,PHNjcmlwdD4=)',
            '[creds](https://user:secret@example.org/)',
            '[mail](mailto:a@example.org)',
        ].join(' '))
        // Unsafe links stay as text: the element keeps no href.
        const links = [...html.querySelectorAll('a[href]')]
        expect(links.map(link => link.getAttribute('href'))).toEqual(['https://example.org/a'])
        expect(html.querySelectorAll('a:not([href])')).toHaveLength(4)
        expect(links[0].getAttribute('rel')).toBe('noopener noreferrer')
        expect(links[0].getAttribute('target')).toBe('_blank')
        expect(html.textContent).toContain('js')
        expect(safeLinkUrl('javascript:alert(1)')).toBeNull()
        expect(safeLinkUrl('https://user:pw@example.org')).toBeNull()
        expect(safeLinkUrl('http://example.org/x')).toBe('http://example.org/x')
    })

    it('keeps tables, code and lists', () => {
        const html = render('| a | b |\n|---|---|\n| 1 | 2 |\n\n```\ncode()\n```\n\n- item\n\n`inline`')
        expect(html.querySelector('table td')?.textContent).toBe('1')
        expect(html.querySelector('pre code')?.textContent).toContain('code()')
        expect(html.querySelector('ul li')?.textContent).toBe('item')
        expect(html.querySelector('p code')?.textContent).toBe('inline')
    })

    it('reduces Markdown to plain text, one line per block, without markup', () => {
        const text = markdownToPlainText([
            '# Heading',
            '',
            'A **crafted** document   makes the [parser](https://example.org) fail.',
            '',
            '- first',
            '- second',
        ].join('\n'))
        expect(text).toBe('Heading\nA crafted document makes the parser fail.\nfirst\nsecond')
        // HTML in the source is part of the text; callers interpolate it, so it stays text.
        expect(markdownToPlainText('Fails on <script>alert(1)</script> input.')).toBe('Fails on <script>alert(1)</script> input.')
        expect(markdownToPlainText('')).toBe('')
        // A single line break inside a paragraph does not start a line.
        expect(markdownToPlainText('one\ntwo\n\nthree')).toBe('one two\nthree')
    })
})
