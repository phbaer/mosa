// The favicon uses Lucide Radar, paired with lowercase “mosa” in the wordmark.
import faviconUrl from '../../../data/mosa-favicon.svg'

export { faviconUrl }

/** Point the page's icon at the mosa radar mark. */
export const applyFavicon = (doc: Document = document) => {
    let link = doc.querySelector<HTMLLinkElement>('link[rel="icon"]')
    if (!link) {
        link = doc.createElement('link')
        link.rel = 'icon'
        doc.head.appendChild(link)
    }
    link.type = 'image/svg+xml'
    link.href = faviconUrl
}
