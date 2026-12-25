import type { ObjectDirective } from 'vue'

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), '
    + 'textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])'

/** Open dialogs, the topmost last: only that one holds the keyboard. */
const openDialogs: HTMLElement[] = []
const restoreTargets = new WeakMap<HTMLElement, Element | null>()

const onKeydown = (event: KeyboardEvent) => {
    const dialog = openDialogs.at(-1)
    if (event.key !== 'Tab' || !dialog) return
    const items = [...dialog.querySelectorAll<HTMLElement>(FOCUSABLE)]
        .filter(element => element.tabIndex !== -1 && element.getClientRects().length > 0)
    const active = document.activeElement
    const outside = !dialog.contains(active)
    const target = event.shiftKey
        ? (outside || active === dialog || active === items[0] ? items.at(-1) : null)
        : (outside || active === items.at(-1) ? items[0] : null)
    if (!items.length || target) {
        event.preventDefault()
        ;(target ?? dialog).focus()
    }
}

/**
 * Keeps the keyboard in a dialog while it is open, as `aria-modal` promises:
 * focus moves to the dialog, Tab stays inside, and focus returns to where it
 * was afterwards. The dialog itself takes the focus unless a child has
 * `data-autofocus`, so Enter never presses a button nobody chose.
 */
export const vDialogFocus: ObjectDirective<HTMLElement> = {
    mounted(dialog) {
        restoreTargets.set(dialog, document.activeElement)
        if (!openDialogs.length) document.addEventListener('keydown', onKeydown)
        openDialogs.push(dialog)
        if (!dialog.hasAttribute('tabindex')) dialog.tabIndex = -1
        ;(dialog.querySelector<HTMLElement>('[data-autofocus]') ?? dialog).focus({ preventScroll: true })
    },
    unmounted(dialog) {
        const index = openDialogs.indexOf(dialog)
        if (index !== -1) openDialogs.splice(index, 1)
        if (!openDialogs.length) document.removeEventListener('keydown', onKeydown)
        const target = restoreTargets.get(dialog)
        if (target instanceof HTMLElement && target.isConnected) target.focus({ preventScroll: true })
    },
}
