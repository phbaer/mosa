import { computed, inject, provide, shallowReactive, type InjectionKey, type Ref } from 'vue'
import { getAssessmentEmails } from './api'

type IdentityLabel = (id?: string | null) => string
const labelKey: InjectionKey<IdentityLabel> = Symbol('assessment identity')

// Share lookups between visible assessments. Changing accounts or disabling
// display drops the cache, including responses still in flight.
export function provideAssessmentIdentity(account: Ref<string>) {
    const formatter = computed<IdentityLabel>(() => {
        if (!account.value) return id => id || ''
        const labels = shallowReactive(new Map<string, string>())
        const requested = new Set<string>()
        const pending = new Set<string>()
        async function flush() {
            const ids = [...pending]
            pending.clear()
            for (let offset = 0; offset < ids.length; offset += 100) {
                const batch = ids.slice(offset, offset + 100)
                try {
                    const emails = await getAssessmentEmails(batch)
                    for (const id of batch) {
                        const email = Object.hasOwn(emails, id) && emails[id]
                        if (email && email.toLowerCase() !== id.toLowerCase()) labels.set(id, id + ' (' + email + ')')
                    }
                } catch {
                    // The recorded ID remains usable if the directory is unavailable.
                }
            }
        }
        return id => {
            if (!id || id.length > 512) return id || ''
            if (!requested.has(id)) {
                requested.add(id)
                if (!pending.size) queueMicrotask(flush)
                pending.add(id)
            }
            return labels.get(id) || id
        }
    })
    provide(labelKey, id => formatter.value(id))
}

export const useAssessmentIdentity = () => inject(labelKey, id => id || '')
