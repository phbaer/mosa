import { shallowReactive } from 'vue'

export type LoadState = 'idle' | 'loading' | 'ready' | 'failed'

export interface LatestLoad<T> {
    /** Null until a request has answered, and again after one failed. */
    value: T | null
    state: LoadState
    load(request: () => Promise<T>): Promise<void>
    clear(): void
}

/**
 * One value read from the server, with the state of the latest request for
 * it. `value` is null until a request has answered, so "not loaded", "failed"
 * and "loaded but empty" stay apart.
 *
 * Only the latest request counts: an answer that arrives after a newer
 * `load` or a `clear` is dropped, so slow data of an earlier selection never
 * replaces the current one. `load` keeps the value on screen while it runs
 * (a refresh does not blank the page); call `clear` first when the next
 * value belongs to something else.
 */
export function useLatestLoad<T>(): LatestLoad<T> {
    let latest = 0

    const resource: LatestLoad<T> = shallowReactive({
        value: null,
        state: 'idle',
        async load(request) {
            const mine = ++latest
            resource.state = 'loading'
            try {
                const result = await request()
                if (mine !== latest) return
                resource.value = result
                resource.state = 'ready'
            } catch {
                if (mine !== latest) return
                // Old data must not look current after a failed refresh.
                resource.value = null
                resource.state = 'failed'
            }
        },
        clear() {
            latest += 1
            resource.value = null
            resource.state = 'idle'
        },
    })
    return resource
}
