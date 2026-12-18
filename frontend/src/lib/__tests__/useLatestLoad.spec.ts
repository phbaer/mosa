import { describe, expect, it } from 'vitest'
import { useLatestLoad } from '../useLatestLoad'

const deferred = <T>() => {
    let resolve!: (value: T) => void
    let reject!: (reason: unknown) => void
    const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej })
    return { promise, resolve, reject }
}

describe('useLatestLoad', () => {
    it('is loading without a value until the request answers', async () => {
        const data = useLatestLoad<string[]>()
        expect([data.value, data.state]).toEqual([null, 'idle'])

        const request = deferred<string[]>()
        const done = data.load(() => request.promise)
        expect([data.value, data.state]).toEqual([null, 'loading'])
        request.resolve([])
        await done
        // An empty answer is a loaded value, not "nothing loaded".
        expect([data.value, data.state]).toEqual([[], 'ready'])
    })

    it('drops the value when the request fails', async () => {
        const data = useLatestLoad<string>()
        await data.load(async () => 'first')
        await data.load(async () => { throw new Error('down') })
        expect([data.value, data.state]).toEqual([null, 'failed'])
    })

    it('keeps the value on screen while a refresh runs', async () => {
        const data = useLatestLoad<string>()
        await data.load(async () => 'first')
        const request = deferred<string>()
        const done = data.load(() => request.promise)
        expect([data.value, data.state]).toEqual(['first', 'loading'])
        request.resolve('second')
        await done
        expect(data.value).toBe('second')
    })

    it('ignores an answer or an error that arrives after a newer request', async () => {
        const data = useLatestLoad<string>()
        const slow = deferred<string>()
        const failing = deferred<string>()
        const first = data.load(() => slow.promise)
        const second = data.load(() => failing.promise)
        const third = data.load(async () => 'newest')
        await third
        slow.resolve('old')
        failing.reject(new Error('old error'))
        await Promise.all([first, second])
        expect([data.value, data.state]).toEqual(['newest', 'ready'])
    })

    it('ignores an answer that arrives after clear', async () => {
        const data = useLatestLoad<string>()
        const request = deferred<string>()
        const done = data.load(() => request.promise)
        data.clear()
        request.resolve('old')
        await done
        expect([data.value, data.state]).toEqual([null, 'idle'])
    })
})
