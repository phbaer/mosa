export const MAX_VERSION_RANGES = 32
export const MAX_VERSION_RANGE_LENGTH = 256

type Bound = { operator: '<' | '<=' | '>' | '>='; version: bigint[] }
type VersionRange = Bound[]

const numericVersion = (label: string): bigint[] | null => {
    if (label.length > MAX_VERSION_RANGE_LENGTH || !/^v?[0-9]+(?:\.[0-9]+)*$/i.test(label)) return null
    return label.replace(/^v/i, '').split('.').map(part => BigInt(part))
}

const compare = (left: bigint[], right: bigint[]): number => {
    const zero = BigInt(0)
    for (let index = 0; index < Math.max(left.length, right.length); index++) {
        const a = left[index] ?? zero
        const b = right[index] ?? zero
        if (a !== b) return a < b ? -1 : 1
    }
    return 0
}

export function parseVersionRange(expression: string): VersionRange | null {
    if (expression.length > MAX_VERSION_RANGE_LENGTH) return null
    const tokens = expression.trim().split(/\s+(?=[<>])/)
    if (tokens.length > 2) return null
    const bounds: VersionRange = []
    for (const token of tokens) {
        const match = /^(<=|>=|<|>)\s*(v?[0-9]+(?:\.[0-9]+)*)$/i.exec(token)
        if (!match) return null
        const operator = match[1] as Bound['operator']
        const version = numericVersion(match[2]!)
        if (!version) return null
        bounds.push({ operator, version })
    }
    const lower = bounds.find(bound => bound.operator[0] === '>')
    const upper = bounds.find(bound => bound.operator[0] === '<')
    if (lower && upper) {
        const order = compare(lower.version, upper.version)
        if (order > 0 || (order === 0 && (lower.operator !== '>=' || upper.operator !== '<='))) return null
    }
    return bounds
}

export function versionsInRanges(labels: readonly string[], expressions: readonly string[]): string[] {
    if (!expressions.length || expressions.length > MAX_VERSION_RANGES) return []
    const ranges = expressions.map(parseVersionRange)
    if (ranges.some(range => range === null)) return []
    return labels.filter(label => {
        const version = numericVersion(label.trim())
        return version !== null && ranges.some(range => range?.every(({ operator, version: bound }) => {
            const order = compare(version, bound)
            switch (operator) {
                case '<': return order < 0
                case '<=': return order <= 0
                case '>': return order > 0
                case '>=': return order >= 0
            }
        }))
    })
}
