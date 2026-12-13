/** Dependency tree of one project version, as returned by the sbom-hierarchy API. */

export interface SbomHierarchyNode {
    ref: string
    name: string
    version: string
    purl: string
    /** Shortest distance from the project root; null when the root cannot reach the component. */
    depth: number | null
    tree_parent: string | null
    parents: string[]
    children: string[]
    /** Findings of this component. Null when they could not be loaded, which is not zero. */
    findings: SbomFindingCounts | null
}

export interface SbomFindingCounts {
    total: number
    /** Findings with no analysis yet (NOT_SET), including mosa's unexported assessments as analysed. */
    unassessed: number
}

export interface SbomHierarchy {
    root: string | null
    nodes: SbomHierarchyNode[]
    /** False when the project's findings could not be loaded, so every node's findings are null. */
    findings_available: boolean
}

export interface SbomTreeRow {
    node: SbomHierarchyNode
    level: number
    /** Number of nodes listed under this one in the tree. */
    childCount: number
    /** Parents besides the one the node is listed under. */
    extraParents: number
}

export interface SbomTree {
    rows: SbomTreeRow[]
    /** Refs listed under their tree parent, so a parent can be expanded or collapsed. */
    branchRefs: Set<string>
    unreached: SbomHierarchyNode[]
}

/**
 * Orders the nodes as a tree. Children keep the order the server listed them in.
 * Unreached nodes are returned apart, since they have no place under the root.
 */
export function buildSbomTree(hierarchy: SbomHierarchy): SbomTree {
    const byRef = new Map(hierarchy.nodes.map(node => [node.ref, node]))
    const childrenOf = new Map<string, SbomHierarchyNode[]>()
    const unreached: SbomHierarchyNode[] = []
    for (const node of hierarchy.nodes) {
        if (node.depth === null || node.ref === hierarchy.root) continue
        const parent = node.tree_parent
        if (parent === null || !byRef.has(parent)) {
            unreached.push(node)
            continue
        }
        const siblings = childrenOf.get(parent) ?? []
        siblings.push(node)
        childrenOf.set(parent, siblings)
    }
    for (const node of hierarchy.nodes) {
        if (node.depth === null && node.ref !== hierarchy.root) unreached.push(node)
    }

    const branchRefs = new Set<string>()
    const rows: SbomTreeRow[] = []
    const visit = (node: SbomHierarchyNode, level: number, guard: Set<string>) => {
        const children = childrenOf.get(node.ref) ?? []
        if (children.length > 0) branchRefs.add(node.ref)
        rows.push({
            node,
            level,
            childCount: children.length,
            extraParents: Math.max(0, node.parents.length - (node.tree_parent ? 1 : 0)),
        })
        for (const child of children) {
            // The server builds a tree, so this guard only protects against malformed input.
            if (guard.has(child.ref)) continue
            guard.add(child.ref)
            visit(child, level + 1, guard)
            guard.delete(child.ref)
        }
    }
    const root = hierarchy.nodes.find(node => node.ref === hierarchy.root)
    if (root) visit(root, 0, new Set([root.ref]))
    return { rows, branchRefs, unreached }
}

/**
 * Folded branches that leave ``levels`` levels visible (level 0 is the root).
 * A branch at the last visible level is folded, so its children stay hidden.
 */
export function collapsedForLevels(tree: SbomTree, levels: number): Set<string> {
    const folded = new Set<string>()
    for (const row of tree.rows) {
        if (row.childCount > 0 && row.level >= levels - 1) folded.add(row.node.ref)
    }
    return folded
}

/** Whether the component's name, version, package URL or ref contains the query (case-insensitive). */
export function matchesQuery(node: SbomHierarchyNode, query: string): boolean {
    const needle = query.trim().toLowerCase()
    if (!needle) return false
    return [node.name, node.version, node.purl, node.ref].some(value => value.toLowerCase().includes(needle))
}

/**
 * Rows to show. Without a query, folded branches hide their rows.
 * With a query, only matching rows and the rows above them remain, so each match
 * keeps its path to the root. Folding does not apply while searching.
 */
export function visibleRows(tree: SbomTree, collapsed: ReadonlySet<string>, query = ''): SbomTreeRow[] {
    if (!query.trim()) return foldedRows(tree, collapsed)
    const keep = new Set<number>()
    // ancestors[level] is the most recent row at that level; in the depth-first order
    // of tree.rows, those are the ancestors of the current row.
    const ancestors: number[] = []
    tree.rows.forEach((row, index) => {
        ancestors.length = row.level
        ancestors[row.level] = index
        if (matchesQuery(row.node, query)) {
            for (const ancestor of ancestors) keep.add(ancestor)
        }
    })
    return tree.rows.filter((_, index) => keep.has(index))
}

function foldedRows(tree: SbomTree, collapsed: ReadonlySet<string>): SbomTreeRow[] {
    const visible: SbomTreeRow[] = []
    let hiddenBelow: number | null = null
    for (const row of tree.rows) {
        if (hiddenBelow !== null && row.level > hiddenBelow) continue
        hiddenBelow = null
        visible.push(row)
        if (collapsed.has(row.node.ref)) hiddenBelow = row.level
    }
    return visible
}
