import { describe, expect, it } from 'vitest'
import {
    buildSbomTree,
    collapsedForLevels,
    matchesQuery,
    visibleRows,
    type SbomHierarchy,
    type SbomHierarchyNode,
} from '../sbom-hierarchy'

function node(ref: string, overrides: Partial<SbomHierarchyNode> = {}): SbomHierarchyNode {
    return {
        ref,
        name: ref,
        version: '1.0',
        purl: '',
        depth: null,
        tree_parent: null,
        parents: [],
        children: [],
        findings: null,
        ...overrides,
    }
}

const hierarchy: SbomHierarchy = {
    root: 'app',
    findings_available: true,
    nodes: [
        node('app', { depth: 0, children: ['a', 'b'] }),
        node('a', { depth: 1, tree_parent: 'app', parents: ['app'], children: ['c'] }),
        node('b', { depth: 1, tree_parent: 'app', parents: ['app'], children: ['c'] }),
        node('c', { depth: 2, tree_parent: 'a', parents: ['a', 'b'] }),
        node('orphan', { parents: ['x'], children: ['y'] }),
        node('y', { parents: ['orphan'] }),
    ],
}

describe('buildSbomTree', () => {
    it('lists each component under its tree parent with its level', () => {
        const tree = buildSbomTree(hierarchy)

        expect(tree.rows.map(row => [row.node.ref, row.level])).toEqual([
            ['app', 0],
            ['a', 1],
            ['c', 2],
            ['b', 1],
        ])
    })

    it('counts the parents a component has beyond its tree parent', () => {
        const tree = buildSbomTree(hierarchy)
        const c = tree.rows.find(row => row.node.ref === 'c')

        expect(c?.extraParents).toBe(1)
        expect(tree.rows.find(row => row.node.ref === 'a')?.extraParents).toBe(0)
    })

    it('marks the components that have children as branches', () => {
        const tree = buildSbomTree(hierarchy)

        expect([...tree.branchRefs].sort()).toEqual(['a', 'app'])
    })

    it('returns components the root cannot reach apart from the tree', () => {
        const tree = buildSbomTree(hierarchy)

        expect(tree.unreached.map(item => item.ref)).toEqual(['orphan', 'y'])
        expect(tree.rows.some(row => row.node.ref === 'orphan')).toBe(false)
    })

    it('has no rows when the BOM names no root', () => {
        const tree = buildSbomTree({
            root: null,
            findings_available: true,
            nodes: [node('a', { depth: null })],
        })

        expect(tree.rows).toEqual([])
        expect(tree.unreached.map(item => item.ref)).toEqual(['a'])
    })
})

describe('visibleRows', () => {
    it('hides the rows below a folded component', () => {
        const tree = buildSbomTree(hierarchy)

        expect(visibleRows(tree, new Set(['a'])).map(row => row.node.ref)).toEqual(['app', 'a', 'b'])
    })

    it('shows everything when nothing is folded', () => {
        const tree = buildSbomTree(hierarchy)

        expect(visibleRows(tree, new Set()).length).toBe(tree.rows.length)
    })

    it('keeps only the matches and the path above each match while searching', () => {
        const tree = buildSbomTree(hierarchy)

        expect(visibleRows(tree, new Set(['a']), 'c').map(row => row.node.ref)).toEqual(['app', 'a', 'c'])
    })

    it('ignores folds while searching', () => {
        const tree = buildSbomTree(hierarchy)

        expect(visibleRows(tree, new Set(['app', 'a']), 'c').map(row => row.node.ref)).toEqual(['app', 'a', 'c'])
    })

    it('has no rows when nothing matches', () => {
        const tree = buildSbomTree(hierarchy)

        expect(visibleRows(tree, new Set(), 'nothing-like-this')).toEqual([])
    })
})

describe('collapsedForLevels', () => {
    it('folds the branches at the last visible level', () => {
        const tree = buildSbomTree(hierarchy)

        expect([...collapsedForLevels(tree, 2)]).toEqual(['a'])
        // Components at level 2 have no children in this tree, so nothing folds.
        expect([...collapsedForLevels(tree, 3)]).toEqual([])
    })

    it('folds the root when only one level is shown', () => {
        const tree = buildSbomTree(hierarchy)

        expect(collapsedForLevels(tree, 1).has('app')).toBe(true)
    })
})

describe('matchesQuery', () => {
    it('matches name, version and purl without regard to case', () => {
        const component = node('Left-Pad', { version: '1.3.0', purl: 'pkg:npm/left-pad@1.3.0' })

        expect(matchesQuery(component, 'left')).toBe(true)
        expect(matchesQuery(component, '1.3')).toBe(true)
        expect(matchesQuery(component, 'pkg:npm')).toBe(true)
        expect(matchesQuery(component, 'other')).toBe(false)
    })

    it('matches nothing for an empty query', () => {
        expect(matchesQuery(node('a'), '   ')).toBe(false)
    })
})
