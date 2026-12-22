"""Dependency hierarchy of one CycloneDX BOM.

The input is a BOM dict, whether it comes from Dependency-Track or from an
uploaded SBOM, so the same code serves both. The hierarchy is a rooted
breadth-first tree: each node is placed at its shortest distance from the
project root. A node with several parents appears once, under its first
parent in BOM order, and counts all parents in ``parents``. Components that
the root cannot reach keep ``depth=None`` so the view can show them apart.
Every component is returned; nothing is cut off.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .dependency_graph import DependencyGraph, breadth_first_tree
from .ports import bom_component_uuid


@dataclass(frozen=True)
class HierarchyNode:
    ref: str
    name: str
    version: str
    purl: str
    # Shortest distance from the root; None when the root cannot reach the node.
    depth: int | None
    # The parent the node is listed under: the first one that reached it in the walk.
    tree_parent: str | None
    # Direct parents in BOM order, including ones that are not on the chosen tree edge.
    parents: tuple[str, ...]
    # Direct dependencies in BOM order.
    children: tuple[str, ...]


@dataclass(frozen=True)
class Hierarchy:
    # The BOM's root component ref, or None when the BOM names no root.
    root: str | None
    nodes: tuple[HierarchyNode, ...]


def _components_by_ref(components: list[Any], found: dict[str, dict[str, Any]]) -> None:
    # Nested components (components within components) are listed too, so they
    # keep a row even when the dependency list does not mention them.
    for component in components:
        if not isinstance(component, dict):
            continue
        ref = component.get("bom-ref")
        if isinstance(ref, str) and ref and ref not in found:
            found[ref] = component
        nested = component.get("components")
        if isinstance(nested, list):
            _components_by_ref(nested, found)


def _bom_components(bom: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], Any]:
    """Components by bom-ref, and the metadata component (or None)."""
    components: dict[str, dict[str, Any]] = {}
    root_component = (bom.get("metadata") or {}).get("component")
    if isinstance(root_component, dict):
        _components_by_ref([root_component], components)
    top_level = bom.get("components")
    if isinstance(top_level, list):
        _components_by_ref(top_level, components)
    return components, root_component


def build_hierarchy(bom: dict[str, Any] | None) -> Hierarchy:
    """Return the dependency tree of ``bom`` rooted at its metadata component."""
    if not isinstance(bom, dict):
        return Hierarchy(root=None, nodes=())

    components, root_component = _bom_components(bom)

    graph = DependencyGraph.from_bom(bom)

    root = None
    if isinstance(root_component, dict):
        candidate = root_component.get("bom-ref")
        if isinstance(candidate, str) and candidate:
            root = candidate

    tree = breadth_first_tree(graph, root) if root is not None else None
    order: list[str] = list(tree.order) if tree is not None else []
    depths = tree.depths if tree is not None else {}
    tree_parents = tree.tree_parents if tree is not None else {}

    # Everything the root did not reach follows, in BOM order.
    seen = set(order)
    for ref in [*components, *graph.children, *graph.parents]:
        if ref not in seen:
            seen.add(ref)
            order.append(ref)

    nodes = []
    for ref in order:
        component = components.get(ref, {})
        nodes.append(
            HierarchyNode(
                ref=ref,
                name=str(component.get("name") or ""),
                version=str(component.get("version") or ""),
                purl=str(component.get("purl") or ""),
                depth=depths.get(ref),
                tree_parent=tree_parents.get(ref),
                parents=tuple(graph.parents.get(ref, ())),
                children=tuple(graph.children.get(ref, ())),
            )
        )
    return Hierarchy(root=root, nodes=tuple(nodes))


def finding_counts(bom: dict[str, Any] | None, findings: list[Any]) -> dict[str, dict[str, int]]:
    """Per component ref: how many findings it has and how many have no analysis yet.

    A finding is matched to its component by UUID: the component's ``uuid``
    field, or the UUID the BOM states for it (``ports.bom_component_uuid``),
    which is how the BOM of every backend names its components. The analysis
    state is the one mosa shows, including assessments not yet exported.
    """
    if not isinstance(bom, dict):
        return {}
    components, _root = _bom_components(bom)
    ref_by_uuid: dict[str, str] = {}
    for ref, component in components.items():
        for stated in (component.get("uuid"), bom_component_uuid(component)):
            if isinstance(stated, str) and stated:
                ref_by_uuid.setdefault(stated, ref)
    counts: dict[str, dict[str, int]] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        component_uuid = (finding.get("component") or {}).get("uuid")
        ref = ref_by_uuid.get(component_uuid)
        if ref is None:
            continue
        state = (finding.get("analysis") or {}).get("state") or "NOT_SET"
        entry = counts.setdefault(ref, {"total": 0, "unassessed": 0})
        entry["total"] += 1
        if state == "NOT_SET":
            entry["unassessed"] += 1
    return counts


def hierarchy_to_dict(
    hierarchy: Hierarchy,
    findings: dict[str, dict[str, int]] | None = None,
) -> dict[str, Any]:
    """JSON form of a hierarchy for the API.

    ``findings`` is the output of ``finding_counts``. Without it, each node's
    ``findings`` is None, meaning the counts are unknown rather than zero.
    """
    def node_findings(ref: str) -> dict[str, int] | None:
        if findings is None:
            return None
        return findings.get(ref, {"total": 0, "unassessed": 0})

    return {
        "root": hierarchy.root,
        "nodes": [
            {
                "ref": node.ref,
                "name": node.name,
                "version": node.version,
                "purl": node.purl,
                "depth": node.depth,
                "tree_parent": node.tree_parent,
                "parents": list(node.parents),
                "children": list(node.children),
                "findings": node_findings(node.ref),
            }
            for node in hierarchy.nodes
        ],
    }


def unreachable_components(bom: dict[str, Any] | None) -> list[str]:
    """The refs of components the BOM's root cannot reach, in BOM order.

    A BOM with no metadata component has no root, so every component counts.
    """
    hierarchy = build_hierarchy(bom)
    return [node.ref for node in hierarchy.nodes if node.depth is None and node.ref != hierarchy.root]
