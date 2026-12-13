"""Dependency graph of one CycloneDX BOM.

This is the one model behind the dependency paths of a finding and the project
hierarchy view. Both read the BOM's ``dependencies`` list, so they cannot
disagree about which component depends on which.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DependencyGraph:
    # Child ref -> parent refs, in BOM order, without duplicates.
    parents: Mapping[str, tuple[str, ...]]
    # Parent ref -> child refs, in BOM order, without duplicates.
    children: Mapping[str, tuple[str, ...]]

    @classmethod
    def from_bom(cls, bom: dict[str, Any] | None) -> DependencyGraph:
        """Edges of ``bom``'s dependency list. Entries without a string ref are skipped."""
        parents: dict[str, list[str]] = {}
        children: dict[str, list[str]] = {}
        if not isinstance(bom, dict):
            return cls(parents={}, children={})
        for dependency in bom.get("dependencies") or []:
            if not isinstance(dependency, dict):
                continue
            parent = dependency.get("ref")
            if not isinstance(parent, str) or not parent:
                continue
            children.setdefault(parent, [])
            for child in dependency.get("dependsOn") or []:
                if not isinstance(child, str) or not child:
                    continue
                if child not in children[parent]:
                    children[parent].append(child)
                parents.setdefault(child, [])
                if parent not in parents[child]:
                    parents[child].append(parent)
        return cls(
            parents={child: tuple(refs) for child, refs in parents.items()},
            children={parent: tuple(refs) for parent, refs in children.items()},
        )


def upward_paths(
    parents: Mapping[str, Sequence[str]],
    start: str,
    name_of: Callable[[str], str],
    max_paths: int | None = None,
) -> tuple[tuple[str, ...], bool]:
    """Walks from ``start`` up to components without parents, as sorted ``A -> B -> ...`` strings.

    Returns the walks and whether ``max_paths`` cut the search short. Each walk
    counts its nodes by name, so a path reads from the component to the root.
    """
    # Keep only the active path. Caching the rendered string at every
    # ancestor takes quadratic space on a long dependency chain.
    path: list[str] = []
    visiting: set[str] = set()
    stack: list[tuple[str, bool]] = [(start, False)]
    found: set[str] = set()
    truncated = False
    # Cyclic graphs can contain exponentially many walks to no root.
    remaining = max(10000, 4 * len(parents)) if max_paths is not None else None
    while stack:
        current, leaving = stack.pop()
        if leaving:
            visiting.remove(current)
            path.pop()
            continue
        if remaining is not None:
            if remaining <= 0 or len(found) >= max_paths:
                truncated = True
                break
            remaining -= 1
        if current in visiting:
            continue
        visiting.add(current)
        path.append(name_of(current))
        stack.append((current, True))
        current_parents = list(dict.fromkeys(parents.get(current, ())))
        if current_parents:
            stack.extend((parent, False) for parent in reversed(current_parents))
        else:
            found.add(" -> ".join(path))
    return tuple(sorted(found)), truncated


@dataclass(frozen=True)
class BreadthFirstTree:
    # Refs in the order the walk reached them, the root first.
    order: tuple[str, ...]
    # Shortest distance from the root.
    depths: Mapping[str, int]
    # The parent that reached each ref first.
    tree_parents: Mapping[str, str]


def breadth_first_tree(graph: DependencyGraph, root: str) -> BreadthFirstTree:
    """Shortest-distance tree of the refs reachable from ``root``."""
    depths: dict[str, int] = {root: 0}
    tree_parents: dict[str, str] = {}
    order: list[str] = [root]
    queue: deque[str] = deque([root])
    while queue:
        current = queue.popleft()
        for child in graph.children.get(current, ()):
            if child in depths:
                continue
            depths[child] = depths[current] + 1
            tree_parents[child] = current
            order.append(child)
            queue.append(child)
    return BreadthFirstTree(order=tuple(order), depths=depths, tree_parents=tree_parents)
