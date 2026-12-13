"""Owners of a component whose upward paths reach a dependency cycle.

The owner of an unmapped component is the nearest team-mapped components
above it. Those are found once per strongly connected component, so the
result must not depend on which component is asked first.
"""

from mosa.logic import BOMAnalysisCache

MAPPING = {"a-lib": "Alpha", "b-lib": "Beta", "top-lib": "Top"}

# ref -> refs it depends on (CycloneDX ``dependencies``).
EDGES = {
    "root": ["a", "b", "c", "top"],
    "top": ["a", "d"],
    "a": ["d"],
    "b": ["d"],
    "c": ["e"],
    "e": ["d"],
    "d": ["e"],
}
NAMES = {"a": "a-lib", "b": "b-lib", "top": "top-lib"}


def bom():
    refs = {*EDGES, *(child for children in EDGES.values() for child in children)}
    return {
        "metadata": {"component": {"bom-ref": "root", "name": "proj"}},
        "components": [
            {"bom-ref": ref, "name": NAMES.get(ref, f"{ref}-x")} for ref in sorted(refs - {"root"})
        ],
        "dependencies": [
            {"ref": ref, "dependsOn": children} for ref, children in EDGES.items()
        ],
    }


def owners(ref):
    processor = BOMAnalysisCache(bom(), MAPPING, "proj")
    tags = processor._get_tags_for_ref(ref)
    return tags, processor.owner_refs_cache[ref]


def test_cycle_owner_is_the_nearest_mapped_components():
    # d reaches a and b through the cycle d -> e -> c -> root; top is also a
    # direct parent of d, but a depends on top, so top is shadowed by a.
    tags, owner_refs = owners("d")
    assert owner_refs == ("a", "b")
    assert tags == ["Alpha", "Beta"]


def test_owner_does_not_depend_on_the_order_of_lookups():
    processor = BOMAnalysisCache(bom(), MAPPING, "proj")
    first = {ref: processor._get_tags_for_ref(ref) for ref in ("e", "d", "c")}
    second_processor = BOMAnalysisCache(bom(), MAPPING, "proj")
    second = {ref: second_processor._get_tags_for_ref(ref) for ref in ("c", "e", "d")}
    assert first == second
