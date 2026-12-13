from mosa.dependency_graph import DependencyGraph, breadth_first_tree, upward_paths


def _bom(dependencies):
    return {"dependencies": dependencies}


def test_edges_keep_bom_order_and_drop_duplicates():
    graph = DependencyGraph.from_bom(
        _bom(
            [
                {"ref": "app", "dependsOn": ["a", "b", "a"]},
                {"ref": "b", "dependsOn": ["c"]},
                {"ref": "a", "dependsOn": ["c"]},
            ]
        )
    )

    assert graph.children["app"] == ("a", "b")
    assert graph.parents["c"] == ("b", "a")


def test_entries_without_a_string_ref_are_skipped():
    graph = DependencyGraph.from_bom(
        _bom([{"dependsOn": ["a"]}, {"ref": None, "dependsOn": ["b"]}, {"ref": "app", "dependsOn": [None, "c"]}])
    )

    assert "a" not in graph.parents
    assert "b" not in graph.parents
    assert graph.children["app"] == ("c",)


def test_a_missing_or_empty_bom_has_no_edges():
    for bom in (None, {}, "not a bom"):
        graph = DependencyGraph.from_bom(bom)
        assert dict(graph.parents) == {}
        assert dict(graph.children) == {}


def test_upward_paths_run_from_the_component_to_each_root():
    parents = {"leaf": ("mid-a", "mid-b"), "mid-a": ("root",), "mid-b": ("root",)}

    paths, truncated = upward_paths(parents, "leaf", str)

    assert paths == ("leaf -> mid-a -> root", "leaf -> mid-b -> root")
    assert truncated is False


def test_a_component_without_parents_is_its_own_path():
    paths, _ = upward_paths({}, "app", str)

    assert paths == ("app",)


def test_cycles_end_the_walk():
    parents = {"a": ("b",), "b": ("a",)}

    paths, truncated = upward_paths(parents, "a", str)

    assert paths == ()
    assert truncated is False


def test_max_paths_truncates_the_walk():
    parents = {"leaf": ("x", "y", "z"), "x": ("root",), "y": ("root",), "z": ("root",)}

    paths, truncated = upward_paths(parents, "leaf", str, max_paths=2)

    assert len(paths) == 2
    assert truncated is True


def test_breadth_first_tree_places_refs_at_their_shortest_distance():
    graph = DependencyGraph.from_bom(
        _bom(
            [
                {"ref": "app", "dependsOn": ["a", "b"]},
                {"ref": "a", "dependsOn": ["c"]},
                {"ref": "b", "dependsOn": ["c"]},
            ]
        )
    )

    tree = breadth_first_tree(graph, "app")

    assert tree.order == ("app", "a", "b", "c")
    assert dict(tree.depths) == {"app": 0, "a": 1, "b": 1, "c": 2}
    assert tree.tree_parents["c"] == "a"
