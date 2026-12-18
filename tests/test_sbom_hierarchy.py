from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from mosa.main import app, get_client, get_current_user
from mosa.sbom_hierarchy import build_hierarchy, finding_counts, hierarchy_to_dict


@pytest.fixture(autouse=True)
def signed_in():
    """Every test of this file is signed in, unless it signs out itself. The
    overrides of a test do not reach the next one."""
    app.dependency_overrides[get_current_user] = lambda: "test_user"
    yield
    app.dependency_overrides.pop(get_current_user, None)
    app.dependency_overrides.pop(get_client, None)


def _bom(dependencies, components=(), root="app"):
    bom = {
        "metadata": {"component": {"bom-ref": root, "name": "app", "version": "1"}},
        "components": [
            {"bom-ref": ref, "name": ref, "version": "1.0", "purl": f"pkg:generic/{ref}@1.0"}
            for ref in components
        ],
        "dependencies": dependencies,
    }
    return bom


def _depths(hierarchy):
    return {node.ref: node.depth for node in hierarchy.nodes}


def test_nodes_are_placed_by_shortest_distance_from_the_root():
    bom = _bom(
        [
            {"ref": "app", "dependsOn": ["a", "b"]},
            {"ref": "a", "dependsOn": ["c"]},
            {"ref": "b", "dependsOn": ["c"]},
            {"ref": "c", "dependsOn": []},
        ],
        components=["a", "b", "c"],
    )

    hierarchy = build_hierarchy(bom)

    assert hierarchy.root == "app"
    assert _depths(hierarchy) == {"app": 0, "a": 1, "b": 1, "c": 2}
    c = next(node for node in hierarchy.nodes if node.ref == "c")
    assert c.parents == ("a", "b")
    assert c.tree_parent == "a"


def test_a_shared_dependency_is_listed_once_under_its_first_parent():
    bom = _bom(
        [
            {"ref": "app", "dependsOn": ["a", "b"]},
            {"ref": "a", "dependsOn": ["c"]},
            {"ref": "b", "dependsOn": ["c"]},
        ],
        components=["a", "b", "c"],
    )

    refs = [node.ref for node in build_hierarchy(bom).nodes]

    assert refs.count("c") == 1


def test_cycles_terminate_and_keep_shortest_depths():
    bom = _bom(
        [
            {"ref": "app", "dependsOn": ["a"]},
            {"ref": "a", "dependsOn": ["b"]},
            {"ref": "b", "dependsOn": ["a"]},
        ],
        components=["a", "b"],
    )

    assert _depths(build_hierarchy(bom)) == {"app": 0, "a": 1, "b": 2}


def test_components_the_root_cannot_reach_are_kept_without_depth():
    bom = _bom(
        [{"ref": "app", "dependsOn": ["a"]}, {"ref": "orphan", "dependsOn": ["x"]}],
        components=["a", "orphan", "x"],
    )

    hierarchy = build_hierarchy(bom)

    assert _depths(hierarchy) == {"app": 0, "a": 1, "orphan": None, "x": None}


def test_a_bom_without_root_lists_its_components_without_depth():
    bom = {"components": [{"bom-ref": "a", "name": "a"}], "dependencies": []}

    hierarchy = build_hierarchy(bom)

    assert hierarchy.root is None
    assert _depths(hierarchy) == {"a": None}


def test_empty_or_missing_bom_is_an_empty_hierarchy():
    for bom in (None, {}, "not a bom"):
        hierarchy = build_hierarchy(bom)
        assert hierarchy.root is None
        assert hierarchy.nodes == ()


def test_nested_components_get_a_row():
    bom = {
        "metadata": {"component": {"bom-ref": "app", "name": "app"}},
        "components": [
            {"bom-ref": "pkg", "name": "pkg", "components": [{"bom-ref": "inner", "name": "inner"}]},
        ],
        "dependencies": [{"ref": "app", "dependsOn": ["pkg"]}],
    }

    names = {node.ref: node.name for node in build_hierarchy(bom).nodes}

    assert names == {"app": "app", "pkg": "pkg", "inner": "inner"}


def test_json_form_has_the_documented_fields():
    bom = _bom([{"ref": "app", "dependsOn": ["a"]}], components=["a"])

    data = hierarchy_to_dict(build_hierarchy(bom))

    assert data["root"] == "app"
    assert data["nodes"][1] == {
        "ref": "a",
        "name": "a",
        "version": "1.0",
        "purl": "pkg:generic/a@1.0",
        "depth": 1,
        "tree_parent": "app",
        "parents": ["app"],
        "children": [],
        "findings": None,
    }


def test_route_returns_the_hierarchy_of_the_project_bom():
    client_mock = AsyncMock()
    client_mock.get_bom.return_value = _bom(
        [{"ref": "app", "dependsOn": ["a"]}], components=["a"]
    )
    client_mock.get_vulnerabilities.return_value = []
    app.dependency_overrides[get_client] = lambda: client_mock
    try:
        response = TestClient(app).get("/api/project/proj1/sbom-hierarchy")
    finally:
        app.dependency_overrides.pop(get_client, None)

    assert response.status_code == 200
    data = response.json()
    assert data["root"] == "app"
    assert [node["ref"] for node in data["nodes"]] == ["app", "a"]
    client_mock.get_bom.assert_called_with("proj1")


def test_route_without_bom_is_empty():
    client_mock = AsyncMock()
    client_mock.get_bom.return_value = None
    client_mock.get_vulnerabilities.return_value = []
    app.dependency_overrides[get_client] = lambda: client_mock
    try:
        response = TestClient(app).get("/api/project/proj1/sbom-hierarchy")
    finally:
        app.dependency_overrides.pop(get_client, None)

    assert response.status_code == 200
    assert response.json() == {"root": None, "nodes": [], "findings_available": True}


def _finding(component_uuid, state=None):
    finding = {"component": {"uuid": component_uuid}, "vulnerability": {"uuid": "v"}}
    if state is not None:
        finding["analysis"] = {"state": state}
    return finding


def _uuid_bom():
    return {
        "metadata": {"component": {"bom-ref": "app", "uuid": "u-app", "name": "app"}},
        "components": [
            {"bom-ref": "lib", "uuid": "u-lib", "name": "lib"},
            {"bom-ref": "util", "uuid": "u-util", "name": "util"},
        ],
        "dependencies": [{"ref": "app", "dependsOn": ["lib"]}],
    }


def test_finding_counts_group_findings_by_component_and_count_unassessed():
    findings = [
        _finding("u-lib", "NOT_SET"),
        _finding("u-lib", "NOT_AFFECTED"),
        _finding("u-lib"),
        _finding("u-util", "EXPLOITABLE"),
        _finding("unknown-component", "NOT_SET"),
    ]

    counts = finding_counts(_uuid_bom(), findings)

    assert counts == {"lib": {"total": 3, "unassessed": 2}, "util": {"total": 1, "unassessed": 0}}


def test_finding_counts_find_a_component_by_the_uuid_its_bom_states():
    """Not every BOM has a ``uuid`` field. Dependency-Track's bom-ref is the
    UUID, and a BOM with other bom-refs states it in a property."""
    bom = {
        "metadata": {"component": {"bom-ref": "app", "name": "app"}},
        "components": [
            {"bom-ref": "u-lib", "name": "lib"},
            {"bom-ref": "pkg:pypi/util@1", "name": "util",
             "properties": [{"name": "mosa:component-uuid", "value": "u-util"}]},
        ],
    }

    counts = finding_counts(bom, [_finding("u-lib", "NOT_SET"), _finding("u-util", "NOT_AFFECTED")])

    assert counts == {
        "u-lib": {"total": 1, "unassessed": 1},
        "pkg:pypi/util@1": {"total": 1, "unassessed": 0},
    }


def test_components_without_findings_are_absent_from_the_counts():
    assert finding_counts(_uuid_bom(), []) == {}


def test_route_adds_finding_counts_to_each_node():
    client_mock = AsyncMock()
    client_mock.get_bom.return_value = _uuid_bom()
    client_mock.get_vulnerabilities.return_value = [_finding("u-lib", "NOT_SET")]
    app.dependency_overrides[get_client] = lambda: client_mock
    try:
        response = TestClient(app).get("/api/project/proj1/sbom-hierarchy")
    finally:
        app.dependency_overrides.pop(get_client, None)

    assert response.status_code == 200
    by_ref = {node["ref"]: node for node in response.json()["nodes"]}
    assert by_ref["lib"]["findings"] == {"total": 1, "unassessed": 1}
    assert by_ref["util"]["findings"] == {"total": 0, "unassessed": 0}


def test_route_reports_missing_findings_instead_of_zero_counts():
    client_mock = AsyncMock()
    client_mock.get_bom.return_value = _uuid_bom()
    client_mock.get_vulnerabilities.side_effect = RuntimeError("Dependency-Track unreachable")
    app.dependency_overrides[get_client] = lambda: client_mock
    try:
        response = TestClient(app).get("/api/project/proj1/sbom-hierarchy")
    finally:
        app.dependency_overrides.pop(get_client, None)

    assert response.status_code == 200
    data = response.json()
    assert data["findings_available"] is False
    assert all(node["findings"] is None for node in data["nodes"])
    assert [node["ref"] for node in data["nodes"]] == ["app", "lib", "util"]


def test_unreachable_components_name_what_the_root_cannot_reach():
    from mosa.sbom_hierarchy import unreachable_components

    bom = {
        "metadata": {"component": {"bom-ref": "app", "name": "app"}},
        "components": [{"bom-ref": "a", "name": "a"}, {"bom-ref": "dev", "name": "dev"}],
        "dependencies": [{"ref": "app", "dependsOn": ["a"]}, {"ref": "a", "dependsOn": []}],
    }
    assert unreachable_components(bom) == ["dev"]
    assert unreachable_components({"components": [{"bom-ref": "a"}]}) == ["a"]
    assert unreachable_components(bom | {"components": [{"bom-ref": "a", "name": "a"}]}) == []


def test_route_needs_a_signed_in_user():
    """The tree names the components of a project: it is not for anybody who
    knows or guesses the UUID of a version."""
    client_mock = AsyncMock()
    client_mock.get_bom.return_value = _bom([{"ref": "app", "dependsOn": ["a"]}], components=["a"])
    app.dependency_overrides[get_client] = lambda: client_mock
    app.dependency_overrides.pop(get_current_user, None)

    response = TestClient(app).get("/api/project/proj1/sbom-hierarchy")

    assert response.status_code == 401
    client_mock.get_bom.assert_not_called()
