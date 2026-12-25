import json
import time

import pytest

from mosa.sbom_assembly import (
    SbomValidationError,
    assemble,
    parse_upload,
    unnamed_root_name,
)


def _bom(components, dependencies=None):
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}
    if dependencies is not None:
        bom["dependencies"] = dependencies
    return bom


def _raw(bom):
    return json.dumps(bom).encode("utf-8")


def _sources(component):
    return [p["value"] for p in component["properties"] if p["name"] == "mosa:source"]


def test_parse_accepts_a_cyclonedx_document():
    bom = parse_upload(_raw(_bom([{"type": "library", "name": "a", "version": "1"}])))
    assert bom["bomFormat"] == "CycloneDX"


@pytest.mark.parametrize("spec", ["1.4", "1.5", "1.6", "1.7"])
def test_parse_accepts_each_supported_spec_version(spec):
    bom = {"bomFormat": "CycloneDX", "specVersion": spec, "version": 1,
           "components": [{"type": "library", "name": "a", "version": "1"}]}
    assert parse_upload(_raw(bom))["specVersion"] == spec


def test_parse_rejects_a_component_the_schema_does_not_allow():
    # 'type' is required by the CycloneDX schema
    with pytest.raises(SbomValidationError, match="schema"):
        parse_upload(_raw(_bom([{"name": "a", "version": "1"}])))


@pytest.mark.parametrize("spec", ["1.0", "1.8", "2.0"])
def test_parse_rejects_other_spec_versions(spec):
    with pytest.raises(SbomValidationError, match="spec version"):
        parse_upload(_raw({"bomFormat": "CycloneDX", "specVersion": spec, "components": []}))


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[]",
        _raw({"bomFormat": "SPDX", "specVersion": "1.6"}),
        _raw({"bomFormat": "CycloneDX", "specVersion": "2.0"}),
        _raw({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": "x"}),
        _raw({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": ["x"]}),
    ],
)
def test_parse_rejects_malformed_documents(raw):
    with pytest.raises(SbomValidationError):
        parse_upload(raw)


def test_parse_enforces_size_count_and_depth_limits():
    with pytest.raises(SbomValidationError, match="size"):
        parse_upload(_raw(_bom([])), {"max_bytes": 10})
    with pytest.raises(SbomValidationError, match="too many"):
        parse_upload(_raw(_bom([{"name": "a"}, {"name": "b"}])), {"max_components": 1})
    deep = {"name": "leaf", "version": "1"}
    for _ in range(3):
        deep = {"name": "n", "version": "1", "components": [deep]}
    with pytest.raises(SbomValidationError, match="deeply"):
        parse_upload(_raw(_bom([deep])), {"max_depth": 2})


def test_same_component_from_two_sources_is_one_component():
    a = _bom([{"type": "library", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0", "bom-ref": "x"}])
    b = _bom([{"type": "library", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0", "bom-ref": "y"}])
    result = assemble([("ci/frontend", a), ("ci/backend", b)], project_name="p", project_version="1")
    assert len(result.bom["components"]) == 1
    assert result.bom["components"][0]["properties"] == [
        {"name": "mosa:source", "value": "ci/backend"},
        {"name": "mosa:source", "value": "ci/frontend"},
        {"name": "mosa:occurrences", "value": "2"},
        {"name": "mosa:deduplicated", "value": "true"},
    ]
    assert result.conflicts == []


def test_different_versions_stay_separate():
    a = _bom([{"name": "lib", "version": "1.0", "purl": "pkg:pypi/lib@1.0"}])
    b = _bom([{"name": "lib", "version": "2.0", "purl": "pkg:pypi/lib@2.0"}])
    result = assemble([("a", a), ("b", b)], project_name="p", project_version="1")
    assert sorted(c["version"] for c in result.bom["components"]) == ["1.0", "2.0"]


def test_dependencies_are_remapped_to_assembled_refs():
    a = _bom(
        [
            {"name": "app", "version": "1", "bom-ref": "app-ref"},
            {"name": "dep", "version": "2", "purl": "pkg:npm/dep@2", "bom-ref": "dep-ref"},
        ],
        [{"ref": "app-ref", "dependsOn": ["dep-ref", "missing-ref"]}],
    )
    b = _bom(
        [{"name": "dep", "version": "2", "purl": "pkg:npm/dep@2", "bom-ref": "other-dep"}],
        [{"ref": "other-dep", "dependsOn": []}],
    )
    result = assemble([("a", a), ("b", b)], project_name="p", project_version="1")
    deps = {d["ref"]: d["dependsOn"] for d in result.bom["dependencies"]}
    assert deps["app@1"] == ["pkg:npm/dep@2"]
    assert result.unresolved_refs == 1


def test_conflicting_licence_is_reported_and_first_source_kept():
    a = _bom([{"name": "lib", "version": "1", "purl": "pkg:pypi/lib@1", "licenses": [{"license": {"id": "MIT"}}]}])
    b = _bom([{"name": "lib", "version": "1", "purl": "pkg:pypi/lib@1", "licenses": [{"license": {"id": "Apache-2.0"}}]}])
    result = assemble([("b-source", b), ("a-source", a)], project_name="p", project_version="1")
    assert len(result.conflicts) == 1
    conflict = result.conflicts[0]
    assert conflict.field == "licenses"
    assert set(conflict.sources) == {"a-source", "b-source"}
    assert result.bom["components"][0]["licenses"] == [{"license": {"id": "MIT"}}]


def test_hash_conflict_uses_case_insensitive_content():
    a = _bom([{"name": "lib", "version": "1", "purl": "pkg:pypi/lib@1", "hashes": [{"alg": "SHA-256", "content": "AB"}]}])
    b = _bom([{"name": "lib", "version": "1", "purl": "pkg:pypi/lib@1", "hashes": [{"alg": "sha-256", "content": "ab"}]}])
    result = assemble([("a", a), ("b", b)], project_name="p", project_version="1")
    assert result.conflicts == []


def test_component_without_purl_or_name_is_skipped_and_reported():
    a = _bom([{"version": "1", "bom-ref": "nameless"}, {"name": "ok", "version": "1"}])
    result = assemble([("a", a)], project_name="p", project_version="1")
    assert [c["name"] for c in result.bom["components"]] == ["ok"]
    assert result.skipped == [{"source": "a", "bom-ref": "nameless", "reason": "no purl or name"}]


def test_nested_components_are_flattened():
    a = _bom([{"name": "outer", "version": "1", "components": [{"name": "inner", "version": "2"}]}])
    result = assemble([("a", a)], project_name="p", project_version="1")
    names = [c["name"] for c in result.bom["components"] if not c["bom-ref"].startswith("mosa-root:")]
    assert sorted(names) == ["inner", "outer"]


def test_result_does_not_depend_on_upload_order():
    a = _bom([{"name": "lib", "version": "1", "purl": "pkg:pypi/lib@1", "licenses": [{"license": {"id": "MIT"}}]}])
    b = _bom([{"name": "lib", "version": "1", "purl": "pkg:pypi/lib@1", "licenses": [{"license": {"id": "Apache-2.0"}}]}])
    forward = assemble([("a", a), ("b", b)], project_name="p", project_version="1")
    backward = assemble([("b", b), ("a", a)], project_name="p", project_version="1")
    assert forward.bom == backward.bom
    assert forward.conflicts == backward.conflicts


def test_output_is_cyclonedx_1_6_with_project_metadata():
    result = assemble([], project_name="shop", project_version="2.3")
    assert result.bom["bomFormat"] == "CycloneDX"
    assert result.bom["specVersion"] == "1.6"
    assert result.bom["metadata"]["component"] == {
        "type": "application", "name": "shop", "version": "2.3",
        "bom-ref": "mosa-project:shop@2.3",
    }
    assert result.bom["components"] == []


def test_single_occurrence_is_not_marked_as_deduplicated():
    a = _bom([{"name": "lib", "version": "1", "purl": "pkg:pypi/lib@1"}])
    result = assemble([("a", a)], project_name="p", project_version="1")
    props = {p["name"]: p["value"] for p in result.bom["components"][0]["properties"]}
    assert props == {"mosa:source": "a", "mosa:occurrences": "1"}


def test_duplicate_entries_within_one_source_are_marked_too():
    a = _bom([
        {"name": "lib", "version": "1", "purl": "pkg:pypi/lib@1"},
        {"name": "lib", "version": "1", "purl": "pkg:pypi/lib@1"},
    ])
    result = assemble([("a", a)], project_name="p", project_version="1")
    props = {p["name"]: p["value"] for p in result.bom["components"][0]["properties"]}
    assert props["mosa:occurrences"] == "2"
    assert props["mosa:deduplicated"] == "true"


def test_component_without_purl_merges_into_the_purl_component_of_the_same_name_and_version():
    with_purl = _bom([{"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"}])
    without = _bom([{"name": "Requests", "version": "2.31.0"}])
    result = assemble([("ci/a", with_purl), ("ci/b", without)], project_name="p", project_version="1")
    assert len(result.bom["components"]) == 1
    props = {p["name"]: p["value"] for p in result.bom["components"][0]["properties"]}
    assert props["mosa:deduplicated"] == "true"
    assert _sources(result.bom["components"][0]) == ["ci/a", "ci/b"]


def test_an_upload_key_with_a_comma_stays_one_source():
    a = _bom([{"name": "lib", "version": "1", "purl": "pkg:pypi/lib@1"}])
    result = assemble([("ci/a,b", a), ("ci/c", a)], project_name="p", project_version="1")
    assert _sources(result.bom["components"][0]) == ["ci/a,b", "ci/c"]


def test_ambiguous_name_match_is_not_merged():
    a = _bom([
        {"name": "lib", "version": "1", "purl": "pkg:npm/lib@1"},
        {"name": "lib", "version": "1", "purl": "pkg:pypi/lib@1"},
    ])
    b = _bom([{"name": "lib", "version": "1"}])
    result = assemble([("a", a), ("b", b)], project_name="p", project_version="1")
    # Three real components; source a also gets a created root (two roots).
    real = [c for c in result.bom["components"] if c["bom-ref"] != "mosa-root:a"]
    assert len(real) == 3


def test_qualified_purl_stays_a_distinct_component():
    a = _bom([{"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"}])
    b = _bom([{"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0?extension=tar.gz"}])
    result = assemble([("a", a), ("b", b)], project_name="p", project_version="1")
    assert len(result.bom["components"]) == 2


def _created(result):
    return {r["source"]: r for r in result.roots if r["created"]}


def _roots(result):
    return {root["source"]: root for root in result.roots}


def _deps(result):
    return {entry["ref"]: entry["dependsOn"] for entry in result.bom["dependencies"]}


def test_single_root_is_the_source_root_and_no_root_is_created():
    a = _bom(
        [{"type": "application", "name": "app", "version": "1", "bom-ref": "app"},
         {"type": "library", "name": "dep", "version": "2", "bom-ref": "dep"}],
        [{"ref": "app", "dependsOn": ["dep"]}],
    )
    result = assemble([("a", a)], project_name="p", project_version="1")
    assert _created(result) == {}
    assert result.roots[0]["key"] == "app@1"
    assert result.roots[0]["created"] is False
    assert _deps(result)["mosa-project:p@1"] == ["app@1"]


def _described(result):
    return sorted(
        component["bom-ref"] for component in result.bom["components"]
        if {"name": "mosa:described-software", "value": "true"} in component["properties"]
    )


def test_the_software_an_upload_describes_is_marked():
    # The component an upload names as its own, and the root mosa creates
    # for an upload without a single root. The matcher does not count such a
    # component as a package it could not compare (``matcher.findings.read_bom``).
    named = {
        **_bom([{"type": "library", "name": "dep", "version": "2", "bom-ref": "dep"}]),
        "metadata": {"component": {"type": "application", "name": "app", "version": "1", "bom-ref": "app"}},
    }
    rootless = _bom(
        [{"type": "library", "name": "x", "version": "1", "bom-ref": "x"},
         {"type": "library", "name": "y", "version": "1", "bom-ref": "y"}],
    )
    result = assemble([("a", named), ("pipe", rootless)], project_name="p", project_version="1")
    assert _described(result) == ["app@1", "mosa-root:pipe"]


def test_a_root_found_in_the_dependency_graph_is_a_package_like_any_other():
    # Nothing says that the upload describes this component: it may be the
    # only direct dependency of software the upload does not name.
    graph_root = _bom(
        [{"type": "library", "name": "framework", "version": "1", "bom-ref": "framework"},
         {"type": "library", "name": "dep", "version": "2", "bom-ref": "dep"}],
        [{"ref": "framework", "dependsOn": ["dep"]}],
    )
    result = assemble([("a", graph_root)], project_name="p", project_version="1")
    assert result.roots[0]["key"] == "framework@1"
    assert _described(result) == []


def test_several_roots_create_a_root_that_depends_on_them():
    a = _bom(
        [{"type": "library", "name": "x", "version": "1", "bom-ref": "x"},
         {"type": "library", "name": "y", "version": "1", "bom-ref": "y"}],
    )
    result = assemble([("pipe", a)], project_name="p", project_version="2")
    created = _created(result)["pipe"]
    assert created["key"] == "mosa-root:pipe"
    assert created["children"] == ["x@1", "y@1"]
    assert created["default_children"] == ["x@1", "y@1"]
    assert created["version"] == "2" and created["name"] == unnamed_root_name("pipe")
    assert _deps(result)["mosa-root:pipe"] == ["x@1", "y@1"]
    assert _deps(result)["mosa-project:p@2"] == ["mosa-root:pipe"]


def test_a_cycle_with_no_root_creates_a_root_over_all_components():
    a = _bom(
        [{"type": "library", "name": "x", "version": "1", "bom-ref": "x"},
         {"type": "library", "name": "y", "version": "1", "bom-ref": "y"}],
        [{"ref": "x", "dependsOn": ["y"]}, {"ref": "y", "dependsOn": ["x"]}],
    )
    result = assemble([("cyc", a)], project_name="p", project_version="1")
    assert _created(result)["cyc"]["children"] == ["x@1", "y@1"]


def test_version_root_depends_on_every_source_root():
    single = _bom([{"type": "application", "name": "app", "version": "1", "bom-ref": "app"}])
    many = _bom([{"type": "library", "name": "x", "version": "1", "bom-ref": "x"},
                 {"type": "library", "name": "y", "version": "1", "bom-ref": "y"}])
    result = assemble([("app", single), ("libs", many)], project_name="p", project_version="1")
    assert _deps(result)["mosa-project:p@1"] == ["app@1", "mosa-root:libs"]


def test_override_renames_and_sets_the_children_of_a_created_root():
    a = _bom([{"type": "library", "name": "x", "version": "1", "bom-ref": "x"},
              {"type": "library", "name": "y", "version": "1", "bom-ref": "y"}])
    result = assemble(
        [("pipe", a)], project_name="p", project_version="1",
        root_overrides={"pipe": {"name": "Frontend", "version": "9", "children": ["y@1"]}},
    )
    created = _created(result)["pipe"]
    assert created["name"] == "Frontend" and created["version"] == "9"
    assert created["children"] == ["y@1"] and created["edited"] is True
    assert _deps(result)["mosa-root:pipe"] == ["y@1"]
    root_component = next(c for c in result.bom["components"] if c["bom-ref"] == "mosa-root:pipe")
    assert root_component["name"] == "Frontend"


def test_override_for_an_uploaded_single_root_is_ignored():
    a = _bom([{"type": "application", "name": "app", "version": "1", "bom-ref": "app"}])
    result = assemble(
        [("app", a)], project_name="p", project_version="1",
        root_overrides={"app": {"name": "renamed", "children": []}},
    )
    assert not _created(result)
    assert next(c for c in result.bom["components"] if c["bom-ref"] == "app@1")["name"] == "app"


def test_override_reports_children_that_no_longer_exist():
    a = _bom([{"type": "library", "name": "x", "version": "1", "bom-ref": "x"},
              {"type": "library", "name": "y", "version": "1", "bom-ref": "y"}])
    result = assemble(
        [("pipe", a)], project_name="p", project_version="1",
        root_overrides={"pipe": {"children": ["x@1", "gone@0"]}},
    )
    created = _created(result)["pipe"]
    assert created["children"] == ["x@1"]
    assert created["dropped_children"] == ["gone@0"]


def test_override_child_from_a_later_source_is_kept_in_any_order():
    first = _bom([{"type": "library", "name": "x", "version": "1", "bom-ref": "x"},
                  {"type": "library", "name": "y", "version": "1", "bom-ref": "y"}])
    second = _bom([{"type": "library", "name": "z", "version": "1", "bom-ref": "z"}])
    overrides = {"aaa": {"children": ["z@1"]}}
    forward = assemble([("aaa", first), ("zzz", second)], project_name="p",
                       project_version="1", root_overrides=overrides)
    backward = assemble([("zzz", second), ("aaa", first)], project_name="p",
                        project_version="1", root_overrides=overrides)
    assert forward.bom == backward.bom
    assert _created(forward)["aaa"]["children"] == ["z@1"]


def test_a_source_with_no_components_gets_an_empty_created_root():
    empty = _bom([])
    result = assemble([("nothing", empty)], project_name="p", project_version="1")
    created = _created(result)["nothing"]
    assert created["children"] == [] and created["default_children"] == []
    assert _deps(result)["mosa-project:p@1"] == ["mosa-root:nothing"]


def _with_metadata(components, metadata_component, dependencies=None):
    bom = _bom(components, dependencies)
    bom["metadata"] = {"component": metadata_component}
    return bom


def test_metadata_component_is_the_root_when_the_upload_does_not_list_it():
    # Two top-level components would make a created root; the upload's own
    # component is the root instead, with its name and version.
    a = _with_metadata(
        [{"type": "library", "name": "x", "version": "1", "bom-ref": "x"},
         {"type": "library", "name": "y", "version": "1", "bom-ref": "y"}],
        {"type": "application", "name": "shop", "version": "3.1", "bom-ref": "shop"},
        dependencies=[{"ref": "x", "dependsOn": ["y"]}],
    )
    result = assemble([("pipe", a)], project_name="p", project_version="2")
    assert _created(result) == {}
    root = _roots(result)["pipe"]
    assert (root["name"], root["version"], root["created"]) == ("shop", "3.1", False)
    assert _deps(result)[root["key"]] == ["x@1"]
    assert _deps(result)["mosa-project:p@2"] == [root["key"]]


def test_metadata_component_in_the_upload_beats_a_created_root():
    a = _with_metadata(
        [{"type": "application", "name": "app", "version": "3", "bom-ref": "app"},
         {"type": "library", "name": "lib", "version": "1", "bom-ref": "lib"}],
        {"type": "application", "name": "app", "version": "3", "bom-ref": "app"},
    )
    result = assemble([("pipe", a)], project_name="p", project_version="2")
    assert _created(result) == {}
    assert _roots(result)["pipe"]["key"] == "app@3"


@pytest.mark.parametrize("root_listed", [True, False])
def test_assembly_keeps_components_nested_under_metadata(root_listed):
    root = {"type": "application", "name": "app", "version": "3", "bom-ref": "app"}
    nested = {"type": "library", "name": "lib", "version": "1", "bom-ref": "lib"}
    bom = _with_metadata(
        [root] if root_listed else [], {**root, "components": [nested]},
        [{"ref": "app", "dependsOn": ["lib"]}],
    )
    result = assemble([("pipe", bom)], project_name="p", project_version="2")
    assert "lib@1" in {item["bom-ref"] for item in result.bom["components"]}
    assert _deps(result)["app@3"] == ["lib@1"]
    assert result.unresolved_refs == 0


def test_nested_metadata_inventory_counts_toward_the_upload_limit():
    nested = {"type": "library", "name": "nested"}
    root = {"type": "application", "name": "app", "components": [nested]}
    bom = _with_metadata([], root)
    with pytest.raises(SbomValidationError, match="too many components"):
        parse_upload(json.dumps(bom).encode(), {"max_components": 1})


def test_without_metadata_the_created_root_is_not_named_after_the_source():
    a = _bom([{"type": "library", "name": "x", "version": "1", "bom-ref": "x"},
              {"type": "library", "name": "y", "version": "1", "bom-ref": "y"}])
    result = assemble([("ci/frontend.json", a)], project_name="p", project_version="2")
    created = _created(result)["ci/frontend.json"]
    assert created["name"] == unnamed_root_name("ci/frontend.json")
    assert "frontend" not in created["name"]


def test_metadata_component_without_a_name_falls_back_to_a_created_root():
    a = _with_metadata(
        [{"type": "library", "name": "x", "version": "1", "bom-ref": "x"},
         {"type": "library", "name": "y", "version": "1", "bom-ref": "y"}],
        {"type": "application", "version": "3"},
    )
    result = assemble([("pipe", a)], project_name="p", project_version="2")
    assert _created(result)["pipe"]["name"] == unnamed_root_name("pipe")


# -- schema validation in linear time ----------------------------------------------

def _document(components, **extra):
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components, **extra}).encode()


def test_the_schema_check_uses_the_linear_uniqueness_rule():
    """The library's rule compares every pair of items: 8,000 components took 36 seconds.
    If a library upgrade drops the replacement, this fails before a large upload stalls the backend."""
    from mosa import sbom_assembly

    for spec in sbom_assembly.SUPPORTED_SPEC_VERSIONS:
        validator = sbom_assembly._schema_validator(spec)
        assert validator.VALIDATORS["uniqueItems"] is sbom_assembly._unique_items


def test_equal_items_are_refused_whatever_their_key_order():
    first = {"type": "library", "name": "lib", "version": "1.0"}
    reordered = {"version": "1.0", "name": "lib", "type": "library"}
    with pytest.raises(SbomValidationError, match="non-unique"):
        parse_upload(_document([first, reordered]))
    parse_upload(_document([first, {**first, "version": "1.1"}]))


@pytest.mark.parametrize("document", [
    _document([{"type": "library", "name": "lib", "version": "1.0"}]),
    _document([{"type": "library", "name": "lib", "version": 1}]),
    _document([{"type": "library", "version": "1.0"}]),
    _document([{"type": "library", "name": "a"}, {"type": "library", "name": "a"}]),
    _document([{"type": "library", "name": "a", "hashes": [{"alg": "SHA-256", "content": "a" * 64}] * 2}]),
    _document([{"type": "library", "name": "a"}], dependencies=[{"ref": "x", "dependsOn": ["y", "y"]}]),
    _document([{"type": "library", "name": "a"}], dependencies=[{"ref": "x"}, {"ref": "x"}]),
    _document([{"type": "library", "name": "a", "unknown-field": True}]),
])
def test_the_linear_check_agrees_with_the_library(document):
    """Same verdict as the CycloneDX library's own validator for valid, invalid and duplicate input."""
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    from mosa import sbom_assembly

    official = JsonStrictValidator(SchemaVersion.V1_6).validate_str(document.decode())
    ours = sbom_assembly._schema_error(json.loads(document), "1.6")
    assert (official is None) == (ours is None)


def test_urls_are_checked_quickly():
    """The library's grammar parser took about 20 ms per URL: this document took a minute."""
    components = [
        {"type": "library", "name": f"lib-{number}", "version": "1", "externalReferences": [
            {"type": "vcs", "url": f"https://github.com/example/repository-{number}/tree/main/{part}"}
            for part in range(5)
        ]}
        for number in range(500)
    ]
    started = time.perf_counter()
    parse_upload(_raw(_bom(components)))
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("url", [
    "https://example.org/a?b=c#d", "mailto:team@example.org", "urn:cdx:3e671687/1#ref", "../docs/a.html", "",
    "https://user@[2001:db8::1]:8443/", "https://example.org/%C3%BC/ü", "#part", "//host/path", "git+ssh://host/x",
])
def test_urls_and_relative_references_are_accepted(url):
    component = {"type": "library", "name": "a", "externalReferences": [{"type": "vcs", "url": url}]}
    parse_upload(_raw(_bom([component])))


@pytest.mark.parametrize("url", ["not a link", "https://a/<b>", "https://a/%zz", "1a:b", "a#b#c", "https://a/[b]", "a\nb"])
def test_a_text_that_is_no_url_is_refused(url):
    component = {"type": "library", "name": "a", "externalReferences": [{"type": "vcs", "url": url}]}
    with pytest.raises(SbomValidationError):
        parse_upload(_raw(_bom([component])))


@pytest.mark.parametrize("value", ['"\\ud800"', "1" * 5000])
def test_values_that_cannot_be_stored_are_refused(value):
    raw = '{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [], "serialNumber": ' + value + "}"
    with pytest.raises(SbomValidationError, match="not UTF-8 JSON"):
        parse_upload(raw.encode())


def test_scoped_npm_packages_written_with_a_plain_at_sign_stay_apart():
    packages = [
        {"type": "library", "name": name, "version": "17.0.0", "purl": f"pkg:npm/@angular/{name}@17.0.0"}
        for name in ("core", "common")
    ]
    assembly = assemble([("ci", _bom(packages))], project_name="shop", project_version="1")
    assert {"core", "common"} <= {component["name"] for component in assembly.bom["components"]}
