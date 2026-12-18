"""A project is named by its full name, `<namespace>:<name>` with
Dependency-Track as the default namespace (ADR 0026), and the project list
is filtered by one rule for every backend (ADR 0024)."""

import json
import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mosa import main
from mosa.direct_project_routes import create_direct_project_router
from mosa.matcher.mirror import MirrorStore
from mosa.ports import project_name_matches
from mosa.project_backends import (
    DirectProjectBackend,
    ManagedBackends,
    direct_project_uuid,
    find_name_clashes,
    name_clash,
    project_list,
    with_direct_versions,
)
from mosa.project_names import (
    canonical_project_name,
    full_name,
    parse_project_ref,
    project_label,
    project_text,
    project_type_of,
)
from mosa.sbom_upload_services import SbomUploadStore
from mosa.team_mapping import (
    get_team_mapping_tags,
    project_fallback_match,
    team_mapping_key_errors,
)

BOM = json.dumps({
    "bomFormat": "CycloneDX", "specVersion": "1.6",
    "components": [{"type": "library", "name": "lib", "version": "1", "purl": "pkg:pypi/lib@1"}],
}).encode()
NAMESPACES = ("dt", "direct")


def _remote(name, version="1", uuid=None):
    return {"uuid": uuid or f"remote-{name}-{version}", "name": name, "version": version}


class _Client:
    """A Dependency-Track client that is never asked in these tests."""


@pytest.fixture
def store(tmp_path):
    return SbomUploadStore(path=str(tmp_path / "mosa.sqlite"))


@pytest.fixture
def backends(store, tmp_path):
    return ManagedBackends(_Client(), DirectProjectBackend(store, MirrorStore(str(tmp_path / "index.sqlite3"))))


def _direct(store, name, version="1"):
    if name not in store.list_direct_projects():
        store.create_direct_project(name, created_by="admin")
    store.accept(name, version, "ci/app", BOM, uploader="ci", token_id="t")


# -- full names ------------------------------------------------------------------


def test_the_full_name_leaves_out_the_default_namespace():
    assert full_name("dt", "Shop API") == "Shop API"
    assert full_name("direct", "Shop API") == "direct:Shop API"
    # A local name may hold a colon itself.
    assert full_name("direct", "acme:shop") == "direct:acme:shop"


def test_a_reference_is_parsed_into_namespace_and_local_name():
    assert parse_project_ref("Shop API", NAMESPACES) == ("dt", "Shop API")
    assert parse_project_ref("direct:Shop API", NAMESPACES) == ("direct", "Shop API")
    assert parse_project_ref("dt:Shop API", NAMESPACES) == ("dt", "Shop API")
    # Only the first colon separates: the rest belongs to the local name.
    assert parse_project_ref("direct:acme:shop", NAMESPACES) == ("direct", "acme:shop")


def test_an_unknown_prefix_is_part_of_a_dependency_track_name():
    # Dependency-Track names may contain colons.
    assert parse_project_ref("acme:shop", NAMESPACES) == ("dt", "acme:shop")
    assert parse_project_ref("cy:shop", NAMESPACES) == ("dt", "cy:shop")
    assert parse_project_ref("cy:shop", (*NAMESPACES, "cy")) == ("cy", "shop")
    # The namespace is spelled exactly: another case is no namespace.
    assert parse_project_ref("Direct:shop", NAMESPACES) == ("dt", "Direct:shop")
    assert parse_project_ref(":shop", NAMESPACES) == ("dt", ":shop")


@pytest.mark.parametrize("reference", ["Shop API", "direct:Shop API", "acme:shop", "direct:acme:shop"])
def test_a_full_name_parses_back_to_itself(reference):
    assert full_name(*parse_project_ref(reference, NAMESPACES)) == reference


def test_the_dt_prefix_is_another_spelling_of_the_plain_name():
    assert canonical_project_name("dt:Shop API") == "Shop API"
    assert canonical_project_name("Shop API") == "Shop API"
    assert canonical_project_name("direct:Shop API") == "direct:Shop API"
    assert canonical_project_name("acme:shop") == "acme:shop"
    assert canonical_project_name("") == ""
    # A Dependency-Track project whose own name begins with "dt:" is written
    # with the prefix twice.
    assert canonical_project_name("dt:dt:legacy") == "dt:legacy"


# -- the listing rule ----------------------------------------------------------


# -- ID, label and type (ADR 0027) -------------------------------------------


def test_the_label_of_an_id_is_the_name_without_the_namespace():
    assert project_label("Shop API") == "Shop API"
    assert project_label("direct:Shop API") == "Shop API"
    # A Dependency-Track name keeps its colons, and "dt:" is no part of an ID:
    # a project that Dependency-Track itself calls "dt:legacy" is labelled so.
    assert project_label("acme:shop") == "acme:shop"
    assert project_label("dt:legacy") == "dt:legacy"
    assert project_label("direct:a:b") == "a:b"


def test_a_sentence_names_a_project_by_its_label_and_the_type_of_a_direct_one():
    assert project_text("Shop API") == "Shop API"
    assert project_text("direct:Shop API") == "Shop API (direct)"


def test_the_type_of_an_id_says_who_holds_the_project():
    assert project_type_of("Shop API") == "managed"
    assert project_type_of("acme:shop") == "managed"
    assert project_type_of("direct:Shop API") == "direct"


def test_the_listing_rule_is_a_case_insensitive_substring():
    assert project_name_matches("shop", "Shop-API")
    assert project_name_matches("API", "shop-api")
    assert project_name_matches("", "anything")
    assert project_name_matches(None, "anything")
    assert not project_name_matches("shops", "shop-api")


def test_the_listing_rule_reads_the_full_name():
    assert project_name_matches("shop", "direct:Shop API")
    assert project_name_matches("direct:shop", "direct:Shop API")
    # The namespace is part of the name a list shows, so it can be searched.
    assert project_name_matches("direct", "direct:Shop API")
    # A filter is a text, not a reference: "dt:" is not taken off.
    assert not project_name_matches("dt:shop", "Shop API")


# -- name clashes ----------------------------------------------------------------


def test_the_same_local_name_in_two_namespaces_is_no_clash():
    names = {"dependency-track": ["Shop", "Legacy"], "direct": [full_name("direct", "Shop"), "direct:billing"]}
    assert find_name_clashes(names) == []


def test_a_dependency_track_name_that_reads_as_a_direct_full_name_is_a_clash():
    [clash] = find_name_clashes({
        "dependency-track": ["Direct:Shop", "Legacy"],
        "direct": ["direct:shop", "direct:billing"],
    })
    assert clash.name == "Direct:Shop"
    assert clash.describe() == "dependency-track holds 'Direct:Shop'; direct holds 'direct:shop'"
    # Two spellings in one backend are no clash between backends.
    assert find_name_clashes({"dependency-track": ["shop", "Shop"]}) == []


async def test_the_router_finds_a_clash_from_the_stored_list_and_its_live_backends(store, backends):
    store.create_direct_project("shop", created_by="admin")  # no version yet: the name is still held
    clash = await name_clash(backends, "direct:shop", [_remote("DIRECT:Shop")])
    assert clash is not None
    assert clash.describe() == "dependency-track holds 'DIRECT:Shop'; direct holds 'direct:shop'"
    # The same local name in Dependency-Track is another project.
    assert await name_clash(backends, "direct:shop", [_remote("shop")]) is None
    assert await name_clash(backends, "shop", [_remote("shop")]) is None
    # Without the router only Dependency-Track is known, and nothing can clash.
    assert await name_clash(_Client(), "direct:shop", [_remote("direct:shop")]) is None


# -- merged lists ----------------------------------------------------------------


async def test_the_same_local_name_in_two_backends_is_two_projects(store, backends, caplog):
    _direct(store, "Shop API")
    stored = [_remote("Shop API"), _remote("legacy")]
    with caplog.at_level(logging.WARNING, logger="mosa.project_backends"):
        merged = await with_direct_versions(backends, "", stored)
    assert [entry["name"] for entry in merged] == ["Shop API", "legacy", "direct:Shop API"]
    assert all("mosaNameConflict" not in entry for entry in merged)
    assert caplog.records == []
    # Each full name finds its own versions.
    by_name = {entry["name"]: entry["uuid"] for entry in merged}
    assert by_name["Shop API"] == "remote-Shop API-1"
    assert by_name["direct:Shop API"] == direct_project_uuid("Shop API", "1")
    # The stored entries are not changed.
    assert merged[0] is stored[0]
    # A client that is not the router has no other backends.
    assert await with_direct_versions(_Client(), "", stored) is stored


async def test_merged_versions_of_a_clashing_name_are_marked_and_logged(store, backends, caplog):
    _direct(store, "shop")
    _direct(store, "billing")
    # Dependency-Track holds a project whose own name is the direct project's full name.
    stored = [_remote("direct:Shop"), _remote("shop"), _remote("legacy")]
    with caplog.at_level(logging.WARNING, logger="mosa.project_backends"):
        merged = await with_direct_versions(backends, "", stored)
    marks = {(entry["name"], entry["uuid"]): entry.get("mosaNameConflict", False) for entry in merged}
    assert marks == {
        ("direct:Shop", "remote-direct:Shop-1"): True,
        ("direct:shop", direct_project_uuid("shop", "1")): True,
        ("shop", "remote-shop-1"): False,
        ("legacy", "remote-legacy-1"): False,
        ("direct:billing", direct_project_uuid("billing", "1")): False,
    }
    warnings = [record.getMessage() for record in caplog.records]
    assert warnings == [
        "The project name 'direct:Shop' means more than one backend: "
        "dependency-track holds 'direct:Shop'; direct holds 'direct:shop'"
    ]
    # The stored entries are not changed.
    assert stored == [_remote("direct:Shop"), _remote("shop"), _remote("legacy")]


async def test_the_project_list_says_backend_namespace_and_capabilities_for_every_entry(store, backends):
    _direct(store, "shop")
    stored = [_remote("legacy")]
    listed = await project_list(backends, "", stored)
    assert [
        (entry["name"], entry["mosaSource"], entry["mosaNamespace"], entry["mosaLocalName"]) for entry in listed
    ] == [
        ("legacy", "dependency-track", "dt", "legacy"), ("direct:shop", "direct", "direct", "shop"),
    ]
    assert listed[0]["mosaCapabilities"] == {
        "sync": True, "archive": True, "assessments": True, "sbomUpload": False, "checkReport": False,
    }
    assert listed[1]["mosaCapabilities"] == {
        "sync": True, "archive": True, "assessments": True, "sbomUpload": True, "checkReport": True,
    }
    # The other system that holds the project, for the texts of the views;
    # none for a project mosa holds itself.
    assert [entry["mosaExternalSystem"] for entry in listed] == ["Dependency-Track", None]
    assert stored == [_remote("legacy")]


async def test_a_filter_reads_the_full_name_of_every_backend(store, backends):
    _direct(store, "Shop API")
    _direct(store, "billing")
    stored = [_remote("webshop")]

    async def listed(text):
        remote = [entry for entry in stored if project_name_matches(text, entry["name"])]
        return [entry["name"] for entry in await project_list(backends, text, remote)]

    assert await listed("shop") == ["webshop", "direct:Shop API"]
    assert await listed("direct:") == ["direct:Shop API", "direct:billing"]
    assert await listed("DIRECT:SHOP") == ["direct:Shop API"]
    assert await listed("dt:webshop") == []


# -- routes ----------------------------------------------------------------------


@pytest.fixture
def uploads(tmp_path):
    """The application's upload store on a database of this test, and a
    signed-in user for its routes."""
    main.app.dependency_overrides[main.get_current_user] = lambda: "rita"
    main.sbom_upload_store.reset(path=str(tmp_path / "uploads.sqlite"))
    yield main.sbom_upload_store
    main.sbom_upload_store.reset(path=None)


def test_the_project_search_finds_a_direct_project_by_a_part_of_its_name(client, mock_dt_client, uploads):
    _direct(uploads, "Shop-API", "2.0")
    mock_dt_client.get_projects.return_value = [_remote("webshop")]

    listed = client.get("/api/projects?name=shop").json()

    assert [(entry["name"], entry["mosaSource"]) for entry in listed] == [
        ("webshop", "dependency-track"), ("direct:Shop-API", "direct"),
    ]
    assert [(entry["mosaNamespace"], entry["mosaLocalName"]) for entry in listed] == [
        ("dt", "webshop"), ("direct", "Shop-API"),
    ]
    assert listed[0]["mosaCapabilities"]["sbomUpload"] is False
    assert listed[1]["mosaCapabilities"]["sbomUpload"] is True
    assert all("mosaNameConflict" not in entry for entry in listed)


def test_the_project_list_holds_the_same_local_name_of_two_backends(client, mock_dt_client, uploads):
    _direct(uploads, "Shop API")
    mock_dt_client.get_projects.return_value = [_remote("Shop API"), _remote("legacy")]

    listed = client.get("/api/projects").json()

    assert [(entry["name"], entry["mosaNamespace"], entry["mosaLocalName"]) for entry in listed] == [
        ("Shop API", "dt", "Shop API"), ("legacy", "dt", "legacy"), ("direct:Shop API", "direct", "Shop API"),
    ]
    assert all("mosaNameConflict" not in entry for entry in listed)
    # Two projects of one label: their IDs differ, and the type tells them
    # apart where they are shown (ADR 0027).
    assert [
        (entry["mosaProjectId"], entry["mosaProjectLabel"], entry["mosaProjectType"]) for entry in listed
    ] == [
        ("Shop API", "Shop API", "managed"), ("legacy", "legacy", "managed"), ("direct:Shop API", "Shop API", "direct"),
    ]
    assert all(entry["mosaProjectId"] == entry["name"] for entry in listed)


def test_the_project_list_marks_a_full_name_two_backends_hold(client, mock_dt_client, uploads):
    _direct(uploads, "shop")
    mock_dt_client.get_projects.return_value = [_remote("Direct:Shop"), _remote("shop"), _remote("legacy")]

    listed = client.get("/api/projects").json()

    assert {entry["name"]: entry.get("mosaNameConflict", False) for entry in listed} == {
        "Direct:Shop": True, "shop": False, "legacy": False, "direct:shop": True,
    }


def test_cyclonedx_by_name_refuses_an_ambiguous_full_name(client, mock_dt_client, uploads):
    _direct(uploads, "shop")
    mock_dt_client.get_projects.return_value = [_remote("Direct:Shop")]
    assert client.get("/api/projects").status_code == 200  # the project list is stored now

    response = client.get("/api/cyclonedx", params={"name": "direct:shop", "version": "1", "variant": "inventory"})

    assert response.status_code == 409
    detail = response.json()["detail"]
    assert "ambiguous" in detail
    assert "dependency-track holds 'Direct:Shop'" in detail and "direct holds 'direct:shop'" in detail


def test_cyclonedx_by_name_serves_each_namespace_its_own_project(client, mock_dt_client, uploads):
    _direct(uploads, "shop")
    mock_dt_client.get_projects.return_value = [_remote("shop", uuid="remote-shop")]
    mock_dt_client.get_bom.return_value = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "components": [{"type": "library", "name": "remote-lib", "version": "2"}],
    }
    assert client.get("/api/projects").status_code == 200

    def components(name):
        response = client.get("/api/cyclonedx", params={"name": name, "version": "1", "variant": "inventory"})
        assert response.status_code == 200, response.text
        return [component["name"] for component in response.json()["components"]]

    assert components("direct:shop") == ["lib"]
    assert components("shop") == ["remote-lib"]
    # "dt:" names the Dependency-Track project as well.
    assert components("dt:shop") == ["remote-lib"]
    # A download is named after the label, for every backend alike.
    def file_name(name):
        download = client.get(
            "/api/cyclonedx", params={"name": name, "version": "1", "variant": "inventory", "download": "true"}
        )
        return download.headers["content-disposition"]

    # Each file is named after the project's label (ADR 0027).
    assert file_name("direct:shop") == 'attachment; filename="shop-1.inventory.cdx.json"'
    assert file_name("shop") == 'attachment; filename="shop-1.inventory.cdx.json"'


def test_cyclonedx_by_name_knows_no_direct_project_under_its_local_name(client, mock_dt_client, uploads):
    _direct(uploads, "shop")
    mock_dt_client.get_projects.return_value = [_remote("legacy")]
    assert client.get("/api/projects").status_code == 200

    response = client.get("/api/cyclonedx", params={"name": "shop", "version": "1", "variant": "inventory"})

    assert response.status_code == 404


def _creation_client(store, remote_names):
    async def remote_project_names():
        return set(remote_names)

    app = FastAPI()
    app.include_router(create_direct_project_router(
        store=store,
        get_session_user=lambda: "admin",
        get_current_user=lambda: "admin",
        authenticate_token=None,
        is_sysadmin=lambda user: True,
        remote_project_names=remote_project_names,
        can_manage=lambda user: True,
        is_automation_user=lambda user: False,
        max_bytes=1024,
    ))
    return TestClient(app)


def test_a_direct_project_takes_a_name_dependency_track_holds(store):
    client = _creation_client(store, {"Shop", "legacy"})
    assert client.post("/direct/projects", json={"name": "Shop"}).status_code == 201
    assert client.post("/direct/projects", json={"name": "legacy"}).status_code == 201
    assert store.list_direct_projects() == ["Shop", "legacy"]


def test_a_direct_project_is_refused_when_dependency_track_holds_its_full_name(store):
    client = _creation_client(store, {"Direct:Shop"})
    refused = client.post("/direct/projects", json={"name": " shop "})
    assert refused.status_code == 409
    assert "Dependency-Track holds a project named Direct:Shop" in refused.json()["detail"]
    assert store.list_direct_projects() == []
    assert client.post("/direct/projects", json={"name": "billing"}).status_code == 201


def test_a_direct_project_cannot_differ_from_another_only_in_case(store):
    client = _creation_client(store, set())
    assert client.post("/direct/projects", json={"name": "shop"}).status_code == 201
    refused = client.post("/direct/projects", json={"name": "SHOP"})
    assert refused.status_code == 409
    assert refused.json()["detail"] == "shop already exists as a direct project"
    assert store.list_direct_projects() == ["shop"]


# -- the team mapping --------------------------------------------------------------


def test_the_team_mapping_names_a_direct_project_by_its_full_name():
    mapping = {
        "project::Shop API": "Remote Team",
        "project::direct:Shop API": "Direct Team",
        "project:direct:Shop API::lib": "Library Team",
    }
    assert team_mapping_key_errors(mapping) == []
    assert project_fallback_match(mapping, "Shop API").tags == ("Remote Team",)
    assert project_fallback_match(mapping, "direct:Shop API").tags == ("Direct Team",)
    assert get_team_mapping_tags(mapping, "lib", project="direct:Shop API") == ("Library Team",)
    assert get_team_mapping_tags(mapping, "lib", project="Shop API") == ()
    # A mapping key is compared as written: "dt:" is not taken off here.
    assert project_fallback_match({"project::dt:Shop API": "Remote Team"}, "Shop API") is None
