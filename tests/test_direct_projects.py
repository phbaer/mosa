import hashlib
import json
import shutil
import sqlite3
from dataclasses import dataclass

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from mosa.direct_project_routes import create_direct_project_router
from mosa.sbom_assembly import unnamed_root_name
from mosa.sbom_upload_services import SbomUploadError, SbomUploadStore


@pytest.fixture
def store(tmp_path):
    return SbomUploadStore(path=str(tmp_path / "mosa.sqlite"))


def test_the_store_refuses_a_name_that_differs_only_in_case(store):
    store.create_direct_project("Straße", created_by="admin")
    for name in ("Straße", "strasse", "STRASSE"):
        with pytest.raises(SbomUploadError) as refused:
            store.create_direct_project(name, created_by="admin")
        assert refused.value.status == 409 and "Straße already exists" in str(refused.value)
    assert store.list_direct_projects() == ["Straße"]


def test_an_upload_row_needs_its_project(store):
    """The store checks the project itself; the database refuses the row as well."""
    with pytest.raises(sqlite3.IntegrityError), store._transaction() as connection:
        connection.execute(
            "INSERT INTO sbom_uploads (upload_id, project, version, source, root_key, digest, size_bytes, "
            "uploaded_at, uploader, token_id, document) VALUES ('u', 'no such project', '1', 's', 's', 'd', 1, "
            "'2026-01-01T00:00:00+00:00', 'ci', 't', x'7b7d')"
        )


def _raw(components, **extra):
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components, **extra}
    return json.dumps(bom).encode("utf-8")


LIB = {"type": "library", "name": "lib", "version": "1.0", "purl": "pkg:pypi/lib@1.0"}


def _rooted(name, components):
    """An SBOM whose root object is ``name`` (its metadata component), so its
    upload key is ``name@1``."""
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components,
           "metadata": {"component": {"type": "application", "name": name, "version": "1"}}}
    return json.dumps(bom).encode("utf-8")


def _names(components, *, skip=()):
    return sorted(c["name"] for c in components if c["name"] not in skip)


def test_direct_project_names_are_unique_and_path_safe(store):
    store.create_direct_project("shop", created_by="admin")
    with pytest.raises(SbomUploadError) as duplicate:
        store.create_direct_project("shop", created_by="admin")
    assert duplicate.value.status == 409
    with pytest.raises(SbomUploadError):
        store.create_direct_project("a/b", created_by="admin")
    assert store.list_direct_projects() == ["shop"]


def test_upload_to_a_remote_project_is_refused(store):
    with pytest.raises(SbomUploadError) as refused:
        store.accept("remote-only", "1", "ci/app", _raw([LIB]), uploader="ci", token_id="t")
    assert refused.value.status == 404


def test_upload_is_stored_with_digest_and_metadata(store):
    store.create_direct_project("shop", created_by="admin")
    raw = _raw([LIB])
    meta = store.accept("shop", "2.3", "ci/app", raw, uploader="ci", token_id="t1")
    assert meta["components"] == 1
    assert meta["digest"].startswith("sha256:") and len(meta["digest"]) == len("sha256:") + 64
    assert meta["size_bytes"] == len(raw)


@pytest.mark.parametrize("source", ["", "../x", "a b", "-lead", "x" * 101])
def test_invalid_source_keys_are_refused(store, source):
    store.create_direct_project("shop", created_by="admin")
    with pytest.raises(SbomUploadError) as refused:
        store.accept("shop", "1", source, _raw([LIB]), uploader="ci", token_id="t")
    assert refused.value.status == 400


def test_invalid_document_is_refused_with_400_and_oversize_with_413(store):
    store.create_direct_project("shop", created_by="admin")
    with pytest.raises(SbomUploadError) as bad:
        store.accept("shop", "1", "ci/app", b"{}", uploader="ci", token_id="t")
    assert bad.value.status == 400
    with pytest.raises(SbomUploadError) as big:
        store.accept("shop", "1", "ci/app", _raw([LIB]), uploader="ci", token_id="t", limits={"max_bytes": 5})
    assert big.value.status == 413


def test_latest_upload_of_a_root_replaces_the_earlier_one(store):
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/app", _rooted("app", [LIB]), uploader="ci", token_id="t")
    newer = {"type": "library", "name": "other", "version": "2", "purl": "pkg:pypi/other@2"}
    store.accept("shop", "1", "ci/app", _rooted("app", [newer]), uploader="ci", token_id="t")
    result = store.assembled("shop", "1")
    assert result["sources"] == 1
    assert _names(result["bom"]["components"], skip={"app"}) == ["other"]


def test_an_upload_under_the_same_label_with_another_root_is_kept_beside_it(store):
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/app", _rooted("app", [LIB]), uploader="ci", token_id="t")
    store.accept("shop", "1", "ci/app", _rooted("worker", [LIB]), uploader="ci", token_id="t")
    result = store.assembled("shop", "1")
    assert result["sources"] == 2
    assert sorted(entry["key"] for entry in store.list_sources("shop", "1")) == ["app@1", "worker@1"]


def test_the_source_label_is_only_a_hint_for_the_key(store):
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/app", _rooted("app", [LIB]), uploader="ci", token_id="t")
    store.accept("shop", "1", "ci/renamed", _rooted("app", [LIB]), uploader="ci", token_id="t")
    entries = store.list_sources("shop", "1")
    assert [(e["key"], e["source"]) for e in entries] == [("app@1", "ci/renamed")]


def test_rows_from_before_root_keys_keep_their_source_as_key(store, tmp_path, monkeypatch):
    import mosa.sbom_upload_services as services

    before = tmp_path / "before-root-keys"
    before.mkdir()
    for migration in sorted(services.get_migrations_path().glob("*.sql")):
        if migration.name < "0004":
            shutil.copy(migration, before)
    monkeypatch.setattr(services, "get_migrations_path", lambda: before)
    store.create_direct_project("shop", created_by="admin")
    raw = _raw([LIB])
    with store._connect() as connection:
        connection.execute(
            """INSERT INTO sbom_uploads (upload_id, project, version, source, digest, size_bytes,
               uploaded_at, uploader, token_id, document, components)
               VALUES ('old', 'shop', '1', 'ci/app', 'abc', ?, '2026-01-01T00:00:00Z', 'ci', 't', ?, 1)""",
            (len(raw), sqlite3.Binary(raw)),
        )
    monkeypatch.undo()
    store.reset(store.path)  # the next connection applies migration 4 to the old rows
    entries = store.list_sources("shop", "1")
    assert [(e["key"], e["source"]) for e in entries] == [("ci/app", "ci/app")]
    identity = services.direct_project_uuid("shop", "1")
    assert store.version_by_uuid(identity)["version"] == "1"
    store.reset(store.path)
    assert store.version_by_uuid(identity)["sources"] == 1


def test_an_sbom_without_a_root_is_keyed_by_its_content(store):
    store.create_direct_project("shop", created_by="admin")
    first = store.accept("shop", "1", "ci/app", _raw([LIB]), uploader="ci", token_id="t")
    other = {"type": "library", "name": "other", "version": "2", "purl": "pkg:pypi/other@2"}
    second = store.accept("shop", "1", "ci/app", _raw([other]), uploader="ci", token_id="t")
    assert first["key"] == f"sha256:{first['digest'].split(':')[1]}"
    assert first["key"] != second["key"]
    assert store.assembled("shop", "1")["sources"] == 2


def test_sources_combine_and_identical_components_deduplicate(store):
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/frontend", _rooted("frontend", [LIB]), uploader="ci", token_id="t")
    store.accept("shop", "1", "ci/backend", _rooted("backend", [LIB]), uploader="ci", token_id="t")
    result = store.assembled("shop", "1")
    assert result["sources"] == 2
    assert _names(result["bom"]["components"], skip={"frontend", "backend"}) == ["lib"]
    assert result["conflicts"] == []


def test_conflicting_licences_are_reported(store):
    store.create_direct_project("shop", created_by="admin")
    mit = dict(LIB, licenses=[{"license": {"id": "MIT"}}])
    apache = dict(LIB, licenses=[{"license": {"id": "Apache-2.0"}}])
    store.accept("shop", "1", "ci/frontend", _raw([mit]), uploader="ci", token_id="t")
    store.accept("shop", "1", "ci/backend", _raw([apache]), uploader="ci", token_id="t")
    result = store.assembled("shop", "1")
    assert [c["field"] for c in result["conflicts"]] == ["licenses"]


def test_a_version_with_no_uploads_is_empty_not_clean(store):
    store.create_direct_project("shop", created_by="admin")
    result = store.assembled("shop", "9")
    assert result["sources"] == 0
    assert result["bom"]["components"] == []


def test_a_version_accepts_any_number_of_sources(store):
    store.create_direct_project("shop", created_by="admin")
    for n in range(250):
        component = {"type": "library", "name": f"lib{n}", "version": "1", "purl": f"pkg:pypi/lib{n}@1"}
        store.accept("shop", "1", f"pipe/{n}", _raw([component]), uploader="ci", token_id="t")
    assert len(store.list_sources("shop", "1")) == 250
    assert store.assembled("shop", "1")["sources"] == 250


@dataclass
class _Token:
    username: str
    token_id: str
    projects: tuple[str, ...]

    def sbom_roots(self, project):
        if project not in self.projects:
            return frozenset()
        return frozenset({
            "app@1", "pkg:pypi/app@1",
            f"sha256:{hashlib.sha256(_raw([LIB])).hexdigest()}",
            f"sha256:{hashlib.sha256(TWO_ROOTS).hexdigest()}",
        })

    def sbom_root_identities(self, project):
        return frozenset()


async def _no_remote():
    return set()


def _client(store, *, tokens, sysadmins=(), max_bytes=1024 * 1024, remote=_no_remote,
            session="admin", managers=None, automation_users=("ci",), **callbacks):
    """``ci`` owns the upload tokens of these tests. An upload token only works
    while its owner is an automation user, so ``ci`` is one unless a test says otherwise.
    ``callbacks`` are the router's ``version_changed`` and ``version_removed``."""
    allowed = set(managers if managers is not None else sysadmins)

    async def authenticate(plain):
        if plain not in tokens:
            raise HTTPException(status_code=401, detail="Invalid")
        return tokens[plain]

    def session_user():
        return session

    def current_user():
        return "reader"

    app = FastAPI()
    app.include_router(
        create_direct_project_router(
            store=store,
            get_session_user=session_user,
            get_current_user=current_user,
            authenticate_token=authenticate,
            is_sysadmin=lambda user: user in sysadmins,
            remote_project_names=remote,
            can_manage=lambda user: user in allowed,
            is_automation_user=lambda user: user in automation_users,
            max_bytes=max_bytes,
            **callbacks,
        )
    )
    return TestClient(app)


def test_upload_round_trip_with_a_project_scoped_token(store):
    client = _client(store, tokens={"ci-secret": _Token("ci", "t1", ("shop",))}, sysadmins={"admin"})
    assert client.post("/direct/projects", json={"name": "shop"}).status_code == 201
    response = client.post(
        "/direct/projects/shop/versions/1/sboms?source=ci/app",
        content=_raw([LIB]),
        headers={"Authorization": "Bearer ci-secret", "Content-Type": "application/json"},
    )
    assert response.status_code == 201, response.text
    assembled = client.get("/direct/projects/shop/versions/1/sbom").json()
    assert assembled["sources"] == 1
    assert assembled["bom"]["components"][0]["name"] == "lib"


def test_upload_without_a_token_is_401(store):
    client = _client(store, tokens={})
    store.create_direct_project("shop", created_by="admin")
    response = client.post("/direct/projects/shop/versions/1/sboms?source=ci/app", content=_raw([LIB]))
    assert response.status_code == 401


def test_upload_token_for_another_project_is_403(store):
    client = _client(store, tokens={"ci-secret": _Token("ci", "t1", ("other",))})
    store.create_direct_project("shop", created_by="admin")
    response = client.post(
        "/direct/projects/shop/versions/1/sboms?source=ci/app",
        content=_raw([LIB]),
        headers={"Authorization": "Bearer ci-secret"},
    )
    assert response.status_code == 403


@pytest.mark.parametrize("managers", [set(), {"ci"}])
def test_upload_token_of_an_owner_who_is_not_an_automation_user_is_403(store, managers):
    """Upload tokens belong to automation users. A person's token is refused,
    also when that person may upload by hand."""
    client = _client(store, tokens={"ci-secret": _Token("ci", "t1", ("shop",))}, automation_users=(),
                     managers=managers)
    store.create_direct_project("shop", created_by="admin")
    response = client.post(
        "/direct/projects/shop/versions/1/sboms?source=ci/app",
        content=_raw([LIB]),
        headers={"Authorization": "Bearer ci-secret"},
    )
    assert response.status_code == 403
    assert store.assembled("shop", "1")["sources"] == 0


def test_an_automation_user_cannot_use_the_manual_routes_it_is_no_manager(store):
    client = _client(store, tokens={}, session="ci", managers=set())
    store.create_direct_project("shop", created_by="admin")
    response = client.post(
        "/direct/projects/shop/versions/1/uploads",
        data={"source": "x"},
        files={"file": ("s.json", _raw([LIB]), "application/json")},
    )
    assert response.status_code == 403


def test_oversize_upload_is_413_before_it_is_stored(store):
    client = _client(store, tokens={"ci-secret": _Token("ci", "t1", ("shop",))}, max_bytes=50)
    store.create_direct_project("shop", created_by="admin")
    response = client.post(
        "/direct/projects/shop/versions/1/sboms?source=ci/app",
        content=_raw([LIB]),
        headers={"Authorization": "Bearer ci-secret"},
    )
    assert response.status_code == 413
    assert store.assembled("shop", "1")["sources"] == 0


def test_only_a_sysadmin_creates_direct_projects(store):
    client = _client(store, tokens={}, sysadmins=set())
    assert client.post("/direct/projects", json={"name": "shop"}).status_code == 403


def test_assembled_sbom_of_a_remote_project_is_404(store):
    client = _client(store, tokens={})
    assert client.get("/direct/projects/remote/versions/1/sbom").status_code == 404


def test_a_name_held_by_a_remote_project_can_be_created(store):
    """The direct project is ``direct:shop`` on the general routes, so it is
    another project than Dependency-Track's ``shop`` (ADR 0026)."""
    async def remote():
        return {"shop"}

    client = _client(store, tokens={}, sysadmins={"admin"}, remote=remote)
    response = client.post("/direct/projects", json={"name": "shop"})
    assert response.status_code == 201
    assert store.list_direct_projects() == ["shop"]


def test_a_name_is_refused_when_a_remote_project_holds_its_full_name(store):
    async def remote():
        return {"direct:shop"}

    client = _client(store, tokens={}, sysadmins={"admin"}, remote=remote)
    response = client.post("/direct/projects", json={"name": "shop"})
    assert response.status_code == 409
    assert "direct:shop" in response.json()["detail"]
    assert store.list_direct_projects() == []


def test_the_direct_api_names_a_project_by_its_local_name(store):
    """Routes, the store and the token scope keep the local name, also when
    Dependency-Track holds a project of the same name."""
    async def remote():
        return {"Shop API"}

    token = _Token("ci", "t1", ("Shop API",))
    client = _client(store, tokens={"ci-secret": token}, sysadmins={"admin"}, remote=remote)
    assert client.post("/direct/projects", json={"name": "Shop API"}).json()["name"] == "Shop API"
    assert client.get("/direct/projects").json() == {"projects": ["Shop API"]}
    uploaded = client.post(
        "/direct/projects/Shop API/versions/1/sboms?source=ci/app",
        content=_raw([LIB]),
        headers={"Authorization": "Bearer ci-secret"},
    )
    assert uploaded.status_code == 201, uploaded.text
    assert [entry["version"] for entry in client.get("/direct/projects/Shop API/versions").json()["versions"]] == ["1"]
    assert client.get("/direct/projects/Shop API/versions/1/sbom").json()["project"] == "Shop API"
    # The full name is not a name here: the scope and the store know the local name only.
    assert client.get("/direct/projects/direct:Shop API/versions").status_code == 404
    refused = client.post(
        "/direct/projects/direct:Shop API/versions/1/sboms?source=ci/app",
        content=_raw([LIB]),
        headers={"Authorization": "Bearer ci-secret"},
    )
    assert refused.status_code == 403


def test_creation_fails_closed_when_the_remote_list_is_unavailable(store):
    async def remote():
        raise OSError("Dependency-Track is down")

    client = _client(store, tokens={}, sysadmins={"admin"}, remote=remote)
    response = client.post("/direct/projects", json={"name": "shop"})
    assert response.status_code == 503
    assert store.list_direct_projects() == []


def test_a_name_no_remote_project_holds_can_be_created(store):
    async def remote():
        return {"other"}

    client = _client(store, tokens={}, sysadmins={"admin"}, remote=remote)
    assert client.post("/direct/projects", json={"name": "shop"}).status_code == 201


def test_every_upload_of_a_source_is_kept_and_only_the_latest_is_assembled(store):
    store.create_direct_project("shop", created_by="admin")
    for n in range(5):
        component = {"type": "library", "name": f"lib{n}", "version": "1", "purl": f"pkg:pypi/lib{n}@1"}
        store.accept("shop", "1", "ci/app", _rooted("app", [component]), uploader="ci", token_id="t")
    with store._connect() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM sbom_uploads WHERE project='shop' AND version='1' AND source='ci/app'"
        ).fetchone()[0]
    assert count == 5
    result = store.assembled("shop", "1")
    assert _names(result["bom"]["components"], skip={"app"}) == ["lib4"]


def test_versions_of_a_direct_project_list_sources_and_latest_upload(store):
    client = _client(store, tokens={}, sysadmins={"admin"})
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/app", _rooted("app", [LIB]), uploader="ci", token_id="t")
    store.accept("shop", "1", "ci/web", _rooted("web", [LIB]), uploader="ci", token_id="t")
    store.accept("shop", "2", "ci/app", _rooted("app", [LIB]), uploader="ci", token_id="t")
    versions = client.get("/direct/projects/shop/versions").json()["versions"]
    by_version = {entry["version"]: entry for entry in versions}
    assert by_version["1"]["sources"] == 2
    assert by_version["2"]["sources"] == 1
    assert versions[0]["version"] == "2"  # newest upload first


def test_versions_of_a_remote_name_are_404(store):
    client = _client(store, tokens={})
    assert client.get("/direct/projects/remote/versions").status_code == 404


def _manual(client, project, version, source, raw, name="sbom.json"):
    return client.post(
        f"/direct/projects/{project}/versions/{version}/uploads",
        data={"source": source},
        files={"file": (name, raw, "application/json")},
    )


def test_a_reviewer_uploads_an_sbom_from_the_browser_and_lists_its_sources(store):
    client = _client(store, tokens={}, session="rita", managers={"rita"})
    store.create_direct_project("shop", created_by="admin")
    response = _manual(client, "shop", "1", "manual/app", _raw([LIB]))
    assert response.status_code == 201, response.text
    sources = client.get("/direct/projects/shop/versions/1/sources").json()["sources"]
    assert [entry["source"] for entry in sources] == ["manual/app"]
    assert sources[0]["uploader"] == "rita"
    assert sources[0]["components"] == 1


def test_an_analyst_cannot_upload_or_delete(store):
    client = _client(store, tokens={}, session="ann", managers={"rita"})
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/app", _raw([LIB]), uploader="ci", token_id="t")
    assert _manual(client, "shop", "1", "manual/app", _raw([LIB])).status_code == 403
    assert client.delete("/direct/projects/shop/versions/1/sources/ci/app").status_code == 403
    assert client.delete("/direct/projects/shop/versions/1").status_code == 403


def test_a_ci_token_cannot_use_the_manual_routes(store):
    client = _client(store, tokens={"ci-secret": _Token("ci", "t1", ("shop",))}, managers={"ci"})
    store.create_direct_project("shop", created_by="admin")
    response = client.post(
        "/direct/projects/shop/versions/1/uploads",
        data={"source": "x"},
        files={"file": ("s.json", _raw([LIB]), "application/json")},
        headers={"Authorization": "Bearer ci-secret"},
    )
    assert response.status_code == 403


def test_a_manual_upload_is_size_limited(store):
    client = _client(store, tokens={}, session="rita", managers={"rita"}, max_bytes=20)
    store.create_direct_project("shop", created_by="admin")
    assert _manual(client, "shop", "1", "manual/app", _raw([LIB])).status_code == 413


def test_removing_a_source_removes_its_uploads_only(store):
    client = _client(store, tokens={}, session="rita", managers={"rita"})
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/app", _rooted("app", [LIB]), uploader="ci", token_id="t")
    store.accept("shop", "1", "ci/web", _rooted("web", [LIB]), uploader="ci", token_id="t")
    response = client.delete("/direct/projects/shop/versions/1/sources/app@1")
    assert response.status_code == 200 and response.json() == {"removed": 1}
    keys = [entry["key"] for entry in client.get("/direct/projects/shop/versions/1/sources").json()["sources"]]
    assert keys == ["web@1"]
    assert client.delete("/direct/projects/shop/versions/1/sources/app@1").status_code == 404


def test_removing_a_version_removes_all_its_sources(store):
    client = _client(store, tokens={}, session="rita", managers={"rita"})
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/app", _raw([LIB]), uploader="ci", token_id="t")
    store.accept("shop", "2", "ci/app", _raw([LIB]), uploader="ci", token_id="t")
    assert client.delete("/direct/projects/shop/versions/1").json() == {"removed": 1}
    remaining = [v["version"] for v in client.get("/direct/projects/shop/versions").json()["versions"]]
    assert remaining == ["2"]


# -- roots mosa creates -------------------------------------------------

TWO_ROOTS = _raw([
    {"type": "library", "name": "x", "version": "1", "bom-ref": "x"},
    {"type": "library", "name": "y", "version": "1", "bom-ref": "y"},
])


def _root_key(client, version="1"):
    """The key of the only upload of ``version`` in the shop project."""
    sources = client.get(f"/direct/projects/shop/versions/{version}/sources").json()["sources"]
    assert len(sources) == 1
    return sources[0]["key"]


def _roots_client(store):
    client = _client(store, tokens={"ci-secret": _Token("ci", "t1", ("shop",))},
                     sysadmins={"admin"}, managers={"admin", "rita"})
    client.post("/direct/projects", json={"name": "shop"})
    client.post(
        "/direct/projects/shop/versions/1/sboms?source=pipe/front",
        content=TWO_ROOTS,
        headers={"Authorization": "Bearer ci-secret"},
    )
    return client


def test_roots_list_marks_the_root_mosa_created(store):
    client = _roots_client(store)
    key = _root_key(client)
    roots = client.get("/direct/projects/shop/versions/1/roots").json()["roots"]
    assert roots == [{
        "source": key, "key": f"mosa-root:{key}", "created": True,
        "name": unnamed_root_name(key), "version": "1", "children": ["x@1", "y@1"],
        "default_children": ["x@1", "y@1"], "edited": False, "dropped_children": [],
    }]


def test_manager_renames_a_created_root_and_sets_its_children(store):
    client = _roots_client(store)
    key = _root_key(client)
    response = client.put(
        f"/direct/projects/shop/versions/1/roots/{key}",
        json={"name": "Frontend", "version": "2.0", "children": ["y@1"]},
    )
    assert response.status_code == 200, response.text
    assert response.json()["name"] == "Frontend" and response.json()["children"] == ["y@1"]
    sbom = client.get("/direct/projects/shop/versions/1/sbom").json()["bom"]
    root = next(c for c in sbom["components"] if c["bom-ref"] == f"mosa-root:{key}")
    assert root["name"] == "Frontend" and root["version"] == "2.0"
    assert next(e for e in sbom["dependencies"] if e["ref"] == f"mosa-root:{key}")["dependsOn"] == ["y@1"]


def test_reset_restores_the_defaults(store):
    client = _roots_client(store)
    key = _root_key(client)
    client.put(f"/direct/projects/shop/versions/1/roots/{key}",
               json={"name": "Frontend", "version": "2", "children": []})
    assert client.delete(f"/direct/projects/shop/versions/1/roots/{key}").json() == {"reset": True}
    root = client.get("/direct/projects/shop/versions/1/roots").json()["roots"][0]
    assert root["name"] == unnamed_root_name(key) and root["children"] == ["x@1", "y@1"] and root["edited"] is False


def test_editing_a_root_needs_a_manager_session(store):
    client = _client(store, tokens={"ci-secret": _Token("ci", "t1", ("shop",))},
                     sysadmins={"admin"}, managers={"admin"}, session="ann")
    store.create_direct_project("shop", created_by="admin")
    client.post("/direct/projects/shop/versions/1/sboms?source=pipe/front",
                content=TWO_ROOTS, headers={"Authorization": "Bearer ci-secret"})
    key = store.list_sources("shop", "1")[0]["key"]  # an analyst cannot list sources
    body = {"name": "x", "version": "1", "children": []}
    assert client.put(f"/direct/projects/shop/versions/1/roots/{key}", json=body).status_code == 403
    assert client.delete(f"/direct/projects/shop/versions/1/roots/{key}").status_code == 403


def test_a_child_that_is_not_a_component_is_refused(store):
    client = _roots_client(store)
    key = _root_key(client)
    response = client.put(
        f"/direct/projects/shop/versions/1/roots/{key}",
        json={"name": "Frontend", "version": "1", "children": ["ghost@0"]},
    )
    assert response.status_code == 400
    assert "ghost@0" in response.json()["detail"]


def test_an_uploaded_single_root_cannot_be_edited(store):
    client = _client(store, tokens={"ci-secret": _Token("ci", "t1", ("shop",))}, sysadmins={"admin"})
    client.post("/direct/projects", json={"name": "shop"})
    single = _raw([{"type": "application", "name": "app", "version": "1", "bom-ref": "app",
                    "purl": "pkg:pypi/app@1"}])
    client.post("/direct/projects/shop/versions/1/sboms?source=ci/app",
                content=single, headers={"Authorization": "Bearer ci-secret"})
    key = _root_key(client)
    response = client.put(f"/direct/projects/shop/versions/1/roots/{key}",
                          json={"name": "x", "version": "1", "children": []})
    assert response.status_code == 409


def test_removing_a_source_drops_its_root_edit(store):
    client = _roots_client(store)
    key = _root_key(client)
    client.put(f"/direct/projects/shop/versions/1/roots/{key}",
               json={"name": "Frontend", "version": "2", "children": []})
    assert client.delete(f"/direct/projects/shop/versions/1/sources/{key}").status_code == 200
    with store._connect() as connection:
        count = connection.execute("SELECT COUNT(*) FROM sbom_root_overrides").fetchone()[0]
    assert count == 0


def test_a_project_without_versions_stays_listed_and_cannot_be_created_twice(store):
    # Removing every SBOM must not drop the project from the registry: it is
    # still listed, still manageable, and a second create reports the conflict.
    client = _roots_client(store)
    assert client.delete("/direct/projects/shop/versions/1").status_code == 200
    assert client.get("/direct/projects/shop/versions").json()["versions"] == []
    assert "shop" in client.get("/direct/projects").json()["projects"]
    again = client.post("/direct/projects", json={"name": "shop"})
    assert again.status_code == 409
    assert "already exists" in again.json()["detail"]
    assert client.get("/direct/projects/shop/versions/1/sources").status_code == 200


def test_a_sysadmin_deletes_a_direct_project_and_its_name_is_free_again(store):
    _roots_client(store)
    as_manager = _client(store, tokens={}, sysadmins=(), managers={"rita"}, session="rita")
    assert as_manager.delete("/direct/projects/shop").status_code == 403
    as_admin = _client(store, tokens={}, sysadmins={"admin"}, managers={"admin"})
    deleted = as_admin.delete("/direct/projects/shop")
    assert deleted.status_code == 200 and deleted.json()["uploads_removed"] == 1
    assert "shop" not in as_admin.get("/direct/projects").json()["projects"]
    assert as_admin.get("/direct/projects/shop/versions").status_code == 404
    assert as_admin.delete("/direct/projects/shop").status_code == 404
    assert as_admin.post("/direct/projects", json={"name": "shop"}).status_code == 201


# -- hardening of names, keys and error handling ----------------------------------

@pytest.mark.parametrize("name", [".", ".."])
def test_dot_segments_are_not_project_or_version_names(store, name):
    """A client resolves '.' and '..' in a URL path, so such a name would address its parent."""
    with pytest.raises(SbomUploadError):
        store.create_direct_project(name, created_by="admin")
    store.create_direct_project("shop", created_by="admin")
    with pytest.raises(SbomUploadError) as refused:
        store.accept("shop", name, "ci/app", _raw([LIB]), uploader="ci", token_id="t")
    assert refused.value.status == 400


@pytest.mark.parametrize("version", ["/../../../../../other", "1/./2", "a//b", "back\\slash"])
def test_a_root_that_is_not_path_safe_gets_a_hashed_key(store, version):
    """The key ends the URL of the remove and edit routes. A root named by the uploaded document
    must not put '..' there: the browser would send the request to another version or project."""
    store.create_direct_project("shop", created_by="admin")
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [LIB],
           "metadata": {"component": {"type": "application", "name": "x", "version": version}}}
    meta = store.accept("shop", "1", "ci/app", json.dumps(bom).encode(), uploader="ci", token_id="t")
    assert meta["key"].startswith("sha256:") and len(meta["key"]) == len("sha256:") + 64
    # The same root gives the same key again, so a reupload still replaces it.
    again = store.accept("shop", "1", "ci/app", json.dumps(bom).encode(), uploader="ci", token_id="t")
    assert again["key"] == meta["key"]
    assert store.assembled("shop", "1")["sources"] == 1


def test_a_path_safe_root_keeps_its_readable_key(store):
    store.create_direct_project("shop", created_by="admin")
    meta = store.accept("shop", "1", "ci/app", _rooted("services/api", [LIB]), uploader="ci", token_id="t")
    assert meta["key"] == "services/api@1"


def test_deeply_nested_json_is_a_400_not_an_error(store):
    store.create_direct_project("shop", created_by="admin")
    deep = b'{"bomFormat":"CycloneDX","specVersion":"1.6","x":' + b"[" * 200_000 + b"]" * 200_000 + b"}"
    with pytest.raises(SbomUploadError) as refused:
        store.accept("shop", "1", "ci/app", deep, uploader="ci", token_id="t")
    assert refused.value.status == 400


def test_deeply_nested_metadata_components_are_a_400_not_an_error(store):
    """The component depth limit covers ``components``; the metadata component can nest too."""
    store.create_direct_project("shop", created_by="admin")
    nested = {"type": "library", "name": "leaf", "version": "1"}
    for level in range(600):
        nested = {"type": "library", "name": f"n{level}", "version": "1", "components": [nested]}
    with pytest.raises(SbomUploadError) as refused:
        store.accept("shop", "1", "ci/app", _raw([LIB], metadata={"component": nested}), uploader="ci", token_id="t")
    assert refused.value.status == 400


def test_a_schema_error_that_mentions_size_is_a_400(store):
    """Only a document above the size limit is a 413, whatever its error text says."""
    store.create_direct_project("shop", created_by="admin")
    document = _raw([{"type": "library", "name": "x", "size": 1}])
    with pytest.raises(SbomUploadError) as refused:
        store.accept("shop", "1", "ci/app", document, uploader="ci", token_id="t")
    assert refused.value.status == 400


def test_an_upload_for_a_project_deleted_meanwhile_is_not_stored(store, monkeypatch):
    """The project is checked again when the upload is stored, so a deleted project keeps no
    upload that a later project of the same name would inherit."""
    store.create_direct_project("shop", created_by="admin")
    from mosa import sbom_upload_services

    real_parse = sbom_upload_services.parse_upload

    def delete_while_parsing(raw, limits=None):
        store.delete_direct_project("shop")
        return real_parse(raw, limits)

    monkeypatch.setattr(sbom_upload_services, "parse_upload", delete_while_parsing)
    with pytest.raises(SbomUploadError) as refused:
        store.accept("shop", "1", "ci/app", _raw([LIB]), uploader="ci", token_id="t")
    assert refused.value.status == 404
    monkeypatch.undo()
    store.create_direct_project("shop", created_by="admin")
    assert store.list_versions("shop") == []


@pytest.mark.parametrize("project, version, filename", [
    ("shop", "1", "shop-1.inventory.cdx.json"),
    ("shop", '1"; filename*=UTF-8\'\'evil.html', "shop-1_filename_UTF-8_evil.html.inventory.cdx.json"),
    ("shop", "1\r\nX-Injected: yes", "shop-1_X-Injected_yes.inventory.cdx.json"),
    ("Prüf–stand", "β", "Pr_f_stand-.inventory.cdx.json"),
])
def test_the_download_file_name_takes_only_safe_characters(project, version, filename):
    """Neither name may end the quoted file name, add a header line or make the header unencodable."""
    from mosa.cyclonedx_export import cyclonedx_download_header

    header = cyclonedx_download_header(f"{project}-{version}", "inventory")

    assert header == f'attachment; filename="{filename}"'
    # A label without one safe character still gives a file name.
    assert cyclonedx_download_header("–β", "vdr") == 'attachment; filename="sbom.vdr.cdx.json"'


def test_a_stored_upload_is_not_validated_again_when_it_is_read(store, tmp_path, monkeypatch):
    """The schema check runs once, on upload. A read after a restart (an empty cache) only
    decodes the stored document."""
    from mosa import sbom_upload_services

    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/app", _rooted("app", [LIB]), uploader="ci", token_id="t")

    def fail(*_args, **_kwargs):
        raise AssertionError("a stored upload was validated again")

    monkeypatch.setattr(sbom_upload_services, "parse_upload", fail)
    restarted = SbomUploadStore(path=store.path)
    assert _names(restarted.assembled("shop", "1")["bom"]["components"]) == ["app", "lib"]


# -- the sync scheduler is told (ADR 0024) ---------------------------------


class _Scheduler:
    """Records what the routes report: changed and removed versions."""

    def __init__(self, fail=False):
        self.changed = []
        self.removed = []
        self.fail = fail

    async def version_changed(self, project_uuid, user):
        if self.fail:
            raise RuntimeError("scheduler down")
        self.changed.append((project_uuid, user))

    async def version_removed(self, project_uuid):
        if self.fail:
            raise RuntimeError("scheduler down")
        self.removed.append(project_uuid)


def _told_client(store, scheduler, **options):
    return _client(
        store, version_changed=scheduler.version_changed, version_removed=scheduler.version_removed,
        **options,
    )


def test_an_upload_and_a_deleted_source_have_the_version_read(store):
    from mosa.project_backends import direct_project_uuid

    scheduler = _Scheduler()
    client = _told_client(store, scheduler, tokens={"ci-secret": _Token("ci", "t1", ("shop",))},
                          session="rita", managers={"rita"})
    store.create_direct_project("shop", created_by="admin")
    shop = direct_project_uuid("shop", "1")

    uploaded = client.post(
        "/direct/projects/shop/versions/1/sboms?source=ci/app", content=_rooted("app", [LIB]),
        headers={"Authorization": "Bearer ci-secret", "Content-Type": "application/json"},
    )
    assert uploaded.status_code == 201, uploaded.text
    assert scheduler.changed == [(shop, "ci")]

    store.accept("shop", "1", "ci/web", _rooted("web", [LIB]), uploader="ci", token_id="t")
    assert client.delete("/direct/projects/shop/versions/1/sources/app@1").status_code == 200
    assert scheduler.changed == [(shop, "ci"), (shop, "rita")]
    # A refused request changes nothing and reports nothing.
    assert client.delete("/direct/projects/shop/versions/1/sources/app@1").status_code == 404
    assert len(scheduler.changed) == 2 and scheduler.removed == []


def test_a_root_edit_has_the_version_read(store):
    from mosa.project_backends import direct_project_uuid

    scheduler = _Scheduler()
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/app", TWO_ROOTS, uploader="ci", token_id="t")
    client = _told_client(store, scheduler, tokens={}, session="rita", managers={"rita"})
    key = _root_key(client)

    edited = client.put(
        f"/direct/projects/shop/versions/1/roots/{key}",
        json={"name": "Frontend", "version": "2.0", "children": ["y@1"]},
    )
    assert edited.status_code == 200, edited.text
    assert client.delete(f"/direct/projects/shop/versions/1/roots/{key}").status_code == 200

    assert scheduler.changed == [(direct_project_uuid("shop", "1"), "rita")] * 2


def test_a_deleted_version_and_a_deleted_project_are_forgotten(store):
    from mosa.project_backends import direct_project_uuid

    scheduler = _Scheduler()
    client = _told_client(store, scheduler, tokens={}, sysadmins={"admin"}, managers={"admin"})
    store.create_direct_project("shop", created_by="admin")
    for version in ("1", "2", "3"):
        store.accept("shop", version, "ci/app", _raw([LIB]), uploader="ci", token_id="t")

    assert client.delete("/direct/projects/shop/versions/1").status_code == 200
    assert scheduler.removed == [direct_project_uuid("shop", "1")]

    assert client.delete("/direct/projects/shop").status_code == 200
    assert sorted(scheduler.removed[1:]) == sorted(
        direct_project_uuid("shop", version) for version in ("2", "3")
    )


def test_a_scheduler_that_fails_does_not_fail_the_upload_or_the_deletion(store):
    client = _told_client(store, _Scheduler(fail=True), tokens={}, session="rita", managers={"rita"})
    store.create_direct_project("shop", created_by="admin")

    uploaded = client.post(
        "/direct/projects/shop/versions/1/uploads", data={"source": "web"},
        files={"file": ("bom.json", _raw([LIB]), "application/json")},
    )
    assert uploaded.status_code == 201, uploaded.text
    assert store.assembled("shop", "1")["sources"] == 1
    assert client.delete("/direct/projects/shop/versions/1").status_code == 200
    assert store.assembled("shop", "1")["sources"] == 0


def test_the_revision_of_a_version_changes_with_what_its_sbom_is_assembled_from(store):
    """The sync scheduler reads a version again when this value moved (ADR 0024)."""
    store.create_direct_project("shop", created_by="admin")
    assert store.version_revisions("shop") == {}
    store.accept("shop", "1", "ci/app", TWO_ROOTS, uploader="ci", token_id="t")
    store.accept("shop", "2", "ci/app", _raw([LIB]), uploader="ci", token_id="t")
    seen = [store.version_revisions("shop")]
    assert set(seen[0]) == {"1", "2"} and store.version_revisions("shop") == seen[0]

    def moved(version="1"):
        seen.append(store.version_revisions("shop"))
        assert seen[-1][version] != seen[-2][version]
        other = "2" if version == "1" else "1"
        assert seen[-1].get(other) == seen[-2].get(other)

    # The same document again is a new upload.
    store.accept("shop", "1", "ci/app", TWO_ROOTS, uploader="ci", token_id="t")
    moved()
    store.accept("shop", "1", "ci/web", _rooted("web", [LIB]), uploader="ci", token_id="t")
    moved()
    [created] = [source["key"] for source in store.list_sources("shop", "1") if source["key"] != "web@1"]
    store.set_created_root("shop", "1", created, name="Frontend", root_version="2.0",
                           children=["y@1"], user="rita")
    moved()
    store.reset_created_root("shop", "1", created)
    moved()
    store.remove_source("shop", "1", "web@1")
    moved()
    store.remove_version("shop", "2")
    assert "2" not in store.version_revisions("shop")
def test_ci_retry_reuses_the_upload_revision_and_root_is_required(store):
    store.create_direct_project("shop", created_by="admin")
    raw = _rooted("app", [LIB])
    kwargs = {"uploader": "ci", "token_id": "token", "allowed_roots": frozenset({"app@1"})}
    first = store.accept("shop", "1", "ci/app", raw, **kwargs)
    retry = store.accept("shop", "1", "ci/app", raw, **kwargs)
    assert retry == first
    with pytest.raises(SbomUploadError) as denied:
        store.accept("shop", "1", "ci/app", _rooted("other", [LIB]), **kwargs)
    assert denied.value.status == 403
    assert len(store.list_sources("shop", "1")) == 1


def test_a_root_granted_at_every_version_takes_later_versions_and_no_other_root(store):
    store.create_direct_project("shop", created_by="admin")
    kwargs = {"uploader": "ci", "token_id": "t", "allowed_roots": frozenset(), "allowed_identities": frozenset({"app"})}

    def rooted(**component):
        return _raw([LIB], metadata={"component": {"type": "application", **component}})

    for version in ("1", "2", "../2"):  # the last one has a hashed key
        store.accept("shop", version.strip("./"), "ci", rooted(name="App", version=version), **kwargs)
    for other in (rooted(name="app2", version="1"), rooted(name="app@1", version="1"),
                  rooted(name="app", version="1", purl="pkg:npm/app@1"), TWO_ROOTS):
        with pytest.raises(SbomUploadError) as denied:
            store.accept("shop", "1", "ci", other, **kwargs)
        assert denied.value.status == 403


def test_retained_uploads_count_toward_the_storage_quota(store, monkeypatch):
    from mosa import sbom_upload_services

    store.create_direct_project("shop", created_by="admin")
    raw = _rooted("app", [LIB])
    monkeypatch.setattr(sbom_upload_services, "PROJECT_UPLOAD_QUOTA", len(raw))
    store.accept("shop", "1", "ci/app", raw, uploader="ci", token_id="token")
    with pytest.raises(SbomUploadError) as exceeded:
        store.accept("shop", "2", "ci/app", raw, uploader="ci", token_id="token")
    assert exceeded.value.status == 507
    assert not store.list_sources("shop", "2")


def test_a_manual_upload_waits_for_a_free_place_like_a_ci_upload(store, monkeypatch):
    monkeypatch.setattr("mosa.direct_project_routes.CONCURRENT_AUTOMATION_UPLOADS", 0)
    client = _client(store, tokens={}, session="rita", managers={"rita"})
    store.create_direct_project("shop", created_by="admin")
    response = _manual(client, "shop", "1", "manual/app", _raw([LIB]))
    assert response.status_code == 429 and response.headers["Retry-After"] == "60"
