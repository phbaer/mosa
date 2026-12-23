"""Direct projects, their uploaded SBOMs and their edited roots in the
instance dump (ADR 0038, dump format minor 7), and upload scopes of access
tokens (``access_token`` schema version 2)."""

import copy
import hashlib
import json
import sqlite3
import zipfile
from contextlib import closing
from pathlib import Path

import pytest

from mosa.access_token_services import AccessTokenStore, sbom_upload_scope
from mosa.backup import schemas, upcasters
from mosa.backup.blobs import decode_blob, encode_blob
from mosa.backup.errors import DumpError
from mosa.backup.export import export_dump
from mosa.backup.restore import RestoreOptions, restore_dump, verify_deep
from mosa.backup.verify import verify_dump
from mosa.instance_stores import resolve_instance_stores, write_instance_registry
from mosa.sbom_upload_services import MIGRATION_NAMESPACE, SbomUploadStore
from tests.backup_instance import configure_instance
from tests.dump_helpers import build_dump, fixture_manifest, fixture_records

UPLOAD_TABLES = ("direct_projects", "sbom_uploads", "sbom_root_overrides")


def test_the_instance_registry_lists_the_upload_tables(tmp_path, monkeypatch):
    configure_instance(monkeypatch, tmp_path / "instance")
    assert MIGRATION_NAMESPACE in resolve_instance_stores().sqlite_store("main").namespaces


def _bom(*names, root=None):
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "components": [
            {"type": "library", "name": name, "version": "1", "purl": f"pkg:pypi/{name}@1"} for name in names
        ],
    }
    if root:
        bom["metadata"] = {"component": {"type": "application", "name": root, "version": "1"}}
    # Not the canonical JSON form: a restore must give back these very bytes.
    return json.dumps(bom, indent=3, ensure_ascii=False).encode("utf-8") + b"\n\n"


def _populate(instance) -> SbomUploadStore:
    """Two projects, three versions, a replaced upload and an edited root."""
    store = SbomUploadStore(instance.database)
    store.create_direct_project("shop", created_by="admin")
    store.create_direct_project("Billing Service", created_by="rita")
    store.accept("shop", "1", "ci/app", _bom("old", root="app"), uploader="ci", token_id="t1")
    store.accept("shop", "1", "ci/lib", _bom("left", "right"), uploader="ci", token_id="t1")
    # The same root again: this upload replaces the first in the assembly.
    store.accept("shop", "1", "ci/app", _bom("new", "ünïcode", root="app"), uploader="ci", token_id="t1")
    store.accept("shop", "2", "ci/app", _bom("new", root="app"), uploader="rita", token_id="session")
    store.accept("Billing Service", "2026.1", "ci/app", _bom("ledger", root="billing"), uploader="ci", token_id="t2")
    [created] = [root for root in store.assembled("shop", "1")["roots"] if root["created"]]
    store.set_created_root(
        "shop", "1", created["source"], name="Vendored libraries", root_version="7",
        children=["pkg:pypi/right@1"], user="rita",
    )
    return store


def _rows(database: str) -> dict[str, list[tuple]]:
    with closing(sqlite3.connect(database)) as connection:
        return {
            table: connection.execute(f"SELECT * FROM {table} ORDER BY 1, 2, 3").fetchall()
            for table in UPLOAD_TABLES
        }


def _records(path, entity):
    with zipfile.ZipFile(path) as archive:
        lines = b"".join(
            archive.read(name) for name in sorted(archive.namelist()) if name.startswith(f"records/{entity}/")
        )
    return [json.loads(line) for line in lines.splitlines()]


def _assembled(store: SbomUploadStore) -> dict:
    return {
        (project, entry["version"]): (
            store.list_sources(project, entry["version"]),
            store.assembled(project, entry["version"]),
        )
        for project in store.list_direct_projects()
        for entry in store.list_versions(project)
    }


def _fresh_target(monkeypatch, root):
    """An empty instance on which a backend has run (the registry exists)."""
    target = configure_instance(monkeypatch, root)
    write_instance_registry(resolve_instance_stores())
    return target


@pytest.fixture
def source(tmp_path, monkeypatch):
    instance = configure_instance(monkeypatch, tmp_path / "source")
    instance.uploads = _populate(instance)
    return instance


# -- export, verify, restore -------------------------------------------------------


def test_uploads_are_records_with_their_bytes(source):
    result = export_dump()
    assert result.manifest["format_minor"] >= 7
    assert (result.records["direct_project"], result.records["sbom_upload"], result.records["sbom_root_override"]) == (2, 5, 1)
    assert [record["name"] for record in _records(result.path, "direct_project")] == ["Billing Service", "shop"]
    uploads = _records(result.path, "sbom_upload")
    assert [record["seq"] for record in uploads] == [1, 2, 3, 4, 5]
    for record in uploads:
        assert schemas.errors("sbom_upload", record) == []
        document = decode_blob(record["document_base64"])
        assert (len(document), hashlib.sha256(document).hexdigest()) == (record["size_bytes"], record["digest"])
    assert decode_blob(uploads[0]["document_base64"]) == _bom("old", root="app")
    [override] = _records(result.path, "sbom_root_override")
    assert (override["root_name"], override["root_version"], override["children"]) == (
        "Vendored libraries", "7", ["pkg:pypi/right@1"],
    )
    verified = verify_dump(result.path)
    assert verified.ok
    assert verified.records["sbom_upload"] == 5
    assert verify_deep(result.path)["records"]["sbom_upload"] == 5


def test_round_trip_restores_every_upload_and_the_same_assembly(source, tmp_path, monkeypatch):
    dump = export_dump().path
    before_rows, before = _rows(source.database), _assembled(source.uploads)

    target = _fresh_target(monkeypatch, tmp_path / "target")
    assert restore_dump(dump).ok

    restored = SbomUploadStore(target.database)
    # Every row, with the bytes of every document and the order of the uploads.
    assert _rows(target.database) == before_rows
    # The latest upload of each root is the same upload, so the assembled
    # SBOM, its created root and the edit of that root are the same.
    assert _assembled(restored) == before
    assert [c["name"] for c in restored.assembled("shop", "1")["bom"]["components"] if c["name"] in ("old", "new")] == ["new"]
    # A second dump of the restored instance holds the same records.
    again = export_dump().path
    for entity in ("direct_project", "sbom_upload", "sbom_root_override"):
        assert _records(again, entity) == _records(dump, entity)


def test_an_upload_after_a_restore_is_the_latest(source, tmp_path, monkeypatch):
    dump = export_dump().path
    target = _fresh_target(monkeypatch, tmp_path / "target")
    restore_dump(dump)

    restored = SbomUploadStore(target.database)
    restored.accept("shop", "1", "ci/app", _bom("newest", root="app"), uploader="ci", token_id="t1")

    with closing(sqlite3.connect(target.database)) as connection:
        assert connection.execute("SELECT MAX(seq) FROM sbom_uploads").fetchone()[0] == 6
    names = [c["name"] for c in restored.assembled("shop", "1")["bom"]["components"]]
    assert "newest" in names and "new" not in names


def test_a_dump_from_before_direct_projects_restores_with_none(tmp_path, monkeypatch):
    # The frozen fixture is format minor 0: it does not list the upload entities.
    assert not set(fixture_manifest()["entities"]) & {"direct_project", "sbom_upload", "sbom_root_override"}
    dump = build_dump(tmp_path / "minor0.zip")
    assert verify_dump(str(dump)).records["sbom_upload"] == 0
    target = _fresh_target(monkeypatch, tmp_path / "target")

    result = restore_dump(str(dump), options=RestoreOptions(accept_dt_url_change=True))

    assert result.ok
    assert _rows(target.database) == dict.fromkeys(UPLOAD_TABLES, [])


def test_an_instance_without_direct_projects_dumps_none(tmp_path, monkeypatch):
    configure_instance(monkeypatch, tmp_path / "empty")
    result = export_dump()
    assert (result.records["direct_project"], result.records["sbom_upload"]) == (0, 0)
    assert verify_dump(result.path).ok


# -- rules ---------------------------------------------------------------------


def _project(name="shop"):
    return {"name": name, "created_at": "2026-12-13T10:00:00+00:00", "created_by": "admin"}


def _upload(seq=1, *, document=b'{"bomFormat": "CycloneDX"}', **changes):
    record = {
        "seq": seq,
        "upload_id": f"upload-{seq}",
        "project": "shop",
        "version": "1",
        "source": "ci/app",
        "root_key": "app@1",
        "digest": hashlib.sha256(document).hexdigest(),
        "size_bytes": len(document),
        "components": 0,
        "uploaded_at": "2026-12-13T10:05:00+00:00",
        "uploader": "ci",
        "token_id": "t1",
        "document_base64": encode_blob(document),
    }
    return {**record, **changes}


def _refused(tmp_path, code, uploads, projects=(_project(),)):
    dump = build_dump(tmp_path / f"{code}.zip", records={"direct_project": list(projects), "sbom_upload": uploads})
    result = verify_dump(str(dump))
    assert [error.code for error in result.errors] == [code], result.errors
    return result.errors[0].message


def test_a_valid_upload_verifies(tmp_path):
    dump = build_dump(tmp_path / "ok.zip", records={"direct_project": [_project()], "sbom_upload": [_upload()]})
    assert verify_dump(str(dump)).ok


@pytest.mark.parametrize(
    ("tampered", "reason"),
    [
        ({"document_base64": encode_blob(b'{"bomFormat": "CycloneDx"}')}, "SHA-256 differs"),
        ({"document_base64": encode_blob(b'{"bomFormat": "CycloneDX"} ')}, "27 bytes, not 26"),
        ({"size_bytes": 25}, "26 bytes, not 25"),
        ({"digest": "0" * 64}, "SHA-256 differs"),
        ({"document_base64": "not base64!"}, "not base64"),
    ],
)
def test_r8_a_tampered_document_fails_verification(tmp_path, tampered, reason):
    message = _refused(tmp_path, "R8", [_upload(**tampered)])
    assert "upload-1" in message and reason in message


def test_r8_stops_a_restore_before_anything_is_written(tmp_path, monkeypatch):
    dump = build_dump(tmp_path / "tampered.zip", records={
        "direct_project": [_project()],
        "sbom_upload": [_upload(document_base64=encode_blob(b"{}"))],
    })
    target = _fresh_target(monkeypatch, tmp_path / "target")
    with pytest.raises(DumpError) as refused:
        restore_dump(str(dump), options=RestoreOptions(accept_dt_url_change=True))
    assert refused.value.code == "R8"
    assert not Path(target.database).exists()
    assert not list(target.root.rglob("*.restore-*"))


def test_r7_an_upload_of_an_unknown_project(tmp_path):
    assert "not a direct project" in _refused(tmp_path, "R7", [_upload(project="other")])


def test_r2_a_duplicate_upload_id(tmp_path):
    _refused(tmp_path, "R2", [_upload(1), _upload(2, upload_id="upload-1")])


def test_r1_a_duplicate_seq(tmp_path):
    _refused(tmp_path, "R1", [_upload(1), _upload(1, upload_id="other")])


# -- upload scopes of access tokens -----------------------------------------------


def test_an_upload_scope_with_a_space_survives_the_round_trip(tmp_path, monkeypatch):
    source = configure_instance(monkeypatch, tmp_path / "source")
    SbomUploadStore(source.database).create_direct_project("Billing Service", created_by="admin")
    scope = sbom_upload_scope("Billing Service", "billing@1")
    token, _plain = AccessTokenStore().create(username="rita", name="CI upload", scopes=[scope])
    assert token.scopes == (scope,)

    result = export_dump(include_access_tokens=True)

    assert result.manifest["entities"]["access_token"]["schema"] == "mosa.dump.access_token/2"
    [record] = _records(result.path, "access_token")
    assert record["scopes"] == [scope]
    assert verify_dump(result.path).ok

    _fresh_target(monkeypatch, tmp_path / "target")
    assert restore_dump(result.path).ok
    [restored] = AccessTokenStore().list_for_user("rita")
    assert restored.scopes == (scope,)
    assert restored.sbom_roots("Billing Service") == {"billing@1"}


def test_version_1_tokens_are_read_through_the_upcaster(tmp_path):
    assert fixture_manifest()["entities"]["access_token"]["schema"] == "mosa.dump.access_token/1"
    assert len(upcasters.upcast_chain("access_token", 1)) == 1
    tokens = fixture_records("access_token")
    assert tokens and upcasters.apply_chain(upcasters.upcast_chain("access_token", 1), tokens[0]) == tokens[0]
    verified = verify_dump(str(build_dump(tmp_path / "v1.zip")))
    assert verified.ok and verified.records["access_token"] == len(tokens)


def test_a_reader_from_before_upload_scopes_refuses_the_new_schema_version():
    """The price of the version step: the manifest names the schema version
    of every entity, so such a reader refuses every dump written now."""
    with pytest.raises(DumpError) as refused:
        upcasters.upcast_chain("access_token", 2, current={"access_token": 1})
    assert refused.value.code == "F7"


def test_a_scope_the_schema_does_not_know_is_refused(tmp_path):
    tokens = copy.deepcopy(fixture_records("access_token"))
    tokens[0]["scopes"] = ["read", "sbom:upload:"]
    with pytest.raises(DumpError) as refused:
        verify_dump(str(build_dump(tmp_path / "scope.zip", records={"access_token": tokens})))
    assert refused.value.code == "S1"
