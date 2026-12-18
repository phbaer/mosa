"""The project archive of a direct project (ADR 0024, decision 13), with the
real cache manager, upload store and direct backend. ``remote`` stands in for
the Dependency-Track client: a direct project's data never reaches it."""

import hashlib
import json
import logging
import time
import zipfile
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from mosa import main
from mosa.code_evidence_services import CodeEvidenceStore, normalize_evidence_input
from mosa.finding_keys import finding_key
from mosa.matcher.advisory import Advisory, Affected, Event, Package, VersionRange
from mosa.matcher.mirror import MirrorStore
from mosa.ports import ArchiveRefused, ProjectArchiveBackend
from mosa.project_archive_reader import (
    BACKEND_ARCHIVE_SCHEMA_VERSION,
    ProjectArchiveChecksumError,
    ProjectArchiveForbidden,
    ProjectArchiveValidationError,
    load_project_archive,
)
from mosa.project_archive_services import (
    ArchiveActor,
    ProjectArchiveServiceDeps,
    apply_project_archive,
    export_project_archive,
    preview_project_archive,
    run_project_archive_snapshot_once,
)
from mosa.project_backends import (
    DependencyTrackBackend,
    DirectProjectBackend,
    ManagedBackends,
    direct_project_uuid,
)
from mosa.sbom_upload_services import SbomUploadStore

SYSADMIN = ArchiveActor("sam", may_create_projects=True)
REVIEWER = ArchiveActor("rita")


def _library(name, version="1"):
    return {"type": "library", "name": name, "version": version, "purl": f"pkg:pypi/{name}@{version}"}


def _raw(components, root=None):
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}
    if root:
        bom["metadata"] = {"component": {"type": "application", "name": root, "version": "1"}}
    return json.dumps(bom).encode("utf-8")


# An SBOM with its own root, and one with two roots, for which mosa creates a
# root that a manager can edit. ``first`` and ``second`` are vulnerable.
APP = _raw([_library("first")], root="app")
LIBRARIES = _raw([_library("second"), _library("plain")])


def _advisories(tmp_path):
    """A mirror in which every version of ``first`` and ``second`` below 2 is vulnerable."""
    return _with_advisories(MirrorStore(str(tmp_path / "index.sqlite3")))


def _with_advisories(index):
    fixed_in_2 = (VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", "2"))),)
    index.write("osv:PyPI", [
        Advisory(
            source="osv:PyPI", advisory_id=f"GHSA-{name}", aliases=(), modified="2026-12-01T00:00:00Z",
            withdrawn=None,
            affected=(Affected(package=Package(ecosystem="PyPI", name=name), purl=None, ranges=fixed_in_2),),
        )
        for name in ("first", "second")
    ])
    return index


def _created_root_key(store):
    """The key of the upload without a root of its own."""
    [key] = [source["key"] for source in store.list_sources("shop", "1") if source["key"] != "app@1"]
    return key


def _component_key(store, name):
    [key] = [c["bom-ref"] for c in store.assembled("shop", "1")["bom"]["components"] if c["name"] == name]
    return key


@pytest.fixture
def shop(tmp_path, make_cache_manager):
    """The direct project "shop" 1 with two uploads and an edited root, wired
    as in ``main.py``."""
    store = SbomUploadStore(path=str(tmp_path / "mosa.sqlite"))
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/app", APP, uploader="ci-app", token_id="t",
                 now=datetime(2026, 12, 1, 8, tzinfo=UTC))
    store.accept("shop", "1", "ci/libraries", LIBRARIES, uploader="ci-libraries", token_id="t",
                 now=datetime(2026, 12, 2, 9, tzinfo=UTC))
    store.set_created_root(
        "shop", "1", _created_root_key(store), name="Libraries", root_version="2.0",
        children=[_component_key(store, "second")], user="rita", now=datetime(2026, 12, 3, 10, tzinfo=UTC),
    )
    cache = make_cache_manager(base_path=str(tmp_path / "cache"))
    direct = DirectProjectBackend(store, _advisories(tmp_path), cache.exported_assessment)
    cache.local_backends = (direct,)
    remote = AsyncMock()
    remote.get_projects.return_value = []
    return SimpleNamespace(
        store=store, cache=cache, direct=direct, remote=remote,
        backends=ManagedBackends(remote, direct), uuid=direct_project_uuid("shop", "1"),
        deps=_deps(tmp_path, cache),
    )


def _deps(tmp_path, cache, **more):
    return ProjectArchiveServiceDeps(
        cache_manager=cache,
        logger=logging.getLogger("test"),
        sort_projects_by_version=lambda versions: versions,
        version="1.2.3",
        build_commit="abc123",
        archive_path_provider=lambda: str(tmp_path / "archives"),
        **more,
    )


def _state(store):
    """What the version is assembled from, and what the assembly gives."""
    return {
        "bom": store.assembled("shop", "1")["bom"],
        "uploads": [
            {field: source[field] for field in ("key", "source", "digest", "uploader", "uploaded_at")}
            for source in store.list_sources("shop", "1")
        ],
        "root_edits": store.root_edits("shop", "1"),
    }


async def _findings(shop):
    """The version's findings by the id of their vulnerability."""
    findings = await shop.cache.get_vulnerabilities(shop.backends, shop.uuid, refresh=True)
    return {finding["vulnerability"]["vulnId"]: finding for finding in findings}


def _key(shop, finding):
    return (shop.uuid, finding["component"]["uuid"], finding["vulnerability"]["uuid"])


async def _assess(shop, vuln_id, details):
    finding = (await _findings(shop))[vuln_id]
    key = _key(shop, finding)
    await shop.cache.persist_assessment_updates([{
        "project_uuid": key[0], "component_uuid": key[1], "vulnerability_uuid": key[2],
        "state": "NOT_AFFECTED", "details": details, "suppressed": False,
    }], author="rev")
    return key


async def _export(shop):
    return await export_project_archive(
        shop.deps, shop.backends, project_name="direct:shop", created_by="rita"
    )


async def _delete_project(shop):
    """What ``DELETE /api/direct/projects/shop`` does."""
    shop.store.delete_direct_project("shop")
    await shop.cache.forget_project_version(shop.uuid)


def _rewritten(archive_path, target, *, manifest=None, members=None):
    """A copy of the archive in which some members hold other bytes and the
    manifest was changed by ``manifest``."""
    with zipfile.ZipFile(archive_path) as source, zipfile.ZipFile(target, "w") as copy:
        for name in source.namelist():
            data = (members or {}).get(name, source.read(name))
            if name == "manifest.json" and manifest is not None:
                document = json.loads(data)
                manifest(document)
                data = json.dumps(document).encode("utf-8")
            copy.writestr(name, data)
    return str(target)


# -- the interface ----------------------------------------------------------------


def test_both_backends_provide_what_the_archive_needs(shop):
    for backend in (DependencyTrackBackend(shop.remote), shop.direct):
        assert isinstance(backend, ProjectArchiveBackend)
        assert backend.capabilities["archive"] is True


def test_the_router_finds_the_backend_of_a_full_name(shop):
    backends = shop.backends
    assert backends.named("direct:shop") == (shop.direct, "shop")
    assert backends.named("shop") == (backends.primary, "shop")
    # A Dependency-Track name may hold a colon, and ``dt:`` is taken off
    # where a name comes in, not here.
    assert backends.named("acme:shop") == (backends.primary, "acme:shop")
    assert backends.named("dt:legacy") == (backends.primary, "dt:legacy")
    assert backends.by_key("direct") is shop.direct
    assert backends.by_key("cybeats") is None


# -- export -------------------------------------------------------------------------


async def test_the_archive_of_a_direct_project_holds_every_upload_and_the_root_edits(shop):
    exported = await _export(shop)

    assert exported["filename"].startswith("direct_shop-")
    archive = load_project_archive(exported["archive_path"])
    manifest = archive["manifest"]
    assert manifest["schema_version"] == BACKEND_ARCHIVE_SCHEMA_VERSION
    assert manifest["source"] == {"backend": "direct", "project_name": "direct:shop"}
    assert manifest["project"]["name"] == "direct:shop"
    [entry] = manifest["project"]["versions"]
    assert entry["project"]["uuid"] == shop.uuid
    assert entry["counts"]["findings"] == 2
    files = entry["backend_files"]
    assert files == {
        "uploads.json": "versions/0001-1/direct/uploads.json",
        "uploads/0001.cdx.json": "versions/0001-1/direct/uploads/0001.cdx.json",
        "uploads/0002.cdx.json": "versions/0001-1/direct/uploads/0002.cdx.json",
    }
    # Every backend file is a member of its own with a checksum.
    assert set(files.values()) <= set(manifest["files"])

    with zipfile.ZipFile(exported["archive_path"]) as members:
        index = json.loads(members.read(files["uploads.json"]))
        stored = {upload["source"]: members.read(files[upload["file"]]) for upload in index["uploads"]}
    # Each upload is kept as it was received.
    assert stored == {"ci/app": APP, "ci/libraries": LIBRARIES}
    by_source = {upload["source"]: upload for upload in index["uploads"]}
    assert by_source["ci/app"] == {
        "file": "uploads/0001.cdx.json",
        "key": "app@1",
        "source": "ci/app",
        "digest": f"sha256:{hashlib.sha256(APP).hexdigest()}",
        "size_bytes": len(APP),
        "uploader": "ci-app",
        "uploaded_at": "2026-12-01T08:00:00+00:00",
    }
    assert index["root_edits"] == [{
        "key": _created_root_key(shop.store),
        "name": "Libraries",
        "version": "2.0",
        "children": [_component_key(shop.store, "second")],
        "updated_by": "rita",
        "updated_at": "2026-12-03T10:00:00+00:00",
    }]
    # Nothing was asked of Dependency-Track, not even its project list.
    assert shop.remote.mock_calls == []


async def test_only_the_uploads_a_version_is_assembled_from_are_archived(shop):
    replaced = _raw([_library("first", "1.5")], root="app")
    shop.store.accept("shop", "1", "ci/app", replaced, uploader="ci-app", token_id="t")

    exported = await _export(shop)

    with zipfile.ZipFile(exported["archive_path"]) as members:
        uploads = [name for name in members.namelist() if "/direct/uploads/" in name]
        assert len(uploads) == 2
        assert replaced in [members.read(name) for name in uploads]
        assert APP not in [members.read(name) for name in uploads]


async def test_a_direct_project_without_versions_has_nothing_to_export(shop):
    shop.store.create_direct_project("empty", created_by="admin")
    with pytest.raises(ProjectArchiveValidationError, match=r"No project versions found for 'empty \(direct\)'"):
        await export_project_archive(shop.deps, shop.backends, project_name="direct:empty")
    # Its local name alone means the Dependency-Track project of that name.
    with pytest.raises(ProjectArchiveValidationError, match="No project versions found for 'shop'"):
        await export_project_archive(shop.deps, shop.backends, project_name="shop")


async def test_a_name_in_the_direct_namespace_never_means_a_dependency_track_project(shop):
    """A Dependency-Track project literally named ``direct:ghost`` cannot be
    archived by name (ADR 0026, decision 9)."""
    shop.remote.get_projects.return_value = [{"uuid": "remote-1", "name": "direct:ghost", "version": "1"}]
    with pytest.raises(ProjectArchiveValidationError, match=r"No project versions found for 'ghost \(direct\)'"):
        await export_project_archive(shop.deps, shop.backends, project_name="direct:ghost")
    assert shop.remote.mock_calls == []


# -- import: a deleted project comes back ----------------------------------------------


async def test_a_deleted_direct_project_is_restored_from_its_archive(shop):
    before = _state(shop.store)
    findings_before = await _findings(shop)
    key = await _assess(shop, "GHSA-first", "Archived assessment.")
    exported = await _export(shop)
    # Assessed again after the export: the import brings the archived text back.
    await _assess(shop, "GHSA-first", "Changed after the export.")
    await _delete_project(shop)
    assert await shop.direct.get_projects() == []

    preview = await preview_project_archive(
        shop.deps, shop.backends, archive_path=exported["archive_path"]
    )
    applied = await apply_project_archive(
        shop.deps, shop.backends, archive_path=exported["archive_path"],
        mode="create_missing", actor=SYSADMIN,
    )

    assert (preview["backend"], preview["creates_project"], preview["writes_to_source"]) \
        == ("direct", True, False)
    assert preview["versions"][0]["target_exists"] is False
    assert applied["project_name"] == "direct:shop"
    assert applied["summary"] == {
        "created": 1, "updated": 0, "skipped_existing": 0, "restored_assessments": 1,
        "queued_assessments": 0, "unmatched_assessments": 0, "ambiguous_assessments": 0,
    }
    # The same version: its UUID, what it is assembled from, and the assembly.
    assert applied["versions"][0]["target_uuid"] == shop.uuid
    assert _state(shop.store) == before
    findings = await _findings(shop)
    assert set(findings) == set(findings_before) == {"GHSA-first", "GHSA-second"}
    assert _key(shop, findings["GHSA-first"]) == key

    # The assessment is in mosa's record, its only copy, and was exported to
    # the direct backend, which reports it on the finding.
    record = shop.cache.assessment_outbox.get_overlay(key)
    assert "Archived assessment." in record["analysisDetails"]
    assert "Changed after the export." not in record["analysisDetails"]
    assert record["sync_status"] == "synced"
    assert shop.cache.assessment_outbox.list_pending() == []
    assert "Archived assessment." in findings["GHSA-first"]["analysis"]["analysisDetails"]
    assert findings["GHSA-second"]["analysis"].get("analysisState", "NOT_SET") == "NOT_SET"

    # The scheduler follows the version: its sync row names its backend.
    row = shop.cache.sync_state.row(shop.uuid)
    assert (row["backend"], row["product_name"], row["status"]) == ("direct", "direct:shop", "synced")

    # Dependency-Track was asked one thing: its project names, for the name
    # of the new project. No BOM and no assessment was sent to it.
    assert [call[0] for call in shop.remote.mock_calls] == ["get_projects"]
    shop.remote.update_analysis.assert_not_awaited()
    shop.remote.upload_bom.assert_not_awaited()


async def test_a_restored_upload_says_who_uploaded_it_and_that_an_archive_stored_it(shop):
    exported = await _export(shop)
    await _delete_project(shop)

    await apply_project_archive(
        shop.deps, shop.backends, archive_path=exported["archive_path"],
        mode="create_missing", actor=SYSADMIN,
    )

    with shop.store._transaction() as connection:
        rows = connection.execute(
            "SELECT uploader, token_id FROM sbom_uploads ORDER BY uploader"
        ).fetchall()
        [project] = connection.execute("SELECT name, created_by FROM direct_projects").fetchall()
    assert [tuple(row) for row in rows] == [("ci-app", "archive"), ("ci-libraries", "archive")]
    assert tuple(project) == ("shop", "sam")


async def test_the_scheduler_is_told_of_a_restored_direct_version(shop, tmp_path):
    told = []

    async def changed(project_uuid, user):
        told.append((project_uuid, user))

    exported = await _export(shop)
    await apply_project_archive(
        _deps(tmp_path, shop.cache, local_version_changed=changed), shop.backends,
        archive_path=exported["archive_path"], mode="update", actor=REVIEWER,
    )

    assert told == [(shop.uuid, "rita")]


# -- import: modes ------------------------------------------------------------------


async def test_create_missing_skips_an_existing_direct_version_and_update_replaces_it(shop):
    archived = _state(shop.store)
    exported = await _export(shop)
    # The version changes after the export: one upload is replaced, another
    # is added, and the root edit is reset.
    shop.store.reset_created_root("shop", "1", _created_root_key(shop.store))
    shop.store.accept("shop", "1", "ci/app", _raw([_library("first", "1.5")], root="app"),
                      uploader="ci-app", token_id="t")
    shop.store.accept("shop", "1", "ci/extra", _raw([_library("extra")], root="extra"),
                      uploader="ci-extra", token_id="t")
    changed = _state(shop.store)
    assert changed != archived

    # The project exists, so a reviewer who is no sysadmin may apply.
    skipped = await apply_project_archive(
        shop.deps, shop.backends, archive_path=exported["archive_path"],
        mode="create_missing", actor=REVIEWER,
    )
    assert skipped["summary"]["skipped_existing"] == 1
    assert skipped["versions"][0] == {
        "version": "1", "status": "skipped_existing", "target_uuid": shop.uuid, "assessment_result": None,
    }
    assert _state(shop.store) == changed

    updated = await apply_project_archive(
        shop.deps, shop.backends, archive_path=exported["archive_path"], mode="update", actor=REVIEWER,
    )
    assert (updated["summary"]["updated"], updated["summary"]["created"]) == (1, 0)
    assert _state(shop.store) == archived
    assert shop.remote.mock_calls == []


async def test_an_archive_the_store_refuses_leaves_the_existing_uploads_in_place(shop, tmp_path):
    exported = await _export(shop)
    invalid = b'{"bomFormat": "CycloneDX"}'
    member = "versions/0001-1/direct/uploads/0002.cdx.json"
    digest = hashlib.sha256(invalid).hexdigest()

    def repoint(manifest):
        manifest["files"][member] = {"sha256": digest, "size": len(invalid)}

    # The second upload is no valid SBOM. Its checksum and its digest in the
    # index are made to fit, so only the upload store can refuse it.
    with zipfile.ZipFile(exported["archive_path"]) as members:
        index_member = "versions/0001-1/direct/uploads.json"
        index = json.loads(members.read(index_member))
    index["uploads"][1]["digest"] = f"sha256:{digest}"
    index_bytes = json.dumps(index).encode("utf-8")

    def repoint_both(manifest):
        repoint(manifest)
        manifest["files"][index_member] = {
            "sha256": hashlib.sha256(index_bytes).hexdigest(), "size": len(index_bytes),
        }

    broken = _rewritten(
        exported["archive_path"], tmp_path / "broken.zip",
        manifest=repoint_both, members={member: invalid, index_member: index_bytes},
    )
    shop.store.accept("shop", "1", "ci/extra", _raw([_library("extra")], root="extra"),
                      uploader="ci-extra", token_id="t")
    sources_before = shop.store.list_sources("shop", "1")

    with pytest.raises(ArchiveRefused, match="was refused"):
        await apply_project_archive(
            shop.deps, shop.backends, archive_path=broken, mode="update", actor=REVIEWER
        )

    # Even the first accepted upload must not replace its previous revision.
    assert shop.store.list_sources("shop", "1") == sources_before


# -- import: rights -------------------------------------------------------------------


async def test_an_import_that_would_create_a_direct_project_needs_a_sysadmin(shop):
    exported = await _export(shop)
    await _delete_project(shop)

    preview = await preview_project_archive(
        shop.deps, shop.backends, archive_path=exported["archive_path"]
    )
    assert preview["creates_project"] is True
    assert any("only a sysadmin" in warning for warning in preview["warnings"])

    # A reviewer who is no sysadmin, and a caller that names nobody.
    for actor in ({"actor": REVIEWER}, {}):
        with pytest.raises(ProjectArchiveForbidden, match="only a sysadmin can create a project"):
            await apply_project_archive(
                shop.deps, shop.backends, archive_path=exported["archive_path"],
                mode="create_missing", **actor,
            )
    assert shop.store.list_direct_projects() == []
    # Refused before anything was asked or written.
    assert shop.remote.mock_calls == []

    applied = await apply_project_archive(
        shop.deps, shop.backends, archive_path=exported["archive_path"],
        mode="create_missing", actor=SYSADMIN,
    )
    assert applied["summary"]["created"] == 1
    assert shop.store.list_direct_projects() == ["shop"]


async def test_an_import_creates_no_direct_project_whose_full_name_dependency_track_holds(shop):
    """ADR 0026, decision 9, as when a direct project is created by hand."""
    exported = await _export(shop)
    await _delete_project(shop)
    arguments = {"archive_path": exported["archive_path"], "mode": "create_missing", "actor": SYSADMIN}

    shop.remote.get_projects.return_value = [{"name": "direct:shop", "version": "1", "uuid": "remote-1"}]
    with pytest.raises(ProjectArchiveValidationError, match="would then mean more than one project"):
        await apply_project_archive(shop.deps, shop.backends, **arguments)

    # Without the list the name cannot be checked: refused as well.
    shop.remote.get_projects.side_effect = RuntimeError("down")
    with pytest.raises(ProjectArchiveValidationError, match="unavailable"):
        await apply_project_archive(shop.deps, shop.backends, **arguments)

    assert shop.store.list_direct_projects() == []


# -- import: where an archive cannot go ---------------------------------------------


async def test_a_direct_archive_is_refused_where_it_cannot_go(shop, tmp_path):
    exported = await _export(shop)

    # A mosa without direct projects.
    for use in (preview_project_archive, apply_project_archive):
        arguments = {"mode": "update"} if use is apply_project_archive else {}
        with pytest.raises(ProjectArchiveValidationError, match="'direct', which this mosa does not have"):
            await use(shop.deps, ManagedBackends(shop.remote), archive_path=exported["archive_path"], **arguments)

    # As a Dependency-Track project: the manifest is made to name that backend.
    def name_dependency_track(manifest):
        manifest["source"]["backend"] = "dependency-track"

    relabelled = _rewritten(exported["archive_path"], tmp_path / "relabelled.zip", manifest=name_dependency_track)
    with pytest.raises(ProjectArchiveValidationError, match="can only be applied to the backend it came from"):
        await apply_project_archive(shop.deps, shop.backends, archive_path=relabelled, mode="update", actor=SYSADMIN)

    # Under a Dependency-Track name as well.
    def rename(manifest):
        name_dependency_track(manifest)
        manifest["project"]["name"] = manifest["source"]["project_name"] = "shop"

    renamed = _rewritten(exported["archive_path"], tmp_path / "renamed.zip", manifest=rename)
    shop.remote.find_project_by_name_version.return_value = None
    with pytest.raises(ArchiveRefused, match="only the archive of a Dependency-Track project"):
        await apply_project_archive(shop.deps, shop.backends, archive_path=renamed, mode="update", actor=SYSADMIN)
    shop.remote.upload_bom.assert_not_awaited()


async def test_a_dependency_track_archive_is_not_applied_to_a_direct_project(shop, tmp_path):
    """Its manifest is made to name the direct backend and a direct name."""
    exported = await _export(shop)

    def without_uploads(manifest):
        for entry in manifest["project"]["versions"]:
            del entry["backend_files"]

    stripped = _rewritten(exported["archive_path"], tmp_path / "stripped.zip", manifest=without_uploads)
    with pytest.raises(ArchiveRefused, match="only the archive of a direct project can be applied"):
        await apply_project_archive(shop.deps, shop.backends, archive_path=stripped, mode="update", actor=SYSADMIN)

    def plain_name(manifest):
        manifest["project"]["name"] = manifest["source"]["project_name"] = "shop"

    misnamed = _rewritten(exported["archive_path"], tmp_path / "misnamed.zip", manifest=plain_name)
    with pytest.raises(ProjectArchiveValidationError, match="belongs to the backend 'dependency-track'"):
        await apply_project_archive(shop.deps, shop.backends, archive_path=misnamed, mode="update", actor=SYSADMIN)

    assert shop.remote.mock_calls == []


# -- import: integrity ----------------------------------------------------------------


async def test_a_tampered_upload_fails_the_checksum(shop, tmp_path):
    exported = await _export(shop)
    member = "versions/0001-1/direct/uploads/0001.cdx.json"
    other = _raw([_library("backdoor")], root="app")
    tampered = _rewritten(exported["archive_path"], tmp_path / "tampered.zip", members={member: other})

    with pytest.raises(ProjectArchiveChecksumError, match=member):
        await preview_project_archive(shop.deps, shop.backends, archive_path=tampered)
    with pytest.raises(ProjectArchiveChecksumError, match=member):
        await apply_project_archive(shop.deps, shop.backends, archive_path=tampered, mode="update", actor=SYSADMIN)

    # With the manifest's checksum made to fit, the digest the index records
    # for the upload still does not.
    def repoint(manifest):
        manifest["files"][member] = {"sha256": hashlib.sha256(other).hexdigest(), "size": len(other)}

    refitted = _rewritten(
        exported["archive_path"], tmp_path / "refitted.zip", manifest=repoint, members={member: other}
    )
    before = _state(shop.store)
    with pytest.raises(ArchiveRefused, match="does not have the digest"):
        await apply_project_archive(shop.deps, shop.backends, archive_path=refitted, mode="update", actor=SYSADMIN)
    assert _state(shop.store) == before


async def test_an_invalid_upload_index_is_refused_before_anything_is_written(shop, tmp_path):
    exported = await _export(shop)
    member = "versions/0001-1/direct/uploads.json"
    with zipfile.ZipFile(exported["archive_path"]) as members:
        index = json.loads(members.read(member))
    before = _state(shop.store)

    def changed(change):
        document = json.loads(json.dumps(index))
        change(document)
        return json.dumps(document).encode("utf-8")

    def without_zone(document):
        document["uploads"][0]["uploaded_at"] = "2026-12-01T08:00:00"

    def missing_file(document):
        document["uploads"][1]["file"] = "uploads/0009.cdx.json"

    def other_schema(document):
        document["schema"] = "mosa.direct-version/2"

    for number, (change, reason) in enumerate((
        (without_zone, "names no time zone"),
        (missing_file, "does not hold the file uploads/0009.cdx.json"),
        (other_schema, "unknown schema"),
        (lambda document: document.pop("root_edits"), "root_edits"),
        (lambda document: document["uploads"].clear(), "lists no upload"),
    )):
        data = changed(change)

        def repoint(manifest, data=data):
            manifest["files"][member] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}

        broken = _rewritten(
            exported["archive_path"], tmp_path / f"index-{number}.zip", manifest=repoint, members={member: data}
        )
        with pytest.raises(ArchiveRefused, match=reason):
            await apply_project_archive(shop.deps, shop.backends, archive_path=broken, mode="update", actor=REVIEWER)
        assert _state(shop.store) == before


async def test_a_backend_file_outside_the_checksums_is_refused(shop, tmp_path):
    exported = await _export(shop)

    def unlist(manifest):
        del manifest["files"]["versions/0001-1/direct/uploads/0001.cdx.json"]

    unchecked = _rewritten(exported["archive_path"], tmp_path / "unchecked.zip", manifest=unlist)
    with pytest.raises(ProjectArchiveValidationError, match="unchecked backend file"):
        load_project_archive(unchecked)


# -- export mode ------------------------------------------------------------------------


async def test_export_mode_disabled_does_not_block_a_direct_import(shop, monkeypatch):
    """Nothing leaves mosa. The same mode blocks an import into Dependency-Track
    (``test_disabled_export_allows_archive_preview_and_blocks_restore``)."""
    key = await _assess(shop, "GHSA-first", "Archived assessment.")
    exported = await _export(shop)
    await _assess(shop, "GHSA-first", "Changed after the export.")
    monkeypatch.setenv("MOSA_EXPORT_MODE", "disabled")

    applied = await apply_project_archive(
        shop.deps, shop.backends, archive_path=exported["archive_path"], mode="update", actor=REVIEWER,
    )

    assert (applied["summary"]["updated"], applied["summary"]["restored_assessments"]) == (1, 1)
    record = shop.cache.assessment_outbox.get_overlay(key)
    assert "Archived assessment." in record["analysisDetails"]
    assert record["sync_status"] == "synced"
    assert shop.remote.mock_calls == []


# -- snapshots ---------------------------------------------------------------------------


async def test_a_snapshot_includes_the_direct_projects(shop, monkeypatch):
    monkeypatch.delenv("MOSA_PROJECT_ARCHIVE_INCLUDE", raising=False)
    # The stored Dependency-Track list names one project. Dependency-Track
    # does not answer, which fails that project only.
    monkeypatch.setattr(
        shop.cache, "get_cached_project_versions",
        lambda: [{"uuid": "remote-1", "name": "Remote", "version": "1"}],
    )
    shop.remote.get_projects.side_effect = RuntimeError("down")

    results = await run_project_archive_snapshot_once(shop.deps, shop.backends)

    assert [(result["project_name"], result["status"]) for result in results] \
        == [("Remote", "error"), ("direct:shop", "success")]
    snapshot = load_project_archive(results[1]["archive_path"])
    assert snapshot["manifest"]["reason"] == "snapshot"
    assert snapshot["manifest"]["source"]["backend"] == "direct"


async def test_a_snapshot_takes_included_projects_by_their_full_name(shop, monkeypatch):
    monkeypatch.setenv("MOSA_PROJECT_ARCHIVE_INCLUDE", "direct:shop, dt:Remote")
    results = await run_project_archive_snapshot_once(shop.deps, shop.backends)
    # ``dt:Remote`` is the Dependency-Track project ``Remote``, which the
    # stand-in does not have.
    assert [(result["project_name"], result["status"]) for result in results] \
        == [("direct:shop", "success"), ("Remote", "error")]


# -- supporting evidence -----------------------------------------------------------------


async def test_the_evidence_of_a_direct_project_is_archived_under_its_full_name(shop, tmp_path):
    finding = (await _findings(shop))["GHSA-first"]
    target = finding_key(shop.uuid, finding)
    targets = [{
        "finding_uuid": target, "project_version": "1", "project_uuid": shop.uuid,
        "component": "first", "component_uuid": finding["component"]["uuid"],
        "vulnerability_uuid": finding["vulnerability"]["uuid"],
    }]
    source = CodeEvidenceStore(path_provider=lambda: str(tmp_path / "source.sqlite"))
    record, _created = source.add(
        project_name="direct:shop", vuln_id="GHSA-first", vuln_ids=["GHSA-first"], scope="findings",
        targets=targets, author_username="alice", token_id="token", agent_label="triage",
        **normalize_evidence_input(
            title="Staging check", body_markdown="Observed.", assessment_summary="Reachable."
        ),
    )
    # Evidence of the Dependency-Track project of the same local name stays out.
    source.add(
        project_name="shop", vuln_id="GHSA-first", vuln_ids=["GHSA-first"], scope="findings",
        targets=targets, author_username="alice", token_id="token", agent_label="triage",
        **normalize_evidence_input(title="Other", body_markdown="Other.", assessment_summary="Other."),
    )

    exported = await export_project_archive(
        _deps(tmp_path, shop.cache, code_evidence_store=source), shop.backends, project_name="direct:shop"
    )
    archived = load_project_archive(exported["archive_path"])["evidence"]
    assert archived["project_name"] == "direct:shop"
    assert [item["row"]["evidence_id"] for item in archived["records"]] == [record["evidence_id"]]

    destination = CodeEvidenceStore(path_provider=lambda: str(tmp_path / "target.sqlite"))
    applied = await apply_project_archive(
        _deps(tmp_path, shop.cache, code_evidence_store=destination), shop.backends,
        archive_path=exported["archive_path"], mode="update", actor=REVIEWER,
    )

    assert applied["evidence_result"]["added"] == 1
    assert applied["evidence_result"]["unmatched_target_findings"] == []
    restored = destination.get(record["evidence_id"])
    assert restored["project_name"] == "direct:shop"
    # The same instance: the finding has the key it had, so nothing was remapped.
    assert restored["targets"][0]["finding_uuid"] == target
    assert "archive_source" not in restored["targets"][0]


# -- the wired application -----------------------------------------------------------------


class _ClientContext:
    """Stands in for ``DTClient(...)`` as an archive task opens it."""

    def __init__(self, mock):
        self._mock = mock

    async def __aenter__(self):
        return self._mock

    async def __aexit__(self, *exc):
        return False


@pytest.fixture
def application(client, mock_dt_client, tmp_path, monkeypatch):
    """The application as ``main.py`` wires it, with the direct project
    "shop" 1 in its upload store. ``sam`` is the sysadmin, everybody is a
    reviewer, and export mode is ``disabled``."""
    monkeypatch.setenv("MOSA_PROJECT_ARCHIVE_PATH", str(tmp_path / "archives"))
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "sam")
    monkeypatch.setenv("MOSA_EXPORT_MODE", "disabled")
    store = main.sbom_upload_store
    store.reset(path=str(tmp_path / "uploads.sqlite"))
    _with_advisories(main.advisory_index)
    with (
        patch.object(main, "DTClient", lambda *args, **kwargs: _ClientContext(mock_dt_client)),
        patch("mosa.main.get_user_role", return_value="REVIEWER"),
    ):
        store.create_direct_project("shop", created_by="sam")
        store.accept("shop", "1", "ci/app", APP, uploader="ci-app", token_id="t")
        try:
            yield SimpleNamespace(client=client, store=store, remote=mock_dt_client)
        finally:
            store.reset(path=None)


def _as(user):
    main.app.dependency_overrides[main.get_current_user] = lambda: user


def _finished(client, task_id):
    """The archive task, once it has ended."""
    task = {}
    for _ in range(400):
        task = client.get(f"/api/project-archives/tasks/{task_id}").json()
        if task.get("status") in ("completed", "failed"):
            break
        time.sleep(0.05)
    return task


def _previewed_upload(client, archive):
    response = client.post("/api/project-archives/imports", files={"file": ("shop.zip", archive)})
    assert response.status_code == 200, response.text
    return _finished(client, response.json()["task_id"])


def test_the_application_exports_and_restores_a_direct_project(application):
    client, store = application.client, application.store
    uuid = direct_project_uuid("shop", "1")

    _as("rita")
    started = client.post("/api/project-archives/exports", json={"project_name": "direct:shop"})
    assert started.status_code == 200, started.text
    exported = _finished(client, started.json()["task_id"])
    assert exported["status"] == "completed", exported
    assert exported["log"][1] == "Collecting project data..."
    archive = client.get(f"/api/project-archives/tasks/{exported['id']}/download").content

    # What ``DELETE /api/direct/projects/shop`` does.
    store.delete_direct_project("shop")
    client.portal.call(main.cache_manager.forget_project_version, uuid)

    # rita is a reviewer and no sysadmin: she sees what applying would do and cannot do it.
    preview = _previewed_upload(client, archive)
    assert preview["status"] == "completed", preview
    result = preview["result"]
    assert (result["backend"], result["creates_project"], result["writes_to_source"]) == ("direct", True, False)
    refused = client.post(f"/api/project-archives/imports/{preview['id']}/apply", json={})
    assert refused.status_code == 403
    assert "only a sysadmin can create a project" in refused.json()["detail"]
    assert store.list_direct_projects() == []

    # sam is the sysadmin. Export mode ``disabled`` does not block the import.
    _as("sam")
    preview = _previewed_upload(client, archive)
    started = client.post(f"/api/project-archives/imports/{preview['id']}/apply", json={"mode": "create_missing"})
    assert started.status_code == 200, started.text
    applied = _finished(client, started.json()["task_id"])
    assert applied["status"] == "completed", applied
    assert applied["result"]["summary"]["created"] == 1
    assert applied["result"]["versions"][0]["target_uuid"] == uuid

    assert store.list_direct_projects() == ["shop"]
    [source] = store.list_sources("shop", "1")
    assert (source["source"], source["uploader"]) == ("ci/app", "ci-app")
    # The restored version is listed and has its finding again.
    statistics = client.get("/api/statistics", params={"name": "direct:shop"})
    assert statistics.json()["version_counts"] == {"1": 1}
    # Dependency-Track got no BOM and no assessment.
    application.remote.upload_bom.assert_not_awaited()
    application.remote.update_analysis.assert_not_awaited()
