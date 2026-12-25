import json
import zipfile
from pathlib import Path

import pytest

from mosa.project_archive_reader import ProjectArchiveVersionError, load_project_archive
from mosa.project_archive_services import (
    ARCHIVE_SCHEMA_VERSION,
    ProjectArchiveChecksumError,
    ProjectArchiveServiceDeps,
    ProjectArchiveValidationError,
    _checked_evidence,
    apply_project_archive,
    export_project_archive,
    list_project_archives,
    preview_project_archive,
)
from mosa.project_backends import ManagedBackends
from mosa.source_write_policy import SourceWritesDisabled

PROJECT = {
    "uuid": "source-project-1",
    "name": "ArchiveApp",
    "version": "1.0.0",
    "classifier": "APPLICATION",
}
SOURCE_COMPONENT = {
    "uuid": "source-component-1",
    "name": "library-a",
    "version": "1.2.3",
    "purl": "pkg:maven/example/library-a@1.2.3",
}
SOURCE_VULNERABILITY = {
    "uuid": "source-vuln-1",
    "vulnId": "CVE-2026-0001",
    "name": "CVE-2026-0001",
    "aliases": [{"ghsa": "GHSA-abcd-1234"}],
}
SOURCE_ANALYSIS = {
    "analysisState": "NOT_AFFECTED",
    "analysisDetails": "Restored assessment",
    "analysisJustification": "CODE_NOT_PRESENT",
    "isSuppressed": True,
    "analysisComments": [{"comment": "historical comment", "timestamp": 1}],
}
SOURCE_FINDING = {
    "uuid": "source-finding-1",
    "matrix": "source-project-1:source-component-1:source-vuln-1",
    "component": SOURCE_COMPONENT,
    "vulnerability": SOURCE_VULNERABILITY,
    "analysis": SOURCE_ANALYSIS,
}
SOURCE_BOM = {
    "bomFormat": "CycloneDX",
    "metadata": {"component": {"uuid": "source-project-1", "bom-ref": "root"}},
    "components": [
        {
            **SOURCE_COMPONENT,
            "bom-ref": "pkg:maven/example/library-a@1.2.3",
        }
    ],
    "dependencies": [],
}


class FakeCacheManager:
    """Holds the archived project. Any other version is read from its
    backend, as the real cache manager reads a version it has not stored."""

    def __init__(self):
        self.saved_payloads = []
        self.queued_payloads = []

    async def get_projects(self, _client, name):
        return [PROJECT] if name == PROJECT["name"] else []

    async def get_vulnerabilities(self, backend, project_uuid, refresh=False):
        if project_uuid == PROJECT["uuid"]:
            return [SOURCE_FINDING]
        return await backend.get_vulnerabilities(project_uuid)

    async def get_project_vulnerabilities(self, _client, _project_uuid, refresh=False):
        return [SOURCE_VULNERABILITY]

    async def get_bom(self, backend, project_uuid, refresh=False):
        if project_uuid == PROJECT["uuid"]:
            return SOURCE_BOM
        return await backend.get_bom(project_uuid)

    async def get_analysis(
        self,
        _client,
        project_uuid,
        component_uuid,
        vulnerability_uuid,
        refresh=False,
    ):
        assert project_uuid == PROJECT["uuid"]
        assert component_uuid == SOURCE_COMPONENT["uuid"]
        assert vulnerability_uuid == SOURCE_VULNERABILITY["uuid"]
        return SOURCE_ANALYSIS

    def _save_local_analysis(self, payload):
        self.saved_payloads.append(payload)

    async def queue_analysis_update(self, payload, replace=False):
        self.queued_payloads.append(payload)
        return "queued"

    async def refresh_project(self, _project_uuid, _client):
        return None

    def get_cached_project_versions(self):
        return [PROJECT]


class FakeLogger:
    def debug(self, *args, **kwargs):
        return None

    def warning(self, *args, **kwargs):
        return None


class FakeExportClient:
    base_url = "http://dependency-track.example"


class FakeRestoreClient:
    base_url = "http://dependency-track.example"

    def __init__(self, *, existing=False, fail_update=False):
        self.existing = existing
        self.fail_update = fail_update
        self.uploads = []
        self.updated_payloads = []
        self.target_project = {
            "uuid": "target-project-1",
            "name": PROJECT["name"],
            "version": PROJECT["version"],
        }
        self.target_finding = {
            "uuid": "target-finding-1",
            "component": {
                **SOURCE_COMPONENT,
                "uuid": "target-component-1",
            },
            "vulnerability": {
                **SOURCE_VULNERABILITY,
                "uuid": "target-vuln-1",
            },
        }

    async def find_project_by_name_version(self, _name, _version):
        return self.target_project if self.existing else None

    async def upload_bom(self, bom, **kwargs):
        self.uploads.append({"bom": bom, **kwargs})
        self.existing = True
        return {"token": "token"}

    async def wait_for_project_version(self, _name, _version):
        return self.target_project

    async def wait_for_project_findings(self, _project_uuid, expected_min_findings=0):
        return [self.target_finding]

    async def get_vulnerabilities(self, _project_uuid, cve=None):
        return [self.target_finding]

    async def get_bom(self, _project_uuid):
        return SOURCE_BOM

    async def update_analysis(self, **payload):
        if self.fail_update:
            raise RuntimeError("offline")
        self.updated_payloads.append(payload)
        return {"status": "updated"}


def make_deps(tmp_path: Path, cache=None):
    return ProjectArchiveServiceDeps(
        cache_manager=cache or FakeCacheManager(),
        logger=FakeLogger(),
        sort_projects_by_version=lambda versions: versions,
        version="1.2.3",
        build_commit="abc123",
        archive_path_provider=lambda: str(tmp_path),
    )


async def create_archive(tmp_path: Path, cache=None):
    deps = make_deps(tmp_path, cache=cache)
    result = await export_project_archive(
        deps,
        ManagedBackends(FakeExportClient()),
        project_name=PROJECT["name"],
        refresh=True,
        created_by="reviewer",
    )
    return deps, result


@pytest.mark.asyncio
async def test_export_project_archive_contains_manifest_and_version_files(tmp_path, monkeypatch):
    _deps, result = await create_archive(tmp_path)
    from mosa.bundle_io import ZipBundleReader

    reads = []
    read = ZipBundleReader.read_bytes
    with monkeypatch.context() as patch:
        patch.setattr(ZipBundleReader, "read_bytes",
                      lambda reader, name: reads.append(name) or read(reader, name))
        assert list_project_archives(str(Path(result["archive_path"]).parent))[0]["version_count"] == 1
        assert reads == ["manifest.json"]

    archive = load_project_archive(result["archive_path"])

    manifest = archive["manifest"]
    assert manifest["schema_version"] == ARCHIVE_SCHEMA_VERSION
    assert manifest["mosa"]["version"] == "1.2.3"
    assert manifest["source"]["project_name"] == PROJECT["name"]
    assert len(archive["versions"]) == 1
    version = archive["versions"][0]
    assert version["project"]["uuid"] == PROJECT["uuid"]
    assert version["bom"]["components"][0]["name"] == SOURCE_COMPONENT["name"]
    assert version["findings"][0]["vulnerability"]["vulnId"] == "CVE-2026-0001"
    assert version["assessments"][0]["analysis"]["analysisDetails"] == (
        "Restored assessment"
    )
    assert "analysisComments" not in version["assessments"][0]["analysis"]
    assert "analysis_comments" not in version["assessments"][0]["analysis"]

    monkeypatch.setattr("mosa.project_archive_reader.MAX_RECORD", 1)
    with pytest.raises(ProjectArchiveValidationError, match="version exceeds"):
        load_project_archive(result["archive_path"])

    original = Path(result["archive_path"])
    before = original.read_bytes()
    monkeypatch.setattr("mosa.project_archive_services._utc_now_iso", lambda _: result["created_at"])
    with pytest.raises(ProjectArchiveValidationError):
        await create_archive(tmp_path)
    assert original.read_bytes() == before
    assert not list(tmp_path.glob(".tmp-*"))


@pytest.mark.asyncio
async def test_export_project_archive_can_write_diffable_expanded_tree(
    tmp_path,
    monkeypatch,
):
    expanded_base = tmp_path / "git-tree"
    monkeypatch.setenv("MOSA_PROJECT_ARCHIVE_EXPANDED_ENABLED", "true")
    monkeypatch.setenv("MOSA_PROJECT_ARCHIVE_EXPANDED_PATH", str(expanded_base))

    _deps, result = await create_archive(tmp_path)

    expanded_path = Path(result["expanded_path"])
    assert expanded_path.parent == expanded_base
    assert expanded_path.is_dir()
    assert (expanded_path / "versions" / "0001-1.0.0" / "bom.json").is_file()
    assert not list(expanded_path.glob("*.zip"))

    manifest = (expanded_path / "manifest.json").read_text()
    assert "created_at" not in manifest
    assert "build_commit" not in manifest
    assert ARCHIVE_SCHEMA_VERSION in manifest

    rebuilt_archive = tmp_path / "rebuilt-from-tree.zip"
    with zipfile.ZipFile(rebuilt_archive, "w") as archive:
        for path in expanded_path.rglob("*"):
            if path.is_file():
                archive.write(path, path.relative_to(expanded_path).as_posix())
    rebuilt = load_project_archive(str(rebuilt_archive))
    assert rebuilt["versions"][0]["project"]["name"] == PROJECT["name"]


@pytest.mark.asyncio
async def test_load_project_archive_rejects_checksum_mismatch(tmp_path):
    _deps, result = await create_archive(tmp_path)
    original = Path(result["archive_path"])
    corrupted = tmp_path / "corrupted.zip"

    with zipfile.ZipFile(original, "r") as source, zipfile.ZipFile(
        corrupted,
        "w",
    ) as target:
        for name in source.namelist():
            data = source.read(name)
            if name.endswith("/findings.json"):
                data = b"[]\n"
            target.writestr(name, data)

    with pytest.raises(ProjectArchiveChecksumError):
        load_project_archive(str(corrupted))


def test_load_project_archive_rejects_unsafe_member_path(tmp_path):
    archive_path = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("../evil.json", "{}")
        archive.writestr("manifest.json", "{}")

    with pytest.raises(ProjectArchiveValidationError):
        load_project_archive(str(archive_path))


@pytest.mark.asyncio
async def test_disabled_export_allows_archive_preview_and_blocks_restore(tmp_path, monkeypatch):
    monkeypatch.setenv("MOSA_EXPORT_MODE", "disabled")
    deps, result = await create_archive(tmp_path)
    client = FakeRestoreClient(existing=True)

    preview = await preview_project_archive(
        deps,
        ManagedBackends(client),
        archive_path=result["archive_path"],
    )

    assert preview["project_name"] == PROJECT["name"]
    assert preview["versions"][0]["target_exists"] is True
    assert preview["versions"][0]["restorable_assessment_count"] == 1
    with pytest.raises(SourceWritesDisabled):
        await apply_project_archive(
            deps, ManagedBackends(client), archive_path=result["archive_path"], mode="update"
        )
    assert client.uploads == []
    assert client.updated_payloads == []


@pytest.mark.asyncio
async def test_apply_project_archive_creates_missing_and_restores_assessment(tmp_path):
    cache = FakeCacheManager()
    deps, result = await create_archive(tmp_path, cache=cache)
    client = FakeRestoreClient(existing=False)

    applied = await apply_project_archive(
        deps,
        ManagedBackends(client),
        archive_path=result["archive_path"],
        mode="create_missing",
    )

    assert applied["summary"]["created"] == 1
    assert applied["summary"]["restored_assessments"] == 1
    assert client.uploads[0]["project_name"] == PROJECT["name"]
    assert client.updated_payloads == [
        {
            "project_uuid": "target-project-1",
            "component_uuid": "target-component-1",
            "vulnerability_uuid": "target-vuln-1",
            "state": "NOT_AFFECTED",
            "details": "Restored assessment",
            "justification": "CODE_NOT_PRESENT",
            "suppressed": True,
            # Read from the text; this one names none.
            "response": None,
            # The archive restores no comment.
            "comment": None,
        }
    ]
    assert cache.saved_payloads == [
        {key: value for key, value in payload.items() if key not in ("response", "comment")}
        for payload in client.updated_payloads
    ]


@pytest.mark.asyncio
async def test_a_restored_assessment_takes_its_response_from_the_text(
    tmp_path, monkeypatch
):
    """The archive holds Dependency-Track's analysis. The response mosa
    recorded is in its text; the field of its own beside it is not read."""
    monkeypatch.setitem(
        SOURCE_ANALYSIS,
        "analysisDetails",
        "[Response: UPDATE]\n\n--- [Team: General] [State: NOT_AFFECTED] "
        "[Assessed By: rita] [Justification: NOT_SET] ---\nRestored assessment",
    )
    monkeypatch.setitem(SOURCE_ANALYSIS, "analysisResponse", "ROLLBACK")
    deps, result = await create_archive(tmp_path)
    client = FakeRestoreClient(existing=False)

    await apply_project_archive(
        deps, ManagedBackends(client), archive_path=result["archive_path"], mode="create_missing"
    )

    [payload] = client.updated_payloads
    assert payload["response"] == "UPDATE"
    assert payload["details"].startswith("[Response: UPDATE]")


@pytest.mark.asyncio
async def test_apply_project_archive_create_missing_skips_existing_versions(tmp_path):
    deps, result = await create_archive(tmp_path)
    client = FakeRestoreClient(existing=True)

    applied = await apply_project_archive(
        deps,
        ManagedBackends(client),
        archive_path=result["archive_path"],
        mode="create_missing",
    )

    assert applied["summary"]["skipped_existing"] == 1
    assert client.uploads == []
    assert client.updated_payloads == []


@pytest.mark.asyncio
async def test_apply_project_archive_update_touches_existing_versions(tmp_path):
    deps, result = await create_archive(tmp_path)
    client = FakeRestoreClient(existing=True)

    applied = await apply_project_archive(
        deps,
        ManagedBackends(client),
        archive_path=result["archive_path"],
        mode="update",
    )

    assert applied["summary"]["updated"] == 1
    assert client.uploads[0]["project_uuid"] == "target-project-1"
    assert applied["summary"]["restored_assessments"] == 1


@pytest.mark.asyncio
async def test_project_archive_preserves_files_and_origin_when_finding_ids_change(tmp_path):
    from dataclasses import replace

    from mosa.code_evidence_services import CodeEvidenceStore, normalize_evidence_input
    source = CodeEvidenceStore(path_provider=lambda: str(tmp_path / 'source.sqlite'))
    record, _ = source.add(project_name='ArchiveApp', vuln_id='CVE-2026-0001', vuln_ids=['CVE-2026-0001'], scope='findings', targets=[{
        'finding_uuid':'source-finding-1', 'project_version':'1.0.0', 'project_uuid':'source-project-1',
        'component':'library-a', 'component_uuid':'source-component-1', 'vulnerability_uuid':'source-vuln-1',
    }], author_username='alice', token_id='token', agent_label='triage', **normalize_evidence_input(title='Staging check', body_markdown='Observed memory growth.', assessment_summary='Authenticated input reaches the parser.'))
    attachment = source.add_attachment(record['evidence_id'], filename='report.md', content=b'Observed result', uploaded_by='alice')
    source.record_application(evidence_id=record['evidence_id'], finding_uuid='source-finding-1', team='Core', assessment_revision=7, status='applied', applied_by='alice')
    deps = replace(make_deps(tmp_path), code_evidence_store=source)
    archive = await export_project_archive(deps, ManagedBackends(FakeExportClient()), project_name='ArchiveApp')
    loaded = load_project_archive(archive['archive_path'])
    assert loaded['evidence']['records'][0]['row']['evidence_id'] == record['evidence_id']
    destination = CodeEvidenceStore(path_provider=lambda: str(tmp_path / 'target.sqlite'))
    with pytest.raises(ProjectArchiveValidationError, match='another project'):
        await _checked_evidence(replace(deps, code_evidence_store=destination), loaded['evidence'], 'OtherApp')
    restored = await apply_project_archive(replace(deps, code_evidence_store=destination), ManagedBackends(FakeRestoreClient()), archive_path=archive['archive_path'], mode='create_missing')
    assert restored['evidence_result']['added'] == 1
    assert destination.download_attachment(record['evidence_id'], attachment['attachment_id'])[1] == b'Observed result'
    target = destination.get(record['evidence_id'])['targets'][0]
    assert target['finding_uuid'] == 'target-finding-1'
    assert target['archive_source']['finding_uuid'] == 'source-finding-1'
    assert destination.list_applications([record['evidence_id']])[0]['finding_uuid'] == 'source-finding-1'
    again = await apply_project_archive(replace(deps, code_evidence_store=destination), ManagedBackends(FakeRestoreClient()), archive_path=archive['archive_path'], mode='update')
    assert again['evidence_result']['added'] == 0


# -- the format across versions of mosa and across backends ------------------------


def _with_manifest(archive_path, target: Path, change) -> str:
    """A copy of the archive whose manifest was changed by ``change``."""
    with zipfile.ZipFile(archive_path) as source, zipfile.ZipFile(target, "w") as copy:
        for name in source.namelist():
            data = source.read(name)
            if name == "manifest.json":
                manifest = json.loads(data)
                change(manifest)
                data = json.dumps(manifest).encode("utf-8")
            copy.writestr(name, data)
    return str(target)


@pytest.mark.asyncio
async def test_a_dependency_track_archive_keeps_its_schema_and_names_its_backend(tmp_path):
    _deps, result = await create_archive(tmp_path)

    manifest = result["manifest"]
    # The schema every mosa since v2 reads; the backend is an added field.
    assert manifest["schema_version"] == ARCHIVE_SCHEMA_VERSION == "mosa.project-archive/v2"
    assert manifest["source"] == {
        "backend": "dependency-track",
        "project_name": PROJECT["name"],
        "dependency_track_url": "http://dependency-track.example",
    }
    # Dependency-Track rebuilds a version from its BOM: no files of its own.
    assert "backend_files" not in manifest["project"]["versions"][0]
    assert sorted(manifest["files"]) == [
        f"versions/0001-1.0.0/{name}.json"
        for name in ("assessments", "bom", "findings", "project", "vulnerabilities")
    ]


@pytest.mark.asyncio
async def test_an_archive_written_before_backends_were_named_previews_and_applies(tmp_path):
    """Such a manifest names no backend. It came from Dependency-Track."""
    cache = FakeCacheManager()
    deps, result = await create_archive(tmp_path, cache=cache)

    def as_before(manifest):
        del manifest["source"]["backend"]

    older = _with_manifest(result["archive_path"], tmp_path / "older.zip", as_before)
    client = FakeRestoreClient(existing=False)

    preview = await preview_project_archive(deps, ManagedBackends(client), archive_path=older)
    applied = await apply_project_archive(
        deps, ManagedBackends(client), archive_path=older, mode="create_missing"
    )

    assert (preview["backend"], preview["creates_project"], preview["writes_to_source"]) \
        == ("dependency-track", False, True)
    assert preview["warnings"] == []
    assert (applied["summary"]["created"], applied["summary"]["restored_assessments"]) == (1, 1)
    assert client.uploads[0]["project_name"] == PROJECT["name"]
    assert client.updated_payloads[0]["details"] == "Restored assessment"


@pytest.mark.asyncio
async def test_an_archive_of_a_backend_this_mosa_lacks_or_of_a_later_schema_is_refused(tmp_path):
    deps, result = await create_archive(tmp_path)
    client = FakeRestoreClient(existing=False)

    def from_elsewhere(manifest):
        manifest["source"]["backend"] = "cybeats"

    foreign = _with_manifest(result["archive_path"], tmp_path / "foreign.zip", from_elsewhere)
    with pytest.raises(ProjectArchiveValidationError, match="'cybeats', which this mosa does not have"):
        await preview_project_archive(deps, ManagedBackends(client), archive_path=foreign)
    with pytest.raises(ProjectArchiveValidationError, match="'cybeats', which this mosa does not have"):
        await apply_project_archive(deps, ManagedBackends(client), archive_path=foreign, mode="update")

    def later(manifest):
        manifest["schema_version"] = "mosa.project-archive/v4"

    newer = _with_manifest(result["archive_path"], tmp_path / "newer.zip", later)
    with pytest.raises(ProjectArchiveVersionError, match="Unsupported project archive schema"):
        await preview_project_archive(deps, ManagedBackends(client), archive_path=newer)
    assert client.uploads == []
