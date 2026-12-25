"""The project archive: export, import preview, import apply and snapshots.

An archive holds one project of one backend: every selected version with
its project entry, BOM, findings, vulnerability records and assessments, the
supporting evidence, and what the backend adds to rebuild a version exactly.

The service is the same for every backend. It finds the backend of a
project from the namespace of its full name (export) or from the archive's
manifest (import), reads and stores versions through the cache manager, and
asks the backend only for what the backend alone can do
(``ports.ProjectArchiveBackend``).
"""

import asyncio
import copy
import hashlib
import json
import os
import re
import shutil
import tempfile
import zipfile
from collections.abc import Callable
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, BinaryIO, Literal

from fastapi.concurrency import contextmanager_in_threadpool
from starlette.concurrency import run_in_threadpool

from .assessment_model import with_analysis_response
from .bundle_io import (
    ZipBundleWriter,
    assert_safe_member_name,
    atomic_output,
    stable_json_bytes,
)
from .finding_keys import finding_key
from .ports import ArchivedVersion, ArchiveFile, ProjectArchiveBackend
from .project_archive_reader import (
    ARCHIVE_FILE_SUFFIX,
    ARCHIVE_MAX_TOTAL_UNCOMPRESSED,
    ARCHIVE_SCHEMA_VERSION,
    BACKEND_ARCHIVE_SCHEMA_VERSION,
    BACKEND_FILES,
    EVIDENCE,
    MAX_RECORD,
    VERSION_FIELDS,
    ProjectArchiveChecksumError,
    ProjectArchiveForbidden,
    ProjectArchiveReader,
    ProjectArchiveValidationError,
    backend_members,
    read_manifest,
    validate_layout,
)
from .project_backends import ManagedBackends, with_direct_versions
from .project_names import canonical_project_name, project_text
from .source_write_policy import require_source_writes


@dataclass(frozen=True)
class ProjectArchiveServiceDeps:
    cache_manager: Any
    logger: Any
    sort_projects_by_version: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]
    version: str
    build_commit: str
    archive_path_provider: Callable[[], str]
    code_evidence_store: Any = None
    # Tells the sync scheduler that a version of a local backend was restored
    # (``SourceSync.local_version_changed``): project version UUID and user.
    # The scheduler announces the version to the browsers, as after an upload.
    local_version_changed: Callable[[str, str], Any] | None = None
    now_provider: Callable[[], datetime] = lambda: datetime.now(UTC)
    sleep: Callable[[float], Any] = asyncio.sleep


def get_project_archive_path() -> str:
    return os.getenv("MOSA_PROJECT_ARCHIVE_PATH", "data/project_archives")


def project_archive_expanded_exports_enabled() -> bool:
    return os.getenv("MOSA_PROJECT_ARCHIVE_EXPANDED_ENABLED", "false").lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def get_project_archive_expanded_path() -> str:
    return os.getenv("MOSA_PROJECT_ARCHIVE_EXPANDED_PATH", "data/project_archives_git")


def project_archive_snapshots_enabled() -> bool:
    return os.getenv("MOSA_PROJECT_ARCHIVE_SNAPSHOT_ENABLED", "false").lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def get_project_archive_interval_seconds() -> int:
    value = os.getenv("MOSA_PROJECT_ARCHIVE_INTERVAL_SECONDS", "86400")
    try:
        return max(60, int(value))
    except ValueError:
        return 86400


def get_project_archive_retention_count() -> int:
    value = os.getenv("MOSA_PROJECT_ARCHIVE_RETENTION_COUNT", "30")
    try:
        return max(1, int(value))
    except ValueError:
        return 30


def get_project_archive_include_names() -> list[str]:
    """The full names of the projects a snapshot archives; empty for all.
    ``dt:<name>`` is read as ``<name>``, as everywhere a project name comes
    in (ADR 0026)."""
    raw = os.getenv("MOSA_PROJECT_ARCHIVE_INCLUDE", "")
    return [canonical_project_name(item.strip()) for item in raw.split(",") if item.strip()]


def _utc_now_iso(now_provider: Callable[[], datetime]) -> str:
    now = now_provider()
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    return now.astimezone(UTC).isoformat()


def _safe_filename(value: str) -> str:
    normalized = re.sub(r"[^A-Za-z0-9_.-]+", "_", value.strip())
    return normalized.strip("._") or "project"


def _safe_project_tree_name(project_name: str) -> str:
    digest = hashlib.sha256(project_name.encode("utf-8")).hexdigest()[:12]
    return f"{_safe_filename(project_name)}-{digest}"


@contextmanager
def _archive_output(path: str):
    with atomic_output(path, mode=0o600) as handle, ZipBundleWriter(handle) as writer:
        yield writer


def _write_documents(writer: ZipBundleWriter, documents: dict[str, Any]) -> None:
    """Serialize and compress one member at a time in the worker thread."""
    total = sum(member.bytes for member in writer.members)
    size = 0
    for name, value in documents.items():
        data = stable_json_bytes(value)
        size += len(data)
        if size > MAX_RECORD or total + size > ARCHIVE_MAX_TOTAL_UNCOMPRESSED:
            raise ProjectArchiveValidationError("Project archive exceeds the export size limit")
        writer.write_member(name, data)
        del data


def _diffable_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    stable_manifest = json.loads(json.dumps(manifest))
    stable_manifest.pop("created_at", None)
    stable_manifest.pop("created_by", None)
    stable_manifest.pop("reason", None)
    stable_manifest.pop("mosa", None)
    return stable_manifest


def _write_expanded_archive_tree(
    base_dir: str,
    project_name: str,
    archive_path: str,
    manifest: dict[str, Any],
) -> str:
    base = Path(base_dir)
    base.mkdir(parents=True, exist_ok=True)
    target_dir = base / _safe_project_tree_name(project_name)
    tmp_dir = Path(
        tempfile.mkdtemp(
            dir=base,
            prefix=f".tmp-{target_dir.name}-",
        )
    )
    old_dir = tmp_dir.with_name(f"{tmp_dir.name}-old")

    try:
        with zipfile.ZipFile(archive_path) as archive:
            for name in manifest["files"]:
                _assert_safe_zip_name(name)
                target_path = (tmp_dir / name).resolve()
                if not target_path.is_relative_to(tmp_dir.resolve()):
                    raise ProjectArchiveValidationError("Unsafe expanded archive path")
                target_path.parent.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256()
                with archive.open(name) as source, target_path.open("xb") as target:
                    while chunk := source.read(1024**2):
                        digest.update(chunk)
                        target.write(chunk)
                if digest.hexdigest() != manifest["files"][name]["sha256"]:
                    raise ProjectArchiveChecksumError("Archive changed during expansion")
        (tmp_dir / "manifest.json").write_bytes(stable_json_bytes(_diffable_manifest(manifest)))

        # The old tree leaves its name only when the new one is ready, and is
        # deleted afterwards, so a crash never leaves a half-deleted tree there.
        if target_dir.exists():
            os.replace(target_dir, old_dir)
        os.replace(tmp_dir, target_dir)
        return str(target_dir)
    finally:
        shutil.rmtree(old_dir, ignore_errors=True)
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir, ignore_errors=True)


def _assert_safe_zip_name(name: str) -> None:
    assert_safe_member_name(name, ProjectArchiveValidationError)


def _analysis_state(analysis: dict[str, Any] | None) -> str:
    if not analysis:
        return "NOT_SET"
    return str(
        analysis.get("analysisState")
        or analysis.get("analysis_state")
        or analysis.get("state")
        or "NOT_SET"
    )


def _analysis_details(analysis: dict[str, Any] | None) -> str:
    if not analysis:
        return ""
    return str(
        analysis.get("analysisDetails")
        or analysis.get("analysis_details")
        or analysis.get("details")
        or ""
    )


def _analysis_suppressed(analysis: dict[str, Any] | None) -> bool:
    if not analysis:
        return False
    if "isSuppressed" in analysis:
        return bool(analysis.get("isSuppressed"))
    return bool(analysis.get("is_suppressed") or analysis.get("suppressed") or False)


def _analysis_justification(analysis: dict[str, Any] | None) -> str | None:
    if not analysis:
        return None
    value = (
        analysis.get("analysisJustification")
        or analysis.get("analysis_justification")
        or analysis.get("justification")
    )
    return str(value) if value else None


def _is_empty_analysis(analysis: dict[str, Any] | None) -> bool:
    return (
        _analysis_state(analysis).upper() == "NOT_SET"
        and not _analysis_details(analysis)
        and not _analysis_suppressed(analysis)
        and not _analysis_justification(analysis)
    )


def _archive_analysis_payload(analysis: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(analysis, dict):
        return {}
    sanitized = dict(analysis)
    for key in ("analysisComments", "analysis_comments", "comments"):
        sanitized.pop(key, None)
    return sanitized


def _normalize_purl_without_qualifiers(value: str) -> str:
    return value.strip().lower()


def _component_keys(component: dict[str, Any] | None) -> set[str]:
    if not component:
        return set()
    keys: set[str] = set()

    purl = component.get("purl")
    if isinstance(purl, str) and purl.strip():
        keys.add(f"purl:{_normalize_purl_without_qualifiers(purl)}")

    name = component.get("name")
    version = component.get("version")
    if isinstance(name, str) and name.strip():
        normalized_name = name.strip().lower()
        keys.add(f"name:{normalized_name}")
        if isinstance(version, str) and version.strip():
            keys.add(f"namever:{normalized_name}\0{version.strip().lower()}")

    for key in ("bom-ref", "bom_ref"):
        bom_ref = component.get(key)
        if isinstance(bom_ref, str) and bom_ref.strip():
            keys.add(f"bomref:{bom_ref.strip().lower()}")

    return keys


def _vulnerability_keys(vulnerability: dict[str, Any] | None) -> set[str]:
    if not vulnerability:
        return set()
    keys: set[str] = set()
    for key in ("vulnId", "vuln_id", "name"):
        value = vulnerability.get(key)
        if isinstance(value, str) and value.strip():
            keys.add(f"vuln:{value.strip().upper()}")

    aliases = vulnerability.get("aliases") or []
    if isinstance(aliases, list):
        for alias in aliases:
            if isinstance(alias, dict):
                values = alias.values()
            else:
                values = [alias]
            for value in values:
                if isinstance(value, str) and value.strip():
                    keys.add(f"vuln:{value.strip().upper()}")
    return keys


def _bom_components_by_uuid(bom: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    if not bom:
        return result
    for component in bom.get("components") or []:
        if not isinstance(component, dict):
            continue
        uuid = component.get("uuid")
        if isinstance(uuid, str) and uuid:
            result[uuid] = component
    metadata_component = (bom.get("metadata") or {}).get("component") or {}
    if isinstance(metadata_component, dict):
        uuid = metadata_component.get("uuid")
        if isinstance(uuid, str) and uuid:
            result[uuid] = metadata_component
    return result


def _merge_component_with_bom(
    component: dict[str, Any],
    bom_components_by_uuid: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    uuid = component.get("uuid")
    if isinstance(uuid, str) and uuid in bom_components_by_uuid:
        merged = dict(bom_components_by_uuid[uuid])
        merged.update(component)
        if "bom-ref" in bom_components_by_uuid[uuid]:
            merged["bom-ref"] = bom_components_by_uuid[uuid].get("bom-ref")
        return merged
    return component


@dataclass(frozen=True)
class ArchiveActor:
    """Who applies an archive. ``may_create_projects`` says whether the user
    may create a project in mosa: the right that ``POST /api/direct/projects``
    asks for. The route fills it in (``project_archive_routes.py``)."""

    name: str
    may_create_projects: bool = False


# Whoever applies an archive without saying who they are creates no project.
_UNNAMED_ACTOR = ArchiveActor("archive")


@dataclass(frozen=True)
class _ArchiveProject:
    """The project of one export or import.

    ``name`` is its ID (the full name), which the manifest, the evidence
    store and the results carry. ``local_name`` is what its backend calls
    it. ``text`` names it in a message for a person.
    ``backend`` is a ``ProjectBackend`` that is also a
    ``ProjectArchiveBackend``; every read and write of the archive goes to it.
    """

    backend: Any
    name: str
    local_name: str

    @property
    def text(self) -> str:
        return project_text(self.name)


# -- choosing the backend ------------------------------------------------------


def _project_of_name(backends: ManagedBackends, project_name: str) -> _ArchiveProject:
    """The project a full name means, with the backend its namespace names."""
    backend, local_name = backends.named(project_name)
    if not isinstance(backend, ProjectArchiveBackend):
        raise ProjectArchiveValidationError(
            f"Projects of the backend {backend.key!r} have no project archive"
        )
    return _ArchiveProject(backend, project_name, local_name)


def _project_of_manifest(backends: ManagedBackends, manifest: dict[str, Any]) -> _ArchiveProject:
    """The project an archive holds, with the backend the archive came from.

    An archive is applied to that backend only. One backend cannot rebuild a
    version from what another one archived: Dependency-Track needs a BOM to
    analyse, a direct project needs its uploads.
    """
    source = manifest.get("source") or {}
    name = (manifest.get("project") or {}).get("name") or source.get("project_name")
    if not isinstance(name, str) or not name:
        raise ProjectArchiveValidationError("The archive names no project")
    # An archive that names no backend was written by a mosa that knew
    # Dependency-Track only.
    key = source.get("backend") or backends.primary.key
    if backends.by_key(key) is None:
        raise ProjectArchiveValidationError(
            f"This archive came from the backend {key!r}, which this mosa does not have. "
            "An archive can only be applied to the backend it came from."
        )
    project = _project_of_name(backends, name)
    if project.backend.key != key:
        raise ProjectArchiveValidationError(
            f"This archive came from the backend {key!r}, but its project name {name!r} belongs "
            f"to the backend {project.backend.key!r}. An archive can only be applied to the "
            "backend it came from."
        )
    return project


def _schema_version(backends: ManagedBackends, backend: Any) -> str:
    """The schema an archive of ``backend`` is written in.

    A mosa that reads only v2 applies every archive to Dependency-Track. So
    only a Dependency-Track archive is v2, which every mosa reads. An archive
    of any other backend is v3, which such a mosa refuses.
    """
    if backend is backends.primary:
        return ARCHIVE_SCHEMA_VERSION
    return BACKEND_ARCHIVE_SCHEMA_VERSION


def _require_writes_allowed(backend: Any) -> None:
    """Export mode ``disabled`` forbids writing to another system. A version
    of a local backend is written inside mosa, so the mode does not apply."""
    if not backend.local:
        require_source_writes()


# -- export ----------------------------------------------------------------------


async def _collect_assessments(
    deps: ProjectArchiveServiceDeps,
    backend: Any,
    project: dict[str, Any],
    findings: list[dict[str, Any]],
    bom: dict[str, Any] | None,
    *,
    refresh: bool,
) -> list[dict[str, Any]]:
    bom_by_uuid = _bom_components_by_uuid(bom)
    task_findings = [
        item for item in findings
        if (item.get("component") or {}).get("uuid")
        and (item.get("vulnerability") or {}).get("uuid")
    ]
    records: list[dict[str, Any]] = []
    batch_size = 50
    for index in range(0, len(task_findings), batch_size):
        batch = task_findings[index:index + batch_size]
        analyses = await asyncio.gather(*(
            deps.cache_manager.get_analysis(
                backend,
                project_uuid=project["uuid"],
                component_uuid=item["component"]["uuid"],
                vulnerability_uuid=item["vulnerability"]["uuid"],
                refresh=refresh,
            )
            for item in batch
        ), return_exceptions=True)
        for finding, analysis_result in zip(batch, analyses):
            component = _merge_component_with_bom(finding.get("component") or {}, bom_by_uuid)
            vulnerability = finding.get("vulnerability") or {}
            analysis = (
                analysis_result
                if isinstance(analysis_result, dict)
                else finding.get("analysis") or {}
            )
            archived_analysis = _archive_analysis_payload(analysis)
            records.append(
                {
                    "project_uuid": project.get("uuid"),
                    "project_name": project.get("name"),
                    "project_version": project.get("version"),
                    "finding_uuid": finding_key(project.get("uuid"), finding),
                    "component": component,
                    "vulnerability": vulnerability,
                    "analysis": archived_analysis,
                    "analysis_fetch_error": (
                        str(analysis_result)
                        if isinstance(analysis_result, BaseException)
                        else None
                    ),
                }
            )
    return records


async def export_project_archive(
    deps: ProjectArchiveServiceDeps,
    backends: ManagedBackends,
    *,
    project_name: str,
    versions: list[str] | None = None,
    refresh: bool = True,
    created_by: str | None = None,
    reason: Literal["manual", "snapshot"] = "manual",
) -> dict[str, Any]:
    """Write the archive of one project. ``project_name`` is its full name
    (ADR 0026); its namespace says which backend holds it."""
    normalized_name = project_name.strip()
    if not normalized_name:
        raise ProjectArchiveValidationError("project_name is required")

    project = _project_of_name(backends, normalized_name)
    selected = await _versions_to_export(deps, backends, project, versions)
    created_at = _utc_now_iso(deps.now_provider)
    timestamp = created_at.replace("+00:00", "Z").replace(":", "").replace(".", "")
    filename = f"{_safe_filename(normalized_name)}-{timestamp}{ARCHIVE_FILE_SUFFIX}"
    archive_path = os.path.join(deps.archive_path_provider(), filename)
    async with contextmanager_in_threadpool(_archive_output(archive_path)) as writer:
        entries = [
            await _export_version(writer, deps, project.backend, index, version, refresh)
            for index, version in enumerate(selected, start=1)
        ]
        await _export_evidence(writer, deps, project, selected)
        manifest = {
            "schema_version": _schema_version(backends, project.backend),
            "created_at": created_at,
            "created_by": created_by,
            "reason": reason,
            "mosa": {"version": deps.version, "build_commit": deps.build_commit},
            "source": _manifest_source(project),
            "project": {"name": project.name, "versions": entries},
            "files": _checksums(writer),
        }
        await run_in_threadpool(_write_documents, writer, {"manifest.json": manifest})
        validate_layout(manifest, {member.name: member.bytes for member in writer.members})
    expanded_path = None
    if project_archive_expanded_exports_enabled():
        expanded_path = await run_in_threadpool(
            _write_expanded_archive_tree,
            get_project_archive_expanded_path(),
            normalized_name,
            archive_path,
            manifest,
        )

    return {
        "filename": filename,
        "archive_path": archive_path,
        "expanded_path": expanded_path,
        "created_at": created_at,
        "project_name": normalized_name,
        "version_count": len(entries),
        "versions": [entry["project"].get("version") for entry in entries],
        "size": os.path.getsize(archive_path),
        "manifest": manifest,
    }


async def _versions_to_export(
    deps: ProjectArchiveServiceDeps,
    backends: ManagedBackends,
    project: _ArchiveProject,
    wanted: list[str] | None,
) -> list[dict[str, Any]]:
    """The versions of the project, or those of them that ``wanted`` names,
    sorted by version."""
    listed = await _listed_versions(deps, backends, project)
    selected = [version for version in listed if version.get("name") == project.name]
    if wanted:
        selected = [version for version in selected if version.get("version") in set(wanted)]
    if not selected:
        raise ProjectArchiveValidationError(f"No project versions found for {project.text!r}")
    return deps.sort_projects_by_version(selected)


async def _listed_versions(
    deps: ProjectArchiveServiceDeps, backends: ManagedBackends, project: _ArchiveProject,
) -> list[dict[str, Any]]:
    """The project list of the project's own backend, filtered by its name.

    There are two kinds of list (ADR 0024, decision 3): the cache manager
    stores Dependency-Track's, and every other backend lists its versions
    itself. So a direct project is exported without a request to
    Dependency-Track, also while Dependency-Track is down.
    """
    if project.backend is backends.primary:
        return await deps.cache_manager.get_projects(backends, project.name)
    return await project.backend.get_projects(project.name)


def _checksums(writer: ZipBundleWriter) -> dict[str, dict[str, Any]]:
    """Every member written so far, with its checksum and size. The reader
    verifies each of them before it uses the archive."""
    return {
        member.name: {"sha256": member.sha256, "size": member.bytes}
        for member in writer.members
    }


def _manifest_source(project: _ArchiveProject) -> dict[str, Any]:
    """Where the archive came from: the backend, the project's full name, and
    what the backend says of itself (the URL of Dependency-Track)."""
    return {
        "backend": project.backend.key,
        "project_name": project.name,
        **project.backend.archive_origin(),
    }


async def _export_version(
    writer: ZipBundleWriter,
    deps: ProjectArchiveServiceDeps,
    backend: Any,
    index: int,
    version: dict[str, Any],
    refresh: bool,
) -> dict[str, Any]:
    """Write one version and return its entry of the manifest."""
    project_uuid = version.get("uuid")
    version_label = str(version.get("version") or "")
    version_dir = (
        f"versions/{index:04d}-"
        f"{_safe_filename(version_label or project_uuid or str(index))}"
    )

    bom = await deps.cache_manager.get_bom(backend, project_uuid, refresh=refresh)
    findings = await deps.cache_manager.get_vulnerabilities(backend, project_uuid, refresh=refresh)
    vulnerabilities = await deps.cache_manager.get_project_vulnerabilities(
        backend, project_uuid, refresh=refresh
    )
    assessments = await _collect_assessments(deps, backend, version, findings, bom, refresh=refresh)

    paths = {field: f"{version_dir}/{field}.json" for field in VERSION_FIELDS}
    await run_in_threadpool(_write_documents, writer, {
        paths["project"]: version,
        paths["bom"]: bom or {},
        paths["findings"]: findings,
        paths["vulnerabilities"]: vulnerabilities,
        paths["assessments"]: assessments,
    })
    entry: dict[str, Any] = {
        "project": {
            "name": version.get("name"),
            "version": version.get("version"),
            "uuid": project_uuid,
            "classifier": version.get("classifier"),
            "active": version.get("active"),
        },
        "paths": paths,
        "counts": {
            "findings": len(findings),
            "vulnerabilities": len(vulnerabilities),
            "assessments": len(assessments),
            "bom_components": len((bom or {}).get("components") or []),
        },
    }
    backend_files = await _export_backend_files(writer, backend, version_dir, project_uuid)
    if backend_files:
        entry[BACKEND_FILES] = backend_files
    return entry


async def _export_backend_files(
    writer: ZipBundleWriter, backend: Any, version_dir: str, project_uuid: str,
) -> dict[str, str]:
    """Write what the backend needs to rebuild the version exactly, in a
    directory of the version that is named after the backend. Returns the
    archive member of each file, by the name the backend gave it."""
    files = await backend.archive_files(project_uuid)
    members = {file.name: f"{version_dir}/{backend.key}/{file.name}" for file in files}
    await run_in_threadpool(_write_files, writer, [(members[file.name], file) for file in files])
    return members


def _write_files(writer: ZipBundleWriter, files: list[tuple[str, ArchiveFile]]) -> None:
    """Read and compress one backend file at a time in the worker thread."""
    total = sum(member.bytes for member in writer.members)
    for member, file in files:
        data = file.read()
        total += len(data)
        if len(data) > MAX_RECORD or total > ARCHIVE_MAX_TOTAL_UNCOMPRESSED:
            raise ProjectArchiveValidationError("Project archive exceeds the export size limit")
        writer.write_member(member, data)
        del data


async def _export_evidence(
    writer: ZipBundleWriter,
    deps: ProjectArchiveServiceDeps,
    project: _ArchiveProject,
    selected: list[dict[str, Any]],
) -> None:
    """Write the supporting evidence of the selected versions. The evidence
    store keys a project by its full name."""
    if deps.code_evidence_store is None:
        return
    evidence = await run_in_threadpool(
        deps.code_evidence_store.export_project_records, project.name,
        [str(version.get("version") or "") for version in selected],
    )
    await run_in_threadpool(_write_documents, writer, {EVIDENCE: evidence})


# -- import preview --------------------------------------------------------------


async def preview_project_archive(
    deps: ProjectArchiveServiceDeps,
    backends: ManagedBackends,
    *,
    archive_path: str,
) -> dict[str, Any]:
    """What applying the archive would do. Nothing is written."""
    with closing(await run_in_threadpool(ProjectArchiveReader, archive_path)) as archive:
        return await _preview(archive, backends)


async def _preview(archive: ProjectArchiveReader, backends: ManagedBackends) -> dict[str, Any]:
    manifest = archive.manifest
    project = _project_of_manifest(backends, manifest)
    versions = [await _preview_version(archive, project, entry) for entry in archive.entries]
    creates_project = await project.backend.project_missing(project.local_name)
    evidence_records = (archive.evidence or {}).get("records", [])
    return {
        "schema_version": manifest.get("schema_version"),
        "created_at": manifest.get("created_at"),
        "project_name": project.name,
        "backend": project.backend.key,
        # Applying creates the project first, which needs a sysadmin.
        "creates_project": creates_project,
        # Applying writes to another system, which export mode ``disabled`` forbids.
        "writes_to_source": not project.backend.local,
        "versions": versions,
        "total_versions": len(versions),
        "evidence_records": len(evidence_records),
        "attachment_versions": sum(
            len(json.loads(item["row"]["attachments_json"])) for item in evidence_records
        ),
        "total_assessments": sum(item["assessment_count"] for item in versions),
        "total_restorable_assessments": sum(
            item["restorable_assessment_count"] for item in versions
        ),
        "warnings": _preview_warnings(project, versions, creates_project),
    }


async def _preview_version(
    archive: ProjectArchiveReader, project: _ArchiveProject, entry: dict[str, Any],
) -> dict[str, Any]:
    version = await run_in_threadpool(archive.version, entry)
    source_project = version["project"]
    version_label = source_project.get("version") or ""
    existing = await project.backend.find_version(project.local_name, version_label)
    assessments = version.get("assessments") or []
    empty = sum(1 for item in assessments if _is_empty_analysis(item.get("analysis") or {}))
    return {
        "project_name": project.name,
        "version": version_label,
        "source_uuid": source_project.get("uuid"),
        "target_uuid": existing.get("uuid") if existing else None,
        "target_exists": bool(existing),
        "finding_count": len(version.get("findings") or []),
        "vulnerability_count": len(version.get("vulnerabilities") or []),
        "assessment_count": len(assessments),
        "restorable_assessment_count": len(assessments) - empty,
        "bom_component_count": len((version.get("bom") or {}).get("components") or []),
    }


def _preview_warnings(
    project: _ArchiveProject, versions: list[dict[str, Any]], creates_project: bool,
) -> list[str]:
    warnings = []
    if any(item["target_exists"] for item in versions):
        warnings.append("Existing project versions require update mode to be touched.")
    if creates_project:
        warnings.append(
            f"The project {project.text} does not exist. Applying this archive creates it, "
            "which only a sysadmin can do."
        )
    return warnings


# -- import apply ----------------------------------------------------------------


def _target_finding_entries(
    findings: list[dict[str, Any]],
    bom: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    bom_by_uuid = _bom_components_by_uuid(bom)
    entries: list[dict[str, Any]] = []
    for finding in findings:
        component = _merge_component_with_bom(finding.get("component") or {}, bom_by_uuid)
        vulnerability = finding.get("vulnerability") or {}
        entries.append(
            {
                "finding": finding,
                "component": component,
                "vulnerability": vulnerability,
                "component_keys": _component_keys(component),
                "vulnerability_keys": _vulnerability_keys(vulnerability),
            }
        )
    return entries


def _find_target_finding(
    target_entries: list[dict[str, Any]],
    assessment: dict[str, Any],
) -> tuple[str, dict[str, Any] | None]:
    component_keys = _component_keys(assessment.get("component") or {})
    vulnerability_keys = _vulnerability_keys(assessment.get("vulnerability") or {})
    if not component_keys or not vulnerability_keys:
        return "unmatched", None

    matches = [
        entry
        for entry in target_entries
        if component_keys.intersection(entry["component_keys"])
        and vulnerability_keys.intersection(entry["vulnerability_keys"])
    ]
    if len(matches) == 1:
        return "matched", matches[0]
    if len(matches) > 1:
        return "ambiguous", None
    return "unmatched", None


def _restorable_payload(
    project_uuid: str,
    target_entries: list[dict[str, Any]],
    assessment: dict[str, Any],
) -> tuple[str, dict[str, Any] | None]:
    """The archived assessment as a write for the finding it belongs to now.

    Returns the payload, or the reason there is none: ``skipped_empty`` for
    an assessment that says nothing, ``ambiguous`` when several findings of
    the restored version match, ``unmatched`` when none does.
    """
    analysis = assessment.get("analysis") or {}
    if _is_empty_analysis(analysis):
        return "skipped_empty", None
    match_status, target = _find_target_finding(target_entries, assessment)
    if match_status == "ambiguous":
        return "ambiguous", None
    component_uuid = ((target or {}).get("component") or {}).get("uuid")
    vulnerability_uuid = ((target or {}).get("vulnerability") or {}).get("uuid")
    if not component_uuid or not vulnerability_uuid:
        return "unmatched", None
    return "matched", {
        "project_uuid": project_uuid,
        "component_uuid": component_uuid,
        "vulnerability_uuid": vulnerability_uuid,
        "state": _analysis_state(analysis),
        "details": _analysis_details(analysis),
        "justification": _analysis_justification(analysis),
        "suppressed": _analysis_suppressed(analysis),
    }


async def _save_restored_assessment(
    deps: ProjectArchiveServiceDeps, backend: Any, payload: dict[str, Any], restored_by: str,
) -> str:
    """Put one archived assessment where the backend's assessments live.
    Returns ``restored``, or ``queued`` when the backend did not take it now."""
    if backend.local:
        # mosa's assessment record is the only copy of a local backend's
        # assessments (ADR 0024, decision 5). Recording the value there also
        # exports it to the backend, at once and in every export mode.
        await deps.cache_manager.persist_assessment_updates(
            [payload], replace=True, author=restored_by
        )
        return "restored"
    try:
        # The response is restored from the text, mosa's record; the
        # archived Dependency-Track field of its own is not read.
        await backend.update_analysis(**with_analysis_response(payload))
        deps.cache_manager._save_local_analysis(payload)
    except Exception as refused:
        try:
            # It waits in the export queue instead.
            await deps.cache_manager.queue_analysis_update(payload, replace=True)
        except Exception:
            # What the backend said is the error worth reporting.
            raise refused from None
        return "queued"
    return "restored"


async def _restore_version_assessments(
    deps: ProjectArchiveServiceDeps,
    backend: Any,
    *,
    project_uuid: str,
    target_entries: list[dict[str, Any]],
    assessments: list[dict[str, Any]],
    restored_by: str,
) -> dict[str, Any]:
    """Restore the archived assessments onto the findings of the restored
    version, and count what happened to each."""
    counts = {"restored": 0, "queued": 0, "skipped_empty": 0, "unmatched": 0, "ambiguous": 0}
    failed: list[dict[str, Any]] = []

    for assessment in assessments:
        outcome, payload = _restorable_payload(project_uuid, target_entries, assessment)
        if payload is not None:
            try:
                outcome = await _save_restored_assessment(deps, backend, payload, restored_by)
            except Exception as exc:
                failed.append(
                    {
                        "component": (assessment.get("component") or {}).get("name"),
                        "vulnerability": (assessment.get("vulnerability") or {}).get("vulnId"),
                        "error": str(exc),
                    }
                )
                continue
        counts[outcome] += 1

    flush_writes = getattr(deps.cache_manager, "flush_cache_writes", None)
    if callable(flush_writes):
        await flush_writes()

    return {**counts, "failed": failed}


async def apply_project_archive(
    deps: ProjectArchiveServiceDeps,
    backends: ManagedBackends,
    *,
    archive_path: str,
    mode: Literal["create_missing", "update"],
    actor: ArchiveActor = _UNNAMED_ACTOR,
) -> dict[str, Any]:
    """Apply the archive to the backend it came from. ``create_missing``
    leaves an existing version alone; ``update`` replaces it."""
    if mode not in {"create_missing", "update"}:
        raise ProjectArchiveValidationError("mode must be create_missing or update")

    with closing(await run_in_threadpool(ProjectArchiveReader, archive_path, preflight=True)) as archive:
        project = _project_of_manifest(backends, archive.manifest)
        _require_writes_allowed(project.backend)
        return await _apply(archive, deps, backends, project, mode, actor)


async def _apply(
    archive: ProjectArchiveReader,
    deps: ProjectArchiveServiceDeps,
    backends: ManagedBackends,
    project: _ArchiveProject,
    mode: str,
    actor: ArchiveActor,
) -> dict[str, Any]:
    evidence = await _checked_evidence(deps, archive.evidence, project.name)
    await _create_missing_project(backends, project, actor)

    # Where each archived finding is in the restored versions, for the evidence.
    evidence_targets: dict[str, dict[str, Any]] = {}
    version_results: list[dict[str, Any]] = []
    for entry in archive.entries:
        version = await run_in_threadpool(archive.version, entry)
        version_results.append(
            await _apply_version(deps, archive, project, version, mode, actor, evidence_targets)
        )

    return {
        "project_name": project.name,
        "mode": mode,
        "evidence_result": await _import_evidence(deps, evidence, evidence_targets),
        "versions": version_results,
        "summary": _apply_summary(version_results),
    }


async def _create_missing_project(
    backends: ManagedBackends, project: _ArchiveProject, actor: ArchiveActor,
) -> None:
    """Create the project when its backend holds projects apart from their
    versions and does not have this one (a direct project).

    The rules are those for creating one by hand: only a sysadmin may, and
    no other backend may hold the full name (ADR 0026, decision 9). Both are
    checked before anything is written.
    """
    if not await project.backend.project_missing(project.local_name):
        return
    if not actor.may_create_projects:
        raise ProjectArchiveForbidden(
            f"The project {project.text} does not exist. Applying this archive would create "
            "it, and only a sysadmin can create a project."
        )
    try:
        clash = await backends.clash_of_new_project(project.backend, project.local_name)
    except Exception as exc:
        # Fail closed: without the other backends' lists the name cannot be checked.
        raise ProjectArchiveValidationError(
            f"The project {project.text} cannot be created: the project list of another "
            "backend is unavailable, so its name cannot be checked."
        ) from exc
    if clash is not None:
        raise ProjectArchiveValidationError(
            f"The project {project.text} cannot be created, because its name would then mean "
            f"more than one project: {clash.describe()}."
        )
    await project.backend.create_project(project.local_name, created_by=actor.name)


async def _apply_version(
    deps: ProjectArchiveServiceDeps,
    archive: ProjectArchiveReader,
    project: _ArchiveProject,
    version: dict[str, Any],
    mode: str,
    actor: ArchiveActor,
    evidence_targets: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Restore one version: its SBOM through the backend, then its
    assessments onto the findings the restored version has."""
    backend = project.backend
    source_project = version["project"]
    version_label = source_project.get("version") or ""
    existing = await backend.find_version(project.local_name, version_label)
    if existing and mode != "update":
        return {
            "version": version_label,
            "status": "skipped_existing",
            "target_uuid": existing.get("uuid"),
            "assessment_result": None,
        }

    target_uuid = await backend.restore_version(
        _archived_version(archive, project, version), existing=existing, restored_by=actor.name,
    )
    target_findings, target_bom = await _read_restored_version(deps, backend, target_uuid)
    target_entries = _target_finding_entries(target_findings, target_bom)
    evidence_targets.update(
        _evidence_targets(source_project.get("uuid"), version, target_uuid, target_entries)
    )
    assessment_result = await _restore_version_assessments(
        deps,
        backend,
        project_uuid=target_uuid,
        target_entries=target_entries,
        assessments=version.get("assessments") or [],
        restored_by=actor.name,
    )
    try:
        # Read from the version's own backend, as the scheduler reads it:
        # the assessments just written are then part of the stored findings.
        await deps.cache_manager.refresh_project(target_uuid, backend)
    except Exception as exc:
        deps.logger.debug("Failed to refresh restored archive project: %s", type(exc).__name__)
    await _announce_restored_version(deps, backend, target_uuid, actor)
    return {
        "version": version_label,
        "status": "updated" if existing else "created",
        "target_uuid": target_uuid,
        "assessment_result": assessment_result,
    }


def _archived_version(
    archive: ProjectArchiveReader, project: _ArchiveProject, version: dict[str, Any],
) -> ArchivedVersion:
    """The version as its backend restores it. A backend file is read from
    the archive only when the backend asks for it."""
    files = tuple(
        ArchiveFile(name, partial(archive.member, member))
        for name, member in backend_members(version["entry"]).items()
    )
    return ArchivedVersion(
        project=project.local_name,
        version=version["project"].get("version") or "",
        bom=version.get("bom") or {},
        finding_count=len(version.get("findings") or []),
        files=files,
    )


async def _read_restored_version(
    deps: ProjectArchiveServiceDeps, backend: Any, project_uuid: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The findings and the BOM of a version that was just restored.

    They are read through the cache manager, like those of any version: the
    read is stored and the findings are followed before an assessment is
    restored onto them.
    """
    if backend.local:
        # mosa lists the versions of a local backend itself. Recorded now, the
        # restored version has a sync row that names its backend, so the
        # scheduler follows it from here on.
        await deps.cache_manager.record_local_versions()
    try:
        bom = await deps.cache_manager.get_bom(backend, project_uuid, refresh=True)
    except Exception as exc:
        # Without the BOM a finding is matched by what it says of its
        # component, which is less than the BOM knows.
        deps.logger.debug("Failed to read the BOM of a restored version: %s", type(exc).__name__)
        bom = None
    findings = await deps.cache_manager.get_vulnerabilities(backend, project_uuid, refresh=True)
    return findings, bom or {}


async def _announce_restored_version(
    deps: ProjectArchiveServiceDeps, backend: Any, project_uuid: str, actor: ArchiveActor,
) -> None:
    """Tell the sync scheduler about a restored version of a local backend.

    Nothing else announces such a version: Dependency-Track's versions are
    announced when its project list is read again. A failure does not fail
    the import. The version is restored, and the scheduler finds it when it
    next records the lists of the local backends.
    """
    if not backend.local or deps.local_version_changed is None:
        return
    try:
        await deps.local_version_changed(project_uuid, actor.name)
    except Exception as exc:
        deps.logger.warning("Could not announce a restored version: %s", type(exc).__name__)


def _apply_summary(version_results: list[dict[str, Any]]) -> dict[str, int]:
    def versions_with(status: str) -> int:
        return sum(1 for item in version_results if item["status"] == status)

    def assessments(outcome: str) -> int:
        return sum(
            (item.get("assessment_result") or {}).get(outcome, 0) for item in version_results
        )

    return {
        "created": versions_with("created"),
        "updated": versions_with("updated"),
        "skipped_existing": versions_with("skipped_existing"),
        "restored_assessments": assessments("restored"),
        "queued_assessments": assessments("queued"),
        "unmatched_assessments": assessments("unmatched"),
        "ambiguous_assessments": assessments("ambiguous"),
    }


# -- supporting evidence of an import ----------------------------------------------


async def _checked_evidence(
    deps: ProjectArchiveServiceDeps, evidence: dict[str, Any] | None, project_name: str,
) -> dict[str, Any] | None:
    """The archive's evidence, validated before the first write. It must be
    of the archive's own project: an import shows and changes that one only."""
    if not evidence:
        return None
    stated = evidence.get("project_name") if isinstance(evidence, dict) else None
    if not isinstance(stated, str) or stated.casefold() != project_name.casefold():
        raise ProjectArchiveValidationError("The archive's evidence belongs to another project")
    if deps.code_evidence_store is None:
        raise ProjectArchiveValidationError('This archive contains evidence but evidence storage is unavailable')
    try:
        await asyncio.to_thread(deps.code_evidence_store.import_project_records, evidence, dry_run=True)
    except (ValueError, KeyError, TypeError) as exc:
        raise ProjectArchiveValidationError(str(exc)) from exc
    return evidence


def _evidence_targets(
    source_project_uuid: str | None,
    version: dict[str, Any],
    target_uuid: str,
    target_entries: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Where each archived finding of the version is now, by its key in the
    archive. Evidence is mapped by the same unambiguous component and
    advisory identity as assessments."""
    targets: dict[str, dict[str, Any]] = {}
    for source in version.get('findings') or []:
        match, target_entry = _find_target_finding(target_entries, source)
        if match != 'matched' or target_entry is None:
            continue
        target_finding = target_entry['finding']
        component = target_finding.get('component') or {}
        vulnerability = target_finding.get('vulnerability') or {}
        targets[finding_key(source_project_uuid, source)] = {
            'finding_uuid': finding_key(target_uuid, target_finding),
            'project_uuid': target_uuid, 'component_uuid': component.get('uuid'),
            'vulnerability_uuid': vulnerability.get('uuid'),
        }
    return targets


async def _import_evidence(
    deps: ProjectArchiveServiceDeps,
    evidence: dict[str, Any] | None,
    evidence_targets: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    """Store the archive's evidence, each target pointing at the finding it
    is now. A target that moved keeps its source identity and revision
    history under ``archive_source``."""
    if not evidence:
        return None
    evidence = copy.deepcopy(evidence)
    unmatched_targets = []
    for item in evidence['records']:
        if deps.code_evidence_store.get(item['row']['evidence_id']) is not None:
            continue
        targets = json.loads(item['row']['targets_json'])
        for target in targets:
            source_key = target.get('finding_uuid')
            mapped = evidence_targets.get(source_key)
            if mapped and mapped['finding_uuid'] != source_key:
                target['archive_source'] = {key: target.get(key) for key in mapped}
                target.update(mapped)
            elif not mapped:
                unmatched_targets.append(str(source_key or 'Unknown source finding'))
        item['row']['targets_json'] = json.dumps(targets, sort_keys=True)
    result = await asyncio.to_thread(deps.code_evidence_store.import_project_records, evidence)
    result['unmatched_target_findings'] = unmatched_targets
    return result


@dataclass(frozen=True)
class ArchiveUpload:
    path: str
    identity: os.stat_result

    def unchanged(self) -> bool:
        try:
            current = os.stat(self.path, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return (os.path.samestat(current, self.identity)
                and current.st_size == self.identity.st_size
                and current.st_mtime_ns == self.identity.st_mtime_ns)

    def discard(self) -> None:
        if self.unchanged():
            os.unlink(self.path)


def store_uploaded_archive(
    archive_dir: str,
    task_id: str,
    filename: str,
    content: BinaryIO,
) -> ArchiveUpload:
    uploads_dir = os.path.join(archive_dir, "uploads")
    os.makedirs(uploads_dir, exist_ok=True)
    safe_name = _safe_filename(Path(filename or "upload.zip").stem)
    target = os.path.join(uploads_dir, f"{task_id}-{safe_name}.zip")
    fd, tmp_path = tempfile.mkstemp(dir=uploads_dir, prefix=".tmp-upload-", suffix=".zip")
    try:
        with os.fdopen(fd, "wb") as file_handle:
            shutil.copyfileobj(content, file_handle, length=1024**2)
            if not file_handle.tell():
                raise ProjectArchiveValidationError("Uploaded archive is empty")
        os.replace(tmp_path, target)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
    return ArchiveUpload(target, os.stat(target, follow_symlinks=False))


def list_project_archives(archive_dir: str) -> list[dict[str, Any]]:
    base = Path(archive_dir)
    if not base.exists():
        return []
    archives: list[dict[str, Any]] = []
    for path in base.glob(f"*{ARCHIVE_FILE_SUFFIX}"):
        if not path.is_file():
            continue
        stat = path.stat()
        item = {
            "filename": path.name,
            "size": stat.st_size,
            "modified_at": datetime.fromtimestamp(stat.st_mtime, UTC).isoformat(),
            "project_name": None,
            "created_at": None,
            "version_count": None,
        }
        try:
            manifest = read_manifest(str(path))
            item.update(
                {
                    "project_name": (manifest.get("project") or {}).get("name"),
                    "created_at": manifest.get("created_at"),
                    "version_count": len(
                        (manifest.get("project") or {}).get("versions") or []
                    ),
                }
            )
        except Exception:
            pass
        archives.append(item)
    return sorted(archives, key=lambda item: item["modified_at"], reverse=True)


def resolve_archive_download_path(archive_dir: str, filename: str) -> str:
    if filename != os.path.basename(filename) or not filename.endswith(
        ARCHIVE_FILE_SUFFIX
    ):
        raise ProjectArchiveValidationError("Invalid archive filename")
    path = os.path.abspath(os.path.join(archive_dir, filename))
    base = os.path.abspath(archive_dir)
    if os.path.commonpath([base, path]) != base or not os.path.exists(path):
        raise ProjectArchiveValidationError("Archive not found")
    return path


def enforce_project_archive_retention(archive_dir: str, retention_count: int) -> None:
    base = Path(archive_dir)
    if not base.exists():
        return
    by_project: dict[str, list[Path]] = {}
    for path in base.glob(f"*{ARCHIVE_FILE_SUFFIX}"):
        project_key = path.stem
        try:
            with closing(ProjectArchiveReader(str(path), preflight=True)) as archive:
                manifest = archive.manifest
            project_key = (manifest.get("project") or {}).get(
                "name",
            ) or project_key
        except Exception:
            pass
        by_project.setdefault(project_key, []).append(path)
    for paths in by_project.values():
        ordered = sorted(paths, key=lambda item: item.stat().st_mtime, reverse=True)
        for stale in ordered[retention_count:]:
            try:
                stale.unlink()
            except OSError:
                pass


async def _snapshot_project_names(
    deps: ProjectArchiveServiceDeps, backends: ManagedBackends,
) -> list[str]:
    """The projects a snapshot archives, by full name: those of
    ``MOSA_PROJECT_ARCHIVE_INCLUDE``, or every project of every backend.

    Dependency-Track's projects come from its stored list, and the versions
    of the other backends are listed now, as for the project list.
    """
    included = get_project_archive_include_names()
    if included:
        return included
    versions = await with_direct_versions(
        backends, None, deps.cache_manager.get_cached_project_versions()
    )
    return sorted({version["name"] for version in versions if version.get("name")})


async def run_project_archive_snapshot_once(
    deps: ProjectArchiveServiceDeps,
    backends: ManagedBackends,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for project_name in await _snapshot_project_names(deps, backends):
        try:
            result = await export_project_archive(
                deps,
                backends,
                project_name=project_name,
                refresh=True,
                created_by="snapshot",
                reason="snapshot",
            )
            results.append({"project_name": project_name, "status": "success", **result})
        except Exception as exc:
            deps.logger.warning("Project archive snapshot failed for %s: %s", project_name, type(exc).__name__)
            results.append(
                {
                    "project_name": project_name,
                    "status": "error",
                    "error": str(exc),
                }
            )

    await asyncio.to_thread(
        enforce_project_archive_retention,
        deps.archive_path_provider(),
        get_project_archive_retention_count(),
    )
    return results
