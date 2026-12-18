"""One project surface over every project backend (ADR 0024).

A backend is a system that holds projects and implements ``ProjectBackend``
(``ports.py``): Dependency-Track through ``DependencyTrackBackend``, and the
projects mosa owns (ADR 0023) through ``DirectProjectBackend``. Routes, the
cache manager and the project view talk to ``ManagedBackends``, which sends
each call to the backend that owns the project version.

A direct version's UUID is a version 5 UUID of its project name and
version, so it is stable and needs no table. Its BOM is the assembled SBOM,
and its findings are the matcher's AFFECTED verdicts against the advisory
mirror. The backend matches a version once and remembers the result until
its uploads or the mirror change (``DirectProjectBackend._matched``). The
cache manager stores what it reads, and the sync scheduler reads a version
again when its change hints say so (``DirectVersion.as_project``), as for
Dependency-Track.

``DirectProjectBackend`` is a local backend (``ProjectBackend.local``): it
keeps no assessments of its own. mosa's assessment record is their only
copy, and the backend reports the value the record last exported.

Every backend has a namespace, and the project list names a project by its
full name: ``direct:Shop API`` for a direct project, the plain name for a
Dependency-Track project (``project_names.py``, ADR 0026). So the same name
in two backends is two projects. ``find_name_clashes`` reports the one case
the namespaces cannot prevent.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import inspect
import json
import logging
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from . import direct_project_archive
from .direct_findings import (
    unique_vulnerabilities,
    version_findings,
    with_component_uuids,
)
from .matcher.mirror import MirrorStore
from .matching_service import MatchingService
from .ports import (
    CAPABILITY_ARCHIVE,
    CAPABILITY_ASSESSMENTS,
    CAPABILITY_CHECK_REPORT,
    CAPABILITY_SBOM_UPLOAD,
    CAPABILITY_SYNC,
    ArchivedVersion,
    ArchiveFile,
    ArchiveRefused,
    BackendUnsupported,
    ProjectBackend,
    RemoteFindingComparer,
    VulnerabilityCheckReporter,
    finding_mentions,
    project_name_matches,
)
from .project_names import (
    DEFAULT_NAMESPACE,
    DIRECT_NAMESPACE,
    PROJECT_TYPE_DIRECT,
    PROJECT_TYPE_MANAGED,
    full_name,
    parse_project_ref,
)
from .sbom_upload_services import SbomUploadError, SbomUploadStore, direct_project_uuid

logger = logging.getLogger(__name__)


def direct_inventory_fingerprint(assembled: Mapping[str, Any]) -> str:
    """Fingerprint the assembled inventory and graph used to judge exposure."""
    bom = assembled["bom"]
    components = [
        (component.get("bom-ref"), component.get("purl"), component.get("hashes") or [])
        for component in bom.get("components") or []
    ]
    dependencies = [
        (edge.get("ref"), sorted(edge.get("dependsOn") or []))
        for edge in bom.get("dependencies") or []
    ]
    encoded = json.dumps(
        [sorted(components, key=lambda row: row[0]), sorted(dependencies),
         assembled["conflicts"], assembled["skipped"], assembled["unresolved_refs"]],
        sort_keys=True, separators=(",", ":"),
    ).encode()
    return hashlib.sha256(encoded).hexdigest()

ORIGIN_DIRECT = "direct"
ORIGIN_DEPENDENCY_TRACK = "dependency-track"

# What a Dependency-Track version supports. These are also the values the
# frontend assumes for a version without flags (lib/projectCapabilities.ts).
# Dependency-Track matches for itself and reports nothing about its check.
REMOTE_CAPABILITIES: Mapping[str, bool] = {
    CAPABILITY_SYNC: True,
    CAPABILITY_ARCHIVE: True,
    CAPABILITY_ASSESSMENTS: True,
    CAPABILITY_SBOM_UPLOAD: False,
    CAPABILITY_CHECK_REPORT: False,
}
# What a direct version supports. Findings come from the native matcher
# (ADR 0009). They are assessed, archived and followed by the sync scheduler
# like those of Dependency-Track. The matcher says what it could not check.
DIRECT_CAPABILITIES: Mapping[str, bool] = {
    CAPABILITY_SYNC: True,
    CAPABILITY_ARCHIVE: True,
    CAPABILITY_ASSESSMENTS: True,
    CAPABILITY_SBOM_UPLOAD: True,
    CAPABILITY_CHECK_REPORT: True,
}

# The parts of a match that say what the check covered
# (``ports.VulnerabilityCheckReporter``); the rest are the findings.
CHECK_REPORT_PARTS = ("coverage", "uncomparable", "unknown")

# Reads the assessment mosa last exported for a finding, named by the UUIDs
# of its project version, component and vulnerability: state, details and
# whether it is suppressed, or None when nothing was exported
# (``CacheManager.exported_assessment``).
ExportedAssessment = Callable[[str, str, str], tuple[str, str, bool] | None]

# On a project list entry: the namespace of its backend, and the project's
# name inside that namespace. ``name`` is the full name of the two.
NAMESPACE_FIELD = "mosaNamespace"
LOCAL_NAME_FIELD = "mosaLocalName"
# On a project list entry: what a client needs to identify and show the
# project (ADR 0027). The ID is internal and is today the full name; the
# label is what people see; the type marks who holds the project.
PROJECT_ID_FIELD = "mosaProjectId"
PROJECT_LABEL_FIELD = "mosaProjectLabel"
PROJECT_TYPE_FIELD = "mosaProjectType"
# On a project list entry: the name of the other system that holds the
# project (``ProjectBackend.external_system``), None when mosa holds it.
EXTERNAL_SYSTEM_FIELD = "mosaExternalSystem"
# Set on every project list entry whose full name more than one backend holds.
NAME_CONFLICT_FIELD = "mosaNameConflict"


# -- project names ---------------------------------------------------------
#
# Two backends hold the same full name in one case only: a Dependency-Track
# project whose own name reads like the full name of another backend's
# project, for example a Dependency-Track project literally named
# ``direct:Shop API`` beside the direct project ``Shop API``. mosa cannot
# keep Dependency-Track from using such a name, so it detects it.


@dataclass(frozen=True)
class NameHolder:
    """One backend that holds a full name, and how it spells the name."""

    backend: str
    name: str


@dataclass(frozen=True)
class NameClash:
    """One full name that more than one backend holds, so the name does not
    say which project is meant."""

    holders: tuple[NameHolder, ...]

    @property
    def name(self) -> str:
        """The name, in the first holder's spelling."""
        return self.holders[0].name

    def describe(self) -> str:
        """The holders as text, for an error message or a log line."""
        return "; ".join(f"{holder.backend} holds {holder.name!r}" for holder in self.holders)


def find_name_clashes(names_by_backend: Mapping[str, Iterable[str]]) -> list[NameClash]:
    """The full names that more than one backend holds.

    Names are compared without case (casefold), as project names are
    everywhere in mosa: ``Direct:shop`` and ``direct:Shop`` are one name.
    """
    holders: dict[str, list[NameHolder]] = {}
    for backend, names in names_by_backend.items():
        for name in sorted({name for name in names if name}):
            holders.setdefault(name.casefold(), []).append(NameHolder(backend, name))
    return [
        NameClash(tuple(held))
        for held in holders.values()
        if len({holder.backend for holder in held}) > 1
    ]


# -- backends --------------------------------------------------------------


class DependencyTrackBackend:
    """Dependency-Track as a ``ProjectBackend``, over its client (``DTClient``).

    It is the last backend ``ManagedBackends`` asks, and it claims every
    project version: Dependency-Track cannot tell cheaply whether it knows a
    UUID, and a UUID nobody holds gets its "not found" answer.
    """

    key = ORIGIN_DEPENDENCY_TRACK
    namespace = DEFAULT_NAMESPACE
    capabilities = REMOTE_CAPABILITIES
    local = False
    project_type = PROJECT_TYPE_MANAGED
    external_system = "Dependency-Track"

    def __init__(self, client: Any) -> None:
        self._client = client
        self._lists_without_details = _accepts_analysis_details(client)

    async def owns(self, project_uuid: str) -> bool:
        return True

    async def get_projects(self, name: str | None = None) -> list[dict[str, Any]]:
        """Dependency-Track filters by name itself. The cache manager applies
        the substring rule to the list it stores."""
        return await self._client.get_projects(name)

    async def project_names(self) -> set[str]:
        """Read from Dependency-Track on every call. Raises when it does not
        answer, so a caller checking a name fails closed. A Dependency-Track
        name is its full name."""
        projects = await self._client.get_projects()
        return {project["name"] for project in projects if project.get("name")}

    async def get_bom(self, project_uuid: str) -> dict[str, Any] | None:
        return await self._client.get_bom(project_uuid)

    async def get_vulnerabilities(
        self, project_uuid: str, cve: str | None = None, *, analysis_details: bool = True,
    ) -> list[dict[str, Any]]:
        """A client without the ``analysis_details`` keyword always returns
        complete assessments, which the port allows."""
        if analysis_details or not self._lists_without_details:
            return await self._client.get_vulnerabilities(project_uuid, cve)
        return await self._client.get_vulnerabilities(project_uuid, cve, analysis_details=False)

    async def get_project_vulnerabilities(self, project_uuid: str) -> list[dict[str, Any]]:
        return await self._client.get_project_vulnerabilities(project_uuid)

    async def get_analysis(
        self, project_uuid: str, component_uuid: str, vulnerability_uuid: str,
    ) -> dict[str, Any] | None:
        return await self._client.get_analysis(project_uuid, component_uuid, vulnerability_uuid)

    async def finding_exists(self, project_uuid: str, component_uuid: str, vulnerability_uuid: str) -> bool:
        return await self._client.finding_exists(project_uuid, component_uuid, vulnerability_uuid)

    async def get_assessment_history(
        self, project_uuid: str, component_uuid: str, vulnerability_uuid: str,
    ) -> list[dict[str, Any]]:
        return await self._client.get_assessment_history(project_uuid, component_uuid, vulnerability_uuid)

    async def update_analysis(
        self,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
        state: str,
        details: str,
        comment: str | None = None,
        justification: str | None = None,
        suppressed: bool = False,
        response: str | None = None,
    ) -> Any:
        return await self._client.update_analysis(
            project_uuid=project_uuid, component_uuid=component_uuid, vulnerability_uuid=vulnerability_uuid,
            state=state, details=details,
            comment=comment, justification=justification, suppressed=suppressed, response=response,
        )

    async def get_vulnerability_affected(self, source: str, vuln_id: str) -> dict[str, Any] | None:
        """The affected version ranges of one vulnerability
        (``ports.AffectedVersionSource``). It names no project."""
        return await self._client.get_vulnerability_affected(source, vuln_id)

    # -- the project archive (``ports.ProjectArchiveBackend``) --------------

    def archive_origin(self) -> Mapping[str, str]:
        return {"dependency_track_url": self._client.base_url}

    async def find_version(self, project: str, version: str) -> dict[str, Any] | None:
        return await self._client.find_project_by_name_version(project, version)

    async def archive_files(self, project_uuid: str) -> list[ArchiveFile]:
        """None: Dependency-Track rebuilds a version from its BOM."""
        return []

    async def project_missing(self, project: str) -> bool:
        """Never: Dependency-Track creates a project with the first BOM that
        is uploaded for it, with the rights of the request's credential."""
        return False

    async def create_project(self, project: str, *, created_by: str) -> None:
        raise BackendUnsupported("Dependency-Track creates a project with its first BOM upload")

    async def restore_version(
        self, archived: ArchivedVersion, *, existing: Mapping[str, Any] | None, restored_by: str,
    ) -> str:
        """Upload the archived BOM, into ``existing`` when there is one, and
        wait until Dependency-Track lists the version and has analysed it."""
        if archived.files:
            # ``archive_files`` writes none, so these are another backend's.
            # mosa does not turn one backend's project into another's.
            raise ArchiveRefused(
                f"The archive holds files of another backend for {archived.project} {archived.version}; "
                "only the archive of a Dependency-Track project can be applied to Dependency-Track."
            )
        await self._client.upload_bom(
            dict(archived.bom),
            project_uuid=existing.get("uuid") if existing else None,
            project_name=archived.project,
            project_version=archived.version,
            auto_create=True,
        )
        restored = await self._client.wait_for_project_version(archived.project, archived.version)
        if not restored:
            raise ArchiveRefused(
                f"Dependency-Track did not expose restored version {archived.project} {archived.version}"
            )
        # Dependency-Track analyses an uploaded BOM in the background. The
        # findings are complete only after that, so wait for the first one
        # when the archived version had findings.
        await self._client.wait_for_project_findings(
            restored["uuid"], expected_min_findings=1 if archived.finding_count else 0,
        )
        return restored["uuid"]


def _accepts_analysis_details(client: Any) -> bool:
    """Whether the client's findings read takes ``analysis_details``
    (``ports.VulnerabilitySource`` leaves it optional)."""
    read = getattr(client, "get_vulnerabilities", None)
    if read is None:
        return False
    try:
        return "analysis_details" in inspect.signature(read).parameters
    except (TypeError, ValueError):
        return False


@dataclass(frozen=True)
class DirectVersion:
    """One version of a direct project, as the upload store lists it.
    ``project`` is the local name, which the store and the UUID use."""

    uuid: str
    project: str
    version: str
    sources: int
    last_uploaded_at: str
    # What the change hints are made of, where the list carries them
    # (``DirectProjectBackend._versions``): ``SbomUploadStore.version_revisions``
    # and ``MirrorStore.revision``.
    revision: str = ""
    advisories: int = 0
    # The revision of the code that matches (the release): what a new
    # release finds may differ although nothing else changed.
    matcher: str = ""

    def as_project(self) -> dict[str, Any]:
        """The version in mosa's neutral project shape (see ports.py).

        ``mosaSourceMarks`` are its change hints (``ports.ChangeHints``).
        The BOM changes with every upload, deletion or root edit. The
        findings change with those, relevant advisory or coverage changes,
        and the release that matches them.
        """
        analysis = "/".join(filter(None, (f"{self.revision}/{self.advisories}", self.matcher)))
        return {
            "uuid": self.uuid,
            "name": full_name(DIRECT_NAMESPACE, self.project),
            NAMESPACE_FIELD: DIRECT_NAMESPACE,
            LOCAL_NAME_FIELD: self.project,
            "version": self.version,
            "active": True,
            "classifier": "APPLICATION",
            "mosaBomImportedAt": self.last_uploaded_at,
            "mosaSourceMarks": {"bom": self.revision, "analysis": analysis},
        }


class DirectProjectBackend:
    """The projects mosa owns, served from the upload store (ADR 0023).

    Every call reads the store, so the backend always answers with the
    current uploads. A method finds its version once and hands it on. Only
    the matcher's result is remembered, for as long as nothing it was made
    from has changed (``_matched``).

    The backend is local (``ProjectBackend.local``). It stores no
    assessments: ``exported_assessment`` reads the value mosa's assessment
    record last exported for a finding, and each finding carries it.
    """

    key = ORIGIN_DIRECT
    namespace = DIRECT_NAMESPACE
    capabilities = DIRECT_CAPABILITIES
    local = True
    project_type = PROJECT_TYPE_DIRECT
    external_system = None
    native_assessments = True

    def __init__(
        self,
        store: SbomUploadStore,
        advisories: MirrorStore,
        exported_assessment: ExportedAssessment = lambda *_finding: None,
        *,
        matcher_revision: str = "",
        matching: MatchingService | None = None,
    ) -> None:
        self._store = store
        self._advisories = advisories
        self._exported_assessment = exported_assessment
        # Part of every version's change hint (``DirectVersion.as_project``).
        self._matcher_revision = matcher_revision
        self._matching = matching or MatchingService(advisories, matcher_revision)

    def change_hint_kinds(self) -> tuple[str, ...]:
        """The hints of ``DirectVersion.as_project`` (``ports.ChangeHints``)."""
        return ("bom", "analysis")

    def _versions(self, *, with_hints: bool = False) -> list[DirectVersion]:
        """Every version of every direct project, by project and version.

        ``with_hints`` adds what the change hints are made of. That costs one
        more query per project and one on the mirror, so only the project
        list asks for it; finding a version by its UUID does not.
        """
        marker = self._matching.marker() if with_hints else ("", 0, (), "")
        _, _, coverage, identity = marker
        matcher = self._matcher_revision if with_hints else ""
        if matcher:
            matcher = f"{matcher}/{identity}"
        if coverage:
            # A feed can become available without adding any advisories.
            digest = hashlib.sha256(json.dumps(coverage).encode()).hexdigest()
            matcher = "/".join(filter(None, (matcher, digest)))
        versions = []
        for project in self._store.list_direct_projects():
            revisions = self._store.version_revisions(project) if with_hints else {}
            versions += [
                DirectVersion(
                    uuid=direct_project_uuid(project, entry["version"]),
                    project=project,
                    version=entry["version"],
                    sources=entry["sources"],
                    last_uploaded_at=entry["last_uploaded_at"],
                    revision=revisions.get(entry["version"], ""),
                    advisories=self._matching.change_hint(
                        direct_project_uuid(project, entry["version"]), self.key,
                        revisions[entry["version"]], marker,
                    ) if with_hints and entry["version"] in revisions else 0,
                    matcher=matcher,
                )
                for entry in self._store.list_versions(project)
            ]
        return sorted(versions, key=lambda version: (version.project, version.version))

    async def _locate(self, project_uuid: str) -> DirectVersion | None:
        """The direct version with this UUID, or None when there is none."""
        row = await asyncio.to_thread(self._store.version_by_uuid, project_uuid)
        return DirectVersion(uuid=project_uuid, **row) if row else None

    def _assemble(self, version: DirectVersion) -> dict[str, Any]:
        """The assembled SBOM. Each component states the UUID its findings
        name it by, as the port asks (``VulnerabilitySource.get_bom``).
        It reads the store, so it runs in a worker thread."""
        assembled = self._store.assembled(version.project, version.version)
        return with_component_uuids(version.uuid, assembled["bom"])

    async def _bom(self, version: DirectVersion) -> dict[str, Any]:
        return await asyncio.to_thread(self._assemble, version)

    def _revision(self, version: DirectVersion) -> str | None:
        uploads = self._store.version_revisions(version.project, version.version).get(version.version)
        if not uploads:
            return None
        return self._matching.revision(uploads)

    def _match(self, version: DirectVersion) -> dict[str, Any]:
        generation = self._matching.store().matches.generation(version.uuid)
        for _ in range(2):
            revision = self._revision(version)
            if revision is None:
                break
            result = self._matching.materialize(
                version.uuid, self.key, revision, lambda: self._compute_match(version),
                lambda: self._revision(version), generation=generation,
            )
            if result is not None and revision == self._revision(version):
                return result
        raise RuntimeError("Inventory changed during matching")

    def _compute_match(self, version: DirectVersion) -> dict[str, Any]:
        assembled = self._store.assembled(version.project, version.version)
        bom = with_component_uuids(version.uuid, assembled["bom"])
        matched = version_findings(self._advisories, version.uuid, bom)
        matched["assembly"] = {
            "conflicts": len(assembled["conflicts"]),
            "skipped": len(assembled["skipped"]),
            "unresolved_refs": assembled["unresolved_refs"],
        }
        fingerprint = direct_inventory_fingerprint(assembled)
        coverage_incomplete = bool(
            matched["coverage"]["unchecked"] or matched["unknown"]
            or any(matched["uncomparable"].values()) or any(matched["assembly"].values())
        )
        for finding in matched["findings"]:
            finding["vulnerability"]["mosaSource"] = ORIGIN_DIRECT
            finding["mosaInventoryFingerprint"] = fingerprint
            finding["mosaCoverageIncomplete"] = coverage_incomplete
        return matched

    async def _matched(self, version: DirectVersion) -> dict[str, Any]:
        """What the matcher says about the version: its findings and what
        the check could not cover. The matcher does not run again while the
        version's uploads and the advisory mirror stay as they are, so the
        scheduler's reads and the report share one match.

        The answer is the remembered value itself. A caller hands out a copy
        and never changes it."""
        return await asyncio.to_thread(self._match, version)

    def _analysis(self, project_uuid: str, component_uuid: str, vulnerability_uuid: str) -> dict[str, Any] | None:
        """The assessment of a finding as Dependency-Track would list it: the
        value mosa's record last exported, or None when there is none. It
        carries the details, so the cache manager reads none one by one."""
        exported = self._exported_assessment(project_uuid, component_uuid, vulnerability_uuid)
        if exported is None:
            return None
        state, details, suppressed = exported
        return {"state": state, "analysisState": state, "analysisDetails": details, "isSuppressed": suppressed}

    def _assessed(self, project_uuid: str, finding: dict[str, Any]) -> dict[str, Any]:
        """The finding with its exported assessment. A finding without one
        keeps the matcher's "not analysed yet"."""
        analysis = self._analysis(project_uuid, finding["component"]["uuid"], finding["vulnerability"]["uuid"])
        return finding if analysis is None else {**finding, "analysis": analysis}

    async def _findings(self, version: DirectVersion) -> list[dict[str, Any]]:
        """The matcher's AFFECTED findings, each with its assessment. Unknown
        verdicts have no place in this Dependency-Track shaped list;
        ``check_report`` lists them."""
        matched = await self._matched(version)
        # Copies: what a caller does with its findings must not reach the
        # remembered match.
        def assessed():
            return [self._assessed(version.uuid, finding) for finding in copy.deepcopy(matched["findings"])]

        return await asyncio.to_thread(assessed)

    async def refresh_match(self, project_uuid: str) -> None:
        version = await self._locate(project_uuid)
        if version:
            await self._matched(version)

    def _stored_report(self, version: DirectVersion) -> dict[str, Any] | None:
        revision = self._revision(version)
        if revision is None:
            return None
        matched = self._matching.store().matches.read(version.uuid, self.key, revision, findings=False)
        if matched is None or revision != self._revision(version):
            return None
        return {part: matched[part] for part in (*CHECK_REPORT_PARTS, "assembly")}

    async def check_report(self, project_uuid: str) -> dict[str, Any] | None:
        """Only report a completed scan of the current inventory and mirror."""
        version = await self._locate(project_uuid)
        return await asyncio.to_thread(self._stored_report, version) if version else None

    async def owns(self, project_uuid: str) -> bool:
        return await self._locate(project_uuid) is not None

    async def get_projects(self, name: str | None = None) -> list[dict[str, Any]]:
        """The versions whose full name (``direct:<project>``) contains
        ``name``: the list is filtered by the name it shows."""
        versions = await asyncio.to_thread(lambda: self._versions(with_hints=True))
        listed = [version.as_project() for version in versions]
        return [entry for entry in listed if project_name_matches(name, entry["name"])]

    async def project_names(self) -> set[str]:
        """Every direct project by its full name, also one without a version yet."""
        local_names = await asyncio.to_thread(self._store.list_direct_projects)
        return {full_name(self.namespace, name) for name in local_names}

    async def get_bom(self, project_uuid: str) -> dict[str, Any] | None:
        version = await self._locate(project_uuid)
        return None if version is None else await self._bom(version)

    async def inventory_fingerprint(self, project_uuid: str) -> str | None:
        version = await self._locate(project_uuid)
        if version is None:
            return None
        assembled = await asyncio.to_thread(self._store.assembled, version.project, version.version)
        return direct_inventory_fingerprint(assembled) if assembled["sources"] else None

    async def get_vulnerabilities(
        self, project_uuid: str, cve: str | None = None, *, analysis_details: bool = True,
    ) -> list[dict[str, Any]]:
        version = await self._locate(project_uuid)
        if version is None:
            return []
        findings = await self._findings(version)
        if cve:
            findings = [finding for finding in findings if finding_mentions(finding, cve)]
        return findings

    async def get_project_vulnerabilities(self, project_uuid: str) -> list[dict[str, Any]]:
        version = await self._locate(project_uuid)
        return [] if version is None else unique_vulnerabilities(await self._findings(version))

    async def get_analysis(
        self, project_uuid: str, component_uuid: str, vulnerability_uuid: str,
    ) -> dict[str, Any] | None:
        """The value mosa's assessment record last exported for the finding."""
        return self._analysis(project_uuid, component_uuid, vulnerability_uuid)

    async def finding_exists(self, project_uuid: str, component_uuid: str, vulnerability_uuid: str) -> bool:
        """Whether the version's current findings contain the finding."""
        version = await self._locate(project_uuid)
        if version is None:
            return False
        return any(
            finding["component"]["uuid"] == component_uuid and finding["vulnerability"]["uuid"] == vulnerability_uuid
            for finding in await self._findings(version)
        )

    async def get_assessment_history(
        self, project_uuid: str, component_uuid: str, vulnerability_uuid: str,
    ) -> list[dict[str, Any]]:
        return []

    async def update_analysis(
        self,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
        state: str,
        details: str,
        comment: str | None = None,
        justification: str | None = None,
        suppressed: bool = False,
        response: str | None = None,
    ) -> Any:
        """Accept the assessment and store nothing.

        mosa's assessment record already holds it and is its only copy. The
        export to this backend exists so that a direct version takes the
        same path as a Dependency-Track version: once this call returns, the
        record marks the value as exported, and ``get_analysis`` and the
        findings report it. Also accepted for a version that was deleted:
        there is nothing to refuse, and the entry leaves the export queue.
        """
        return None

    # -- the project archive (``ports.ProjectArchiveBackend``) --------------
    #
    # ``direct_project_archive.py`` says what a direct version keeps in an
    # archive and how it is rebuilt from it.

    def archive_origin(self) -> Mapping[str, str]:
        """Nothing: mosa holds direct projects itself."""
        return {}

    async def find_version(self, project: str, version: str) -> dict[str, Any] | None:
        versions = await asyncio.to_thread(self._versions)
        found = next((v for v in versions if (v.project, v.version) == (project, version)), None)
        return None if found is None else found.as_project()

    async def archive_files(self, project_uuid: str) -> list[ArchiveFile]:
        """Every upload the version is assembled from, and its root edits."""
        version = await self._locate(project_uuid)
        if version is None:
            raise ArchiveRefused(f"There is no direct project version {project_uuid}")
        return await asyncio.to_thread(
            direct_project_archive.version_files, self._store, version.project, version.version
        )

    async def project_missing(self, project: str) -> bool:
        """A direct project exists apart from its versions (ADR 0023)."""
        return not await asyncio.to_thread(self._store.is_direct, project)

    async def create_project(self, project: str, *, created_by: str) -> None:
        try:
            await asyncio.to_thread(self._store.create_direct_project, project, created_by=created_by)
        except SbomUploadError as exc:
            raise ArchiveRefused(str(exc)) from exc

    async def restore_version(
        self, archived: ArchivedVersion, *, existing: Mapping[str, Any] | None, restored_by: str,
    ) -> str:
        """Store the archived uploads and root edits through the upload store.
        A new and an existing version take the same path. The findings can be
        read at once: the next read matches the restored uploads."""
        await asyncio.to_thread(direct_project_archive.restore_version, self._store, archived)
        logger.info("%s restored %s %s from a project archive", restored_by, archived.project, archived.version)
        return direct_project_uuid(archived.project, archived.version)


# -- the router ------------------------------------------------------------


class ManagedBackends:
    """The project surface mosa's routes use: a router over the backends.

    A call that names a project version goes to the first backend that owns
    it. The backends mosa reads live come first, in the order given;
    Dependency-Track comes last and takes every other UUID.

    Dependency-Track is also the primary backend: the cache manager stores
    its project list, so ``get_projects`` is its list alone. The versions of
    the other backends are added by ``with_direct_versions``. What the cache
    manager reads of a version it stores, whichever backend holds it.

    There is no pass-through to the Dependency-Track client. A call that is
    not listed here (portfolio reads, analysis requests) is made on the
    client itself, which never sees this router, so a direct UUID cannot
    reach Dependency-Track by a side door. The project archive asks the
    router for the backend of a project (``named``, ``by_key``) and then
    talks to that backend (``ports.ProjectArchiveBackend``).
    """

    def __init__(
        self,
        dependency_track: Any,
        *live: ProjectBackend,
        feed_comparison: RemoteFindingComparer | None = None,
    ) -> None:
        """``dependency_track`` is the Dependency-Track client of this request
        or task. ``live`` are the other backends, for example
        ``DirectProjectBackend`` and later the CyBeats adapter.
        ``feed_comparison`` matches the feeds against the versions of a
        backend that has no check of its own (``check_report``)."""
        self._primary = DependencyTrackBackend(dependency_track)
        self._backends: tuple[ProjectBackend, ...] = (*live, self._primary)
        self._feed_comparison = feed_comparison

    @property
    def primary(self) -> ProjectBackend:
        return self._primary

    @property
    def backends(self) -> tuple[ProjectBackend, ...]:
        """Every backend, in the order they are asked for a project version."""
        return self._backends

    async def owner_of(self, project_uuid: str) -> ProjectBackend:
        """The backend that holds the project version."""
        for backend in self._backends:
            if await backend.owns(project_uuid):
                return backend
        raise LookupError(f"No backend holds the project version {project_uuid}")

    def by_key(self, key: str) -> ProjectBackend | None:
        """The backend with this ``key``, or None when this mosa has none."""
        return next((backend for backend in self._backends if backend.key == key), None)

    def named(self, project_name: str) -> tuple[ProjectBackend, str]:
        """The backend a full project name belongs to, and the project's
        local name in it. A name without the namespace of another backend is
        a Dependency-Track name as a whole (``project_names.parse_project_ref``).
        A full name never carries the default namespace, so ``dt:`` is not
        looked for: ``canonical_project_name`` took it off where the name
        came in."""
        by_namespace = {backend.namespace: backend for backend in self._backends}
        others = by_namespace.keys() - {self._primary.namespace}
        namespace, local_name = parse_project_ref(project_name, others)
        return by_namespace[namespace], local_name

    async def clash_of_new_project(self, backend: ProjectBackend, local_name: str) -> NameClash | None:
        """The clash that a new project ``local_name`` of ``backend`` would
        be part of, or None when no other backend holds its full name
        (ADR 0026, decision 9).

        Every other backend is asked for its names now. One that cannot be
        listed raises, so the caller fails closed."""
        names: dict[str, Iterable[str]] = {backend.key: [full_name(backend.namespace, local_name)]}
        for other in self._backends:
            if other is not backend:
                names[other.key] = await other.project_names()
        return next(iter(find_name_clashes(names)), None)

    # -- project lists and names ------------------------------------------

    async def get_projects(self, name: str | None = None) -> list[dict[str, Any]]:
        """The Dependency-Track project list. The cache manager stores this
        list and reads it through this method, so the versions of the other
        backends must not appear here: the cache would take them for
        Dependency-Track projects."""
        return await self._primary.get_projects(name)

    async def get_live_projects(self, name: str | None = None) -> list[dict[str, Any]]:
        """The versions of every backend but Dependency-Track, each with its
        backend and capabilities."""
        versions: list[dict[str, Any]] = []
        for backend in self._backends:
            if backend is not self._primary:
                versions += [_described(backend, version) for version in await backend.get_projects(name)]
        return versions

    def describe_primary(self, versions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Dependency-Track versions with their backend, namespace and
        capabilities, as the project list sends them. A Dependency-Track
        project's local name is its name. The stored entries are not changed."""
        return [
            {
                **_described(self._primary, version),
                "mosaCapabilities": self._capabilities(self._primary),
                NAMESPACE_FIELD: self._primary.namespace,
                LOCAL_NAME_FIELD: version.get("name"),
            }
            for version in versions
        ]

    def _compares(self, backend: ProjectBackend) -> bool:
        """Whether the feeds are matched against the versions of ``backend``:
        it has no check of its own, and the comparison is on."""
        return (
            self._feed_comparison is not None
            and self._feed_comparison.enabled
            and not isinstance(backend, VulnerabilityCheckReporter)
        )

    def _capabilities(self, backend: ProjectBackend) -> dict[str, bool]:
        """What a version of ``backend`` supports in this mosa: the backend's
        flags, and a check report where the feeds are matched against it."""
        return {**backend.capabilities, CAPABILITY_CHECK_REPORT: True} if self._compares(backend) else dict(
            backend.capabilities)

    async def full_names(self, primary_names: Iterable[str]) -> dict[str, Iterable[str]]:
        """The full project names of every backend, by backend key.
        ``primary_names`` are the Dependency-Track names the caller already
        has (from the stored project list), so this costs no request to
        Dependency-Track."""
        names: dict[str, Iterable[str]] = {self._primary.key: primary_names}
        for backend in self._backends:
            if backend is not self._primary:
                names[backend.key] = await backend.project_names()
        return names

    # -- calls that name a project version --------------------------------

    async def get_bom(self, project_uuid: str) -> dict[str, Any] | None:
        return await (await self.owner_of(project_uuid)).get_bom(project_uuid)

    async def get_vulnerabilities(
        self, project_uuid: str, cve: str | None = None, *, analysis_details: bool = True,
    ) -> list[dict[str, Any]]:
        owner = await self.owner_of(project_uuid)
        return await owner.get_vulnerabilities(project_uuid, cve, analysis_details=analysis_details)

    async def get_project_vulnerabilities(self, project_uuid: str) -> list[dict[str, Any]]:
        return await (await self.owner_of(project_uuid)).get_project_vulnerabilities(project_uuid)

    async def get_analysis(
        self, project_uuid: str, component_uuid: str, vulnerability_uuid: str,
    ) -> dict[str, Any] | None:
        owner = await self.owner_of(project_uuid)
        return await owner.get_analysis(project_uuid, component_uuid, vulnerability_uuid)

    async def finding_exists(self, project_uuid: str, component_uuid: str, vulnerability_uuid: str) -> bool:
        owner = await self.owner_of(project_uuid)
        return await owner.finding_exists(project_uuid, component_uuid, vulnerability_uuid)

    async def get_assessment_history(
        self, project_uuid: str, component_uuid: str, vulnerability_uuid: str,
    ) -> list[dict[str, Any]]:
        owner = await self.owner_of(project_uuid)
        return await owner.get_assessment_history(project_uuid, component_uuid, vulnerability_uuid)

    async def update_analysis(
        self,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
        state: str,
        details: str,
        comment: str | None = None,
        justification: str | None = None,
        suppressed: bool = False,
        response: str | None = None,
    ) -> Any:
        """Store an assessment in the owning backend. A backend without
        assessments raises ``BackendUnsupported``."""
        owner = await self.owner_of(project_uuid)
        return await owner.update_analysis(
            project_uuid=project_uuid, component_uuid=component_uuid, vulnerability_uuid=vulnerability_uuid,
            state=state, details=details,
            comment=comment, justification=justification, suppressed=suppressed, response=response,
        )

    async def check_report(self, project_uuid: str) -> dict[str, Any] | None:
        """What mosa's vulnerability check covered for the version, or None
        when there is no report.

        A backend that matches itself reports its own check
        (``ports.VulnerabilityCheckReporter``). For any other backend the
        feeds are matched against the version as well, and the report says in
        ``comparison`` where they agree with the backend's findings and where
        they differ (``ports.RemoteFindingComparer``). Those findings stay
        the ones the version shows. A UUID that no project list has named
        gets no report and costs Dependency-Track no request."""
        owner = await self.owner_of(project_uuid)
        if isinstance(owner, VulnerabilityCheckReporter):
            return await owner.check_report(project_uuid)
        if not self._compares(owner):
            return None
        report = await self._feed_comparison.report(self, project_uuid, system=owner.external_system)
        return copy.deepcopy(report)

    # -- calls without a project version ----------------------------------

    async def get_vulnerability_affected(self, source: str, vuln_id: str) -> dict[str, Any] | None:
        """The affected version ranges Dependency-Track holds for one
        vulnerability; the cache manager reads them for the VDR
        recommendation. The call names a vulnerability, never a project, so
        no project of another backend can reach Dependency-Track through it."""
        return await self._primary.get_vulnerability_affected(source, vuln_id)


def _described(backend: ProjectBackend, version: dict[str, Any]) -> dict[str, Any]:
    """A copy of a project list entry that names its backend, what the
    version supports and the other system that holds it, if any. The view
    reads the capabilities and that system's name, not the backend.

    It also carries the project's ID, label and type. A backend that lists
    its versions under a full name states the name without the namespace
    (``mosaLocalName``); for any other entry the name is the label."""
    return {
        **version,
        PROJECT_ID_FIELD: version.get("name"),
        PROJECT_LABEL_FIELD: version.get(LOCAL_NAME_FIELD, version.get("name")),
        PROJECT_TYPE_FIELD: backend.project_type,
        "mosaSource": backend.key,
        "mosaCapabilities": dict(backend.capabilities),
        EXTERNAL_SYSTEM_FIELD: backend.external_system,
    }


# -- merged project lists ----------------------------------------------------


def _source_of(version: dict[str, Any]) -> str:
    """The backend of a project list entry. A stored Dependency-Track entry
    carries no backend."""
    return str(version.get("mosaSource") or ORIGIN_DEPENDENCY_TRACK)


def _mark_name_conflicts(versions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Mark every entry whose full name more than one backend holds, and
    log each such name once. Reading is not blocked: the views warn."""
    names: dict[str, set[str]] = {}
    for version in versions:
        names.setdefault(_source_of(version), set()).add(str(version.get("name") or ""))
    clashes = find_name_clashes(names)
    if not clashes:
        return versions
    for clash in clashes:
        logger.warning("The project name %r means more than one backend: %s", clash.name, clash.describe())
    conflicting = {holder.name for clash in clashes for holder in clash.holders}
    return [
        {**version, NAME_CONFLICT_FIELD: True} if version.get("name") in conflicting else version
        for version in versions
    ]


async def with_direct_versions(
    client: object, name: str | None, remote_versions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """The cached Dependency-Track versions plus the versions of the other
    backends whose full name matches ``name`` (all of them when it is empty).

    Every entry carries its full name, so a caller finds the versions of one
    project by comparing ``name`` with it. A full name that Dependency-Track
    and another backend both hold is marked on its entries
    (``mosaNameConflict``) and logged. A client that is not the router has
    no other backends and contributes none.
    """
    if not isinstance(client, ManagedBackends):
        return remote_versions
    return _mark_name_conflicts([*remote_versions, *(await client.get_live_projects(name))])


async def live_project_versions(client: object, name: str) -> list[dict[str, Any]] | None:
    """The versions of the project with exactly the full name ``name``, when
    a backend other than Dependency-Track holds that project. None when none
    of them does: the name may then be a Dependency-Track project.

    A caller that gets a list need not look the name up in Dependency-Track,
    so such a project costs no request to it (ADR 0023). The list is empty
    for a project without a version. A name that Dependency-Track holds as
    well is a clash (``name_clash``). A client that is not the router has no
    other backends.
    """
    if not isinstance(client, ManagedBackends):
        return None
    for backend in client.backends:
        if backend is not client.primary and name in await backend.project_names():
            return [version for version in await backend.get_projects(name) if version.get("name") == name]
    return None


async def project_list(
    client: object, name: str | None, remote_versions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """What the project list route sends: ``with_direct_versions``, where
    every entry says its backend, its namespace, its local name and what the
    version supports."""
    if not isinstance(client, ManagedBackends):
        return remote_versions
    return await with_direct_versions(client, name, client.describe_primary(remote_versions))


async def name_clash(
    client: object, name: str, remote_versions: Iterable[dict[str, Any]],
) -> NameClash | None:
    """The clash that the full name ``name`` is part of, or None when at most
    one backend holds it.

    ``remote_versions`` is the stored Dependency-Track project list, so the
    answer costs no request to Dependency-Track. A project without a version
    holds its name as well. A client that is not the router knows
    Dependency-Track only, where nothing can clash.
    """
    if not isinstance(client, ManagedBackends):
        return None
    remote_names = {str(version["name"]) for version in remote_versions if version.get("name")}
    clashes = find_name_clashes(await client.full_names(remote_names))
    return next((clash for clash in clashes if clash.name.casefold() == name.casefold()), None)
