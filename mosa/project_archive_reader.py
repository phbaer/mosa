"""Project ZIP layout, size limits and verified version reads.

An archive holds one project of one backend. Its manifest lists, per
version, the five documents every version has (``VERSION_FIELDS``) and, in
a v3 archive, the files the backend added to rebuild the version
(``BACKEND_FILES``). The manifest names every member with its checksum
under ``files``; the reader verifies them all when it opens the archive.
"""

import json
from contextlib import closing
from typing import Any

from .bundle_io import ZipBundleReader, assert_safe_member_name

# v2 is the archive of a Dependency-Track project. A mosa that knows only v2
# applies every archive to Dependency-Track.
ARCHIVE_SCHEMA_VERSION = "mosa.project-archive/v2"
# v3 is v2 plus the backend the archive came from (``source.backend``) and
# that backend's own files per version. It is written for every backend but
# Dependency-Track, so a mosa that knows only v2 refuses it.
BACKEND_ARCHIVE_SCHEMA_VERSION = "mosa.project-archive/v3"
READABLE_SCHEMA_VERSIONS = (
    BACKEND_ARCHIVE_SCHEMA_VERSION,
    ARCHIVE_SCHEMA_VERSION,
    "mosa.project-archive/v1",
    "dtvp.project-archive/v1",
)
ARCHIVE_FILE_SUFFIX = ".mosa-project-archive.zip"


class ProjectArchiveError(Exception):
    pass


class ProjectArchiveVersionError(ProjectArchiveError):
    pass


class ProjectArchiveChecksumError(ProjectArchiveError):
    pass


class ProjectArchiveValidationError(ProjectArchiveError):
    pass


class ProjectArchiveForbidden(ProjectArchiveError):
    """The user may not do what applying the archive needs."""


ARCHIVE_MAX_MEMBERS = 10_000
ARCHIVE_MAX_TOTAL_UNCOMPRESSED = 16 * 1024**3
MAX_MANIFEST = 8 * 1024**2
MAX_RECORD = 256 * 1024**2
# Real exports compress 10- to 40-fold. A member that expands further is made to fill the memory.
MAX_RATIO = 200
EVIDENCE = "evidence/supporting-material.json"
VERSION_FIELDS = ("project", "bom", "findings", "vulnerabilities", "assessments")
# In a version's manifest entry: the backend's own files, as a mapping from
# the name the backend gave a file to its member in the archive.
BACKEND_FILES = "backend_files"


def _open(path: str) -> ZipBundleReader:
    return ZipBundleReader(
        path, max_members=ARCHIVE_MAX_MEMBERS,
        max_total_uncompressed=ARCHIVE_MAX_TOTAL_UNCOMPRESSED,
        max_ratio=MAX_RATIO, max_line_bytes=MAX_RECORD,
    )


def _manifest(reader: ZipBundleReader) -> dict[str, Any]:
    if reader.declared_size("manifest.json") > MAX_MANIFEST:
        raise ProjectArchiveValidationError("Archive manifest exceeds 8 MiB")
    manifest = json.loads(reader.read_bytes("manifest.json"))
    schema = manifest.get("schema_version")
    if schema not in READABLE_SCHEMA_VERSIONS:
        if isinstance(schema, str) and schema.startswith("mosa.project-archive/v"):
            raise ProjectArchiveVersionError(f"Unsupported project archive schema: {schema}")
        raise ProjectArchiveValidationError("Not a mosa project archive")
    return manifest


def read_manifest(path: str) -> dict[str, Any]:
    """Inventory only. Import and retention always use the verified reader."""
    with _open(path) as reader:
        return _manifest(reader)


def validate_layout(manifest: dict, sizes: dict[str, int]) -> None:
    if sizes["manifest.json"] > MAX_MANIFEST:
        raise ProjectArchiveValidationError("Archive manifest exceeds 8 MiB")
    if len(sizes) > ARCHIVE_MAX_MEMBERS or sum(sizes.values()) > ARCHIVE_MAX_TOTAL_UNCOMPRESSED:
        raise ProjectArchiveValidationError("Archive exceeds the member or expanded size limit")
    files = manifest.get("files") or {}
    seen = set()
    for entry in manifest["project"]["versions"]:
        size = 0
        for field in VERSION_FIELDS:
            name = entry["paths"][field]
            assert_safe_member_name(name, ProjectArchiveValidationError)
            if name in seen or name not in files:
                raise ProjectArchiveValidationError("Repeated or unchecked version member")
            seen.add(name)
            size += sizes[name]
        if size > MAX_RECORD:
            raise ProjectArchiveValidationError("Archive version exceeds 256 MiB")
        # A backend file is read alone, so it counts against the limit for a
        # member below and not against the limit for a version.
        for name in backend_members(entry).values():
            assert_safe_member_name(name, ProjectArchiveValidationError)
            if name in seen or name not in files:
                raise ProjectArchiveValidationError("Repeated or unchecked backend file")
            seen.add(name)
    if any(sizes[name] > MAX_RECORD for name in files):
        raise ProjectArchiveValidationError("Archive member exceeds 256 MiB")


def backend_members(entry: dict) -> dict[str, str]:
    """The backend's own files of one version: the member of each, by the
    name the backend gave it. Empty for a version without any."""
    members = entry.get(BACKEND_FILES) or {}
    if not isinstance(members, dict) or not all(
        isinstance(name, str) and isinstance(member, str) for name, member in members.items()
    ):
        raise ProjectArchiveValidationError("Invalid list of backend files")
    return members


class ProjectArchiveReader:
    """Keep one open ZIP across validation and use, even if its path changes."""

    def __init__(self, path: str, *, preflight: bool = False):
        try:
            self.reader = _open(path)
            try:
                self.manifest = _manifest(self.reader)
                sizes = {name: self.reader.declared_size(name) for name in self.reader.names()}
                validate_layout(self.manifest, sizes)
                self.entries = self.manifest["project"]["versions"]
                files = self.manifest["files"]
                for name, metadata in files.items():
                    if self.reader.member_sha256(name) != metadata["sha256"]:
                        raise ProjectArchiveChecksumError(f"Checksum mismatch for {name}")
                self.evidence = self._json(EVIDENCE) if EVIDENCE in files else None
                if preflight:
                    # Reject malformed later versions before the first remote write.
                    for entry in self.entries:
                        self.version(entry)
            except BaseException:
                self.close()
                raise
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ProjectArchiveValidationError("Invalid project archive") from exc

    def _json(self, name: str) -> Any:
        try:
            return json.loads(self.reader.read_bytes(name))
        except (ValueError, KeyError) as exc:
            raise ProjectArchiveValidationError(f"Invalid archive member: {name}") from exc

    def version(self, entry: dict) -> dict:
        version = {"entry": entry}
        for field in VERSION_FIELDS:
            value = self._json(entry["paths"][field])
            expected = dict if field in ("project", "bom") else list
            if not isinstance(value, expected):
                raise ProjectArchiveValidationError(f"Invalid archive field: {field}")
            version[field] = value
        return version

    def member(self, name: str) -> bytes:
        """One member as stored. Only a member the manifest lists is read:
        its checksum was verified when the archive was opened."""
        if name not in self.manifest["files"]:
            raise ProjectArchiveValidationError(f"Unchecked archive member: {name}")
        return self.reader.read_bytes(name)

    def close(self) -> None:
        self.reader.close()


def load_project_archive(path: str) -> dict[str, Any]:
    with closing(ProjectArchiveReader(path)) as archive:
        return {
            "manifest": archive.manifest,
            "versions": [archive.version(entry) for entry in archive.entries],
            "evidence": archive.evidence,
        }
