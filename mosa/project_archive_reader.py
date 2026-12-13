"""Project ZIP layout, size limits and verified version reads."""

import json
from contextlib import closing
from typing import Any

from .bundle_io import ZipBundleReader, assert_safe_member_name

ARCHIVE_SCHEMA_VERSION = "mosa.project-archive/v2"
ARCHIVE_FILE_SUFFIX = ".mosa-project-archive.zip"


class ProjectArchiveError(Exception):
    pass


class ProjectArchiveVersionError(ProjectArchiveError):
    pass


class ProjectArchiveChecksumError(ProjectArchiveError):
    pass


class ProjectArchiveValidationError(ProjectArchiveError):
    pass


ARCHIVE_MAX_MEMBERS = 10_000
ARCHIVE_MAX_TOTAL_UNCOMPRESSED = 16 * 1024**3
MAX_MANIFEST = 8 * 1024**2
MAX_RECORD = 256 * 1024**2
EVIDENCE = "evidence/supporting-material.json"
VERSION_FIELDS = ("project", "bom", "findings", "vulnerabilities", "assessments")


def _open(path: str) -> ZipBundleReader:
    return ZipBundleReader(
        path, max_members=ARCHIVE_MAX_MEMBERS,
        max_total_uncompressed=ARCHIVE_MAX_TOTAL_UNCOMPRESSED,
        max_ratio=None, max_line_bytes=MAX_RECORD,
    )


def _manifest(reader: ZipBundleReader) -> dict[str, Any]:
    if reader.declared_size("manifest.json") > MAX_MANIFEST:
        raise ProjectArchiveValidationError("Archive manifest exceeds 8 MiB")
    manifest = json.loads(reader.read_bytes("manifest.json"))
    schema = manifest.get("schema_version")
    if schema not in (ARCHIVE_SCHEMA_VERSION, "mosa.project-archive/v1", "dtvp.project-archive/v1"):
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
    if any(sizes[name] > MAX_RECORD for name in files):
        raise ProjectArchiveValidationError("Archive member exceeds 256 MiB")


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

    def close(self) -> None:
        self.reader.close()


def load_project_archive(path: str) -> dict[str, Any]:
    with closing(ProjectArchiveReader(path)) as archive:
        return {
            "manifest": archive.manifest,
            "versions": [archive.version(entry) for entry in archive.entries],
            "evidence": archive.evidence,
        }
