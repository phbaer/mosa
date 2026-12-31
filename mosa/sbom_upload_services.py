"""Direct projects and their uploaded SBOMs (ADR 0038).

A direct project is owned by mosa: its SBOM is assembled here from the
uploads of each version and is never sent to a remote system. Each upload
is kept as received, with its digest, time, uploader and the source label
it was sent with. An upload is identified by the root of its SBOM: the
latest upload per root takes part in the assembly, so re-sending the same
SBOM replaces it and a different SBOM under the same label is kept beside it.

Tables live in the local database under the ``sbom_uploads`` migration
namespace.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import uuid
from collections import OrderedDict
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .local_store import get_default_database_path
from .project_names import NAME_RULE, is_valid_name
from .sbom_assembly import (
    Assembly,
    SbomTooLarge,
    SbomValidationError,
    assemble,
    parse_upload,
    upload_key,
    upload_root_identity,
)
from .sqlite_migration_services import run_sqlite_migrations

# Fixed namespace for direct version UUIDs. Changing it changes every UUID.
DIRECT_UUID_NAMESPACE = uuid.UUID("6f0c3b1e-6a4f-5b8e-9c2d-3f1a7e5d4b20")


def direct_project_uuid(project: str, version: str) -> str:
    return str(uuid.uuid5(DIRECT_UUID_NAMESPACE, f"{project}\x00{version}"))


MIGRATION_NAMESPACE = "sbom_uploads"
MAX_ROOT_NAME_LENGTH = 200
MAX_ROOT_CHILDREN = 50_000
SOURCE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")


class SbomUploadError(ValueError):
    """A request violates a rule. ``status`` is the HTTP status to return."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def get_migrations_path() -> Path:
    return Path(__file__).resolve().parent / "migrations" / MIGRATION_NAMESPACE


def _clean_name(value: str, what: str) -> str:
    """A project or version name without the spaces around it."""
    text = (value or "").strip()
    if not is_valid_name(text):
        raise SbomUploadError(f"{what} must be {NAME_RULE}")
    return text


def _clean_root_text(value: str, what: str, limit: int) -> str:
    text = (value or "").strip()
    if not text or len(text) > limit or any(ord(ch) < 32 for ch in text):
        raise SbomUploadError(f"{what} must be 1 to {limit} characters without control characters")
    return text


def _now_iso(now: datetime | None = None) -> str:
    return (now or datetime.now(UTC)).astimezone(UTC).isoformat()


# Total raw size of parsed uploads kept in memory.
PARSED_CACHE_BYTES = 256 * 1024 * 1024
PROJECT_UPLOAD_QUOTA = 2 * 1024**3
INSTANCE_UPLOAD_QUOTA = 16 * 1024**3


class SbomUploadStore:
    def __init__(self, path: str | None = None, logger: Any = None) -> None:
        self._configured_path = path
        self.logger = logger
        self._lock = threading.RLock()
        self._initialized_path: str | None = None
        self._restore_connection: sqlite3.Connection | None = None
        # Parsed uploads by upload id. An upload never changes, so an entry is
        # valid until it is evicted; the total raw size is bounded.
        self._parsed: OrderedDict[str, tuple[dict[str, Any], int]] = OrderedDict()
        self._parsed_bytes = 0

    @property
    def path(self) -> str:
        return self._configured_path or get_default_database_path()

    def reset(self, path: str | None = None) -> None:
        with self._lock:
            self._configured_path = path
            self._initialized_path = None
            self._parsed.clear()
            self._parsed_bytes = 0

    def _remember(self, upload_id: str, raw_size: int, bom: dict[str, Any]) -> None:
        with self._lock:
            if upload_id in self._parsed or raw_size > PARSED_CACHE_BYTES:
                return
            self._parsed[upload_id] = (bom, raw_size)
            self._parsed_bytes += raw_size
            while self._parsed_bytes > PARSED_CACHE_BYTES and self._parsed:
                _key, (_bom, size) = self._parsed.popitem(last=False)
                self._parsed_bytes -= size

    def _parsed_upload(self, upload_id: str, raw: bytes) -> dict[str, Any]:
        with self._lock:
            hit = self._parsed.get(upload_id)
            if hit is not None:
                self._parsed.move_to_end(upload_id)
                return hit[0]
        # A stored upload passed ``parse_upload`` when it was accepted and never
        # changes, so it is only decoded here. Validating it again would cost the
        # schema check on every first read after a restart (minutes of CPU for a
        # large SBOM), and a stricter schema in a later release would make a
        # stored version unreadable.
        bom = json.loads(raw)
        self._remember(upload_id, len(raw), bom)
        return bom

    def _connect(self) -> sqlite3.Connection:
        path = self.path
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        connection = sqlite3.connect(path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        # SQLite enforces a foreign key only on a connection that asks for it.
        # With it, an upload cannot be stored for a project that does not exist.
        connection.execute("PRAGMA foreign_keys=ON")
        if self._initialized_path != path:
            run_sqlite_migrations(
                connection,
                namespace=MIGRATION_NAMESPACE,
                migrations_path=get_migrations_path(),
                logger=self.logger,
            )
            self._initialized_path = path
        return connection

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """A connection for one unit of work: committed when the block ends,
        rolled back when it raises, and closed either way. One at a time."""
        with self._lock:
            if self._restore_connection is not None:
                yield self._restore_connection
                return
            with closing(self._connect()) as connection, connection:
                yield connection

    @contextmanager
    def atomic_restore(self) -> Iterator[None]:
        """Publish a version's replacement uploads and root edits together."""
        with self._lock, closing(self._connect()) as connection, connection:
            if self._restore_connection is not None:
                raise RuntimeError("Nested SBOM restores are not supported")
            connection.execute("BEGIN IMMEDIATE")
            self._restore_connection = connection
            try:
                yield
            finally:
                self._restore_connection = None

    # -- direct projects -------------------------------------------------

    def create_direct_project(self, name: str, *, created_by: str, now: datetime | None = None) -> dict[str, Any]:
        project = _clean_name(name, "Project name")
        stamp = _now_iso(now)
        with self._transaction() as connection:
            # Names are compared without case, as in every backend. Checked in
            # the transaction that inserts, so two requests at once cannot
            # create "Shop" and "shop".
            for existing in connection.execute("SELECT name FROM direct_projects").fetchall():
                if existing["name"].casefold() == project.casefold():
                    raise SbomUploadError(f"{existing['name']} already exists as a direct project", status=409)
            connection.execute(
                "INSERT INTO direct_projects (name, created_at, created_by) VALUES (?, ?, ?)",
                (project, stamp, created_by),
            )
        return {"name": project, "created_at": stamp, "created_by": created_by}

    def delete_direct_project(self, name: str) -> dict[str, Any]:
        """Delete a direct project with every upload and root edit of its
        versions. Returns how many uploads were removed. The name is free
        again afterwards."""
        project = _clean_name(name, "Project name")
        with self._transaction() as connection:
            if connection.execute("SELECT 1 FROM direct_projects WHERE name = ?", (project,)).fetchone() is None:
                raise SbomUploadError(f"{project} is not a direct project", status=404)
            removed = connection.execute(
                "DELETE FROM sbom_uploads WHERE project = ?", (project,)
            ).rowcount
            connection.execute("DELETE FROM sbom_root_overrides WHERE project = ?", (project,))
            connection.execute("DELETE FROM direct_projects WHERE name = ?", (project,))
        return {"name": project, "uploads_removed": removed}

    def is_direct(self, name: str) -> bool:
        with self._transaction() as connection:
            return connection.execute(
                "SELECT 1 FROM direct_projects WHERE name = ?", (name,)
            ).fetchone() is not None

    def list_direct_projects(self) -> list[str]:
        with self._transaction() as connection:
            rows = connection.execute("SELECT name FROM direct_projects ORDER BY name").fetchall()
        return [row["name"] for row in rows]

    def list_sources(self, project: str, version: str) -> list[dict[str, Any]]:
        """The latest upload of each root key of one version, by key. ``key``
        identifies the upload; ``source`` is the label its latest uploader used."""
        with self._transaction() as connection:
            rows = connection.execute(
                """
                SELECT root_key, source, upload_id, digest, size_bytes, components,
                       uploaded_at, uploader
                FROM sbom_uploads
                WHERE project = ? AND version = ?
                ORDER BY seq DESC
                """,
                (project, version),
            ).fetchall()
        latest: dict[str, dict[str, Any]] = {}
        for row in rows:
            latest.setdefault(row["root_key"], {
                "key": row["root_key"],
                "source": row["source"],
                "upload_id": row["upload_id"],
                "digest": f"sha256:{row['digest']}",
                "size_bytes": row["size_bytes"],
                "components": row["components"],
                "uploaded_at": row["uploaded_at"],
                "uploader": row["uploader"],
            })
        return [latest[key] for key in sorted(latest)]

    def remove_source(self, project: str, version: str, key: str) -> int:
        """Delete every upload with one root key of a version. Returns how many."""
        with self._transaction() as connection:
            cursor = connection.execute(
                "DELETE FROM sbom_uploads WHERE project = ? AND version = ? AND root_key = ?",
                (project, version, key),
            )
            removed = cursor.rowcount
            connection.execute(
                "DELETE FROM sbom_root_overrides WHERE project = ? AND version = ? AND root_key = ?",
                (project, version, key),
            )
        if removed == 0:
            raise SbomUploadError(f"{key} has no uploads in {project} {version}", status=404)
        return removed

    def remove_version(self, project: str, version: str) -> int:
        """Delete every upload of one version. Returns how many."""
        with self._transaction() as connection:
            cursor = connection.execute(
                "DELETE FROM sbom_uploads WHERE project = ? AND version = ?",
                (project, version),
            )
            removed = cursor.rowcount
            connection.execute(
                "DELETE FROM sbom_root_overrides WHERE project = ? AND version = ?",
                (project, version),
            )
        if removed == 0:
            raise SbomUploadError(f"{project} has no uploads for version {version}", status=404)
        return removed

    def list_versions(self, project: str) -> list[dict[str, Any]]:
        """Each version of a direct project with its source count and the
        time of its latest upload, newest upload first."""
        with self._transaction() as connection:
            rows = connection.execute(
                """
                SELECT version,
                       COUNT(DISTINCT root_key) AS sources,
                       MAX(uploaded_at) AS last_uploaded_at
                FROM sbom_uploads
                WHERE project = ?
                GROUP BY version
                ORDER BY last_uploaded_at DESC
                """,
                (project,),
            ).fetchall()
        return [
            {
                "version": row["version"],
                "sources": row["sources"],
                "last_uploaded_at": row["last_uploaded_at"],
            }
            for row in rows
        ]

    def version_by_uuid(self, project_uuid: str) -> dict[str, Any] | None:
        """Backfill pre-index uploads once, including rows from older restores."""
        with self._transaction() as connection:
            missing = connection.execute(
                "SELECT DISTINCT project, version FROM sbom_uploads WHERE version_uuid IS NULL"
            ).fetchall()
            if missing:
                connection.executemany(
                    "UPDATE sbom_uploads SET version_uuid = ? WHERE project = ? AND version = ? AND version_uuid IS NULL",
                    [(direct_project_uuid(project, version), project, version) for project, version in missing],
                )
            row = connection.execute(
                """SELECT project, version, COUNT(DISTINCT root_key) AS sources,
                          MAX(uploaded_at) AS last_uploaded_at
                   FROM sbom_uploads WHERE version_uuid = ? GROUP BY project, version""",
                (project_uuid,),
            ).fetchone()
        return dict(row) if row else None

    def version_revisions(self, project: str, version: str | None = None) -> dict[str, str]:
        """Per version of a direct project, a value that changes whenever its
        assembled SBOM can change: with every upload, every deletion of an
        upload and every edit or reset of a created root.

        It is a hash of what the assembly is built from: the id of the latest
        upload of each root key, and the root edits. The documents are not
        read. The sync scheduler takes it as the version's change hint
        (``DirectVersion.as_project``)."""
        condition = "project = ?" if version is None else "project = ? AND version = ?"
        params = (project,) if version is None else (project, version)
        with self._transaction() as connection:
            uploads = connection.execute(
                f"""
                SELECT version, root_key, upload_id FROM sbom_uploads
                WHERE seq IN (
                    SELECT MAX(seq) FROM sbom_uploads WHERE {condition} GROUP BY version, root_key
                )
                ORDER BY version, root_key
                """,
                params,
            ).fetchall()
            edits = connection.execute(
                f"""
                SELECT version, root_key, root_name, root_version, children
                FROM sbom_root_overrides WHERE {condition} ORDER BY version, root_key
                """,
                params,
            ).fetchall()
        inputs: dict[str, list[tuple[str, ...]]] = {}
        for row in uploads:
            inputs.setdefault(row["version"], []).append(("upload", row["root_key"], row["upload_id"]))
        for row in edits:
            if row["version"] in inputs:
                inputs[row["version"]].append(
                    ("root", row["root_key"], row["root_name"], row["root_version"], row["children"])
                )
        return {
            version: hashlib.sha256(json.dumps(parts).encode("utf-8")).hexdigest()[:16]
            for version, parts in inputs.items()
        }

    # -- uploads ---------------------------------------------------------

    def accept(
        self,
        project: str,
        version: str,
        source: str,
        raw: bytes,
        *,
        uploader: str,
        token_id: str,
        now: datetime | None = None,
        limits: dict[str, int] | None = None,
        allowed_roots: frozenset[str] | None = None,
        allowed_identities: frozenset[str] = frozenset(),
    ) -> dict[str, Any]:
        """Validate and store one upload. Returns its metadata.

        ``allowed_roots`` is given for a token: the root keys it may upload.
        ``allowed_identities`` are the roots it may upload at every version.
        """
        if not self.is_direct(project):
            raise SbomUploadError(f"{project} is not a direct project", status=404)
        version = _clean_name(version, "Version")
        if not SOURCE_PATTERN.match(source or ""):
            raise SbomUploadError("source must be 1 to 100 letters, digits, '.', '_', '-' or '/'")
        try:
            bom = parse_upload(raw, limits)
        except SbomTooLarge as exc:
            raise SbomUploadError(str(exc), status=413) from exc
        except SbomValidationError as exc:
            raise SbomUploadError(str(exc), status=400) from exc

        upload_id = uuid.uuid4().hex
        digest = hashlib.sha256(raw).hexdigest()
        key = upload_key(bom, digest)
        if allowed_roots is not None and key not in allowed_roots:
            identity = upload_root_identity(bom)
            if identity is None or identity not in allowed_identities:
                raise SbomUploadError(f"This token may not upload SBOMs for the root {key}", status=403)
        stamp = _now_iso(now)
        with self._transaction() as connection:
            if not connection.in_transaction:
                connection.execute("BEGIN IMMEDIATE")
            # Checked again in the transaction that stores the upload: a project
            # deleted while the document was parsed must not keep an upload, or
            # a later project of the same name would inherit it.
            if connection.execute("SELECT 1 FROM direct_projects WHERE name = ?", (project,)).fetchone() is None:
                raise SbomUploadError(f"{project} is not a direct project", status=404)
            if allowed_roots is not None:
                current = connection.execute(
                    """SELECT upload_id, digest, uploaded_at, source FROM sbom_uploads
                       WHERE project = ? AND version = ? AND root_key = ? ORDER BY seq DESC LIMIT 1""",
                    (project, version, key),
                ).fetchone()
                if current is not None and current["digest"] == digest:
                    return {
                        "upload_id": current["upload_id"], "project": project, "version": version,
                        "key": key, "source": current["source"], "digest": f"sha256:{digest}",
                        "size_bytes": len(raw), "components": len(bom.get("components") or []),
                        "uploaded_at": current["uploaded_at"],
                    }
            total, project_total = connection.execute(
                """SELECT COALESCE(SUM(size_bytes), 0),
                          COALESCE(SUM(CASE WHEN project = ? THEN size_bytes ELSE 0 END), 0)
                   FROM sbom_uploads""",
                (project,),
            ).fetchone()
            if total + len(raw) > INSTANCE_UPLOAD_QUOTA or project_total + len(raw) > PROJECT_UPLOAD_QUOTA:
                raise SbomUploadError("SBOM upload storage quota exceeded", status=507)
            connection.execute(
                """
                INSERT INTO sbom_uploads (
                    upload_id, project, version, source, root_key, digest, size_bytes,
                    uploaded_at, uploader, token_id, document, components, version_uuid
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (upload_id, project, version, source, key, digest, len(raw), stamp, uploader, token_id,
                 sqlite3.Binary(raw), len(bom.get("components") or []), direct_project_uuid(project, version)),
            )
        self._remember(upload_id, len(raw), bom)
        return {
            "upload_id": upload_id,
            "project": project,
            "version": version,
            "key": key,
            "source": source,
            "digest": f"sha256:{digest}",
            "size_bytes": len(raw),
            "components": len(bom.get("components") or []),
            "uploaded_at": stamp,
        }

    def current_uploads(self, project: str, version: str) -> list[tuple[str, dict[str, Any]]]:
        """The latest upload of each root key for one version, as (key, bom).

        Only the latest upload of each key is read; superseded documents
        stay in the table. Each parsed upload is cached by its id.
        """
        with self._transaction() as connection:
            rows = self._current_upload_rows(connection, project, version)
        return self._decode_upload_rows(rows)

    @staticmethod
    def _current_upload_rows(connection: sqlite3.Connection, project: str, version: str) -> list[sqlite3.Row]:
        return connection.execute(
            """
            SELECT root_key, upload_id, document FROM sbom_uploads
            WHERE project = ? AND version = ?
              AND seq IN (
                SELECT MAX(seq) FROM sbom_uploads
                WHERE project = ? AND version = ?
                GROUP BY root_key
              )
            ORDER BY root_key
            """,
            (project, version, project, version),
        ).fetchall()

    def _decode_upload_rows(self, rows: list[sqlite3.Row]) -> list[tuple[str, dict[str, Any]]]:
        return [
            (row["root_key"], self._parsed_upload(row["upload_id"], bytes(row["document"])))
            for row in rows
        ]

    def upload_document(self, upload_id: str) -> bytes:
        """One upload as it was received. ``list_sources`` names the uploads a
        version is assembled from; this reads the bytes of one of them, for a
        copy of the version elsewhere (the project archive)."""
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT document FROM sbom_uploads WHERE upload_id = ?", (upload_id,)
            ).fetchone()
        if row is None:
            raise SbomUploadError(f"There is no upload {upload_id}", status=404)
        return bytes(row["document"])

    def root_edits(self, project: str, version: str) -> list[dict[str, Any]]:
        """The edits of the created roots of one version, by upload key, each
        with who made it and when."""
        with self._transaction() as connection:
            rows = connection.execute(
                """
                SELECT root_key, root_name, root_version, children, updated_at, updated_by
                FROM sbom_root_overrides WHERE project = ? AND version = ? ORDER BY root_key
                """,
                (project, version),
            ).fetchall()
        return [
            {
                "key": row["root_key"],
                "name": row["root_name"],
                "version": row["root_version"],
                "children": json.loads(row["children"]),
                "updated_at": row["updated_at"],
                "updated_by": row["updated_by"],
            }
            for row in rows
        ]

    def _root_overrides(self, connection: sqlite3.Connection, project: str, version: str) -> dict[str, dict[str, Any]]:
        rows = connection.execute(
            """
            SELECT root_key, root_name, root_version, children
            FROM sbom_root_overrides WHERE project = ? AND version = ?
            """,
            (project, version),
        ).fetchall()
        return {
            row["root_key"]: {
                "name": row["root_name"],
                "version": row["root_version"],
                "children": json.loads(row["children"]),
            }
            for row in rows
        }

    def assembled(self, project: str, version: str) -> dict[str, Any]:
        """The project SBOM for one version, with conflicts, skipped items
        and the roots of each source.

        ``sources`` is 0 when nothing was uploaded for the version: an empty
        result, which is not the same as a version with no components.
        """
        with self._transaction() as connection:
            if not connection.in_transaction:
                connection.execute("BEGIN")
            overrides = self._root_overrides(connection, project, version)
            rows = self._current_upload_rows(connection, project, version)
        uploads = self._decode_upload_rows(rows)
        result: Assembly = assemble(
            uploads, project_name=project, project_version=version, root_overrides=overrides,
        )
        return {
            "project": project,
            "version": version,
            "sources": len(uploads),
            "bom": result.bom,
            "conflicts": [
                {"component": c.key, "field": c.field, "sources": c.sources}
                for c in result.conflicts
            ],
            "skipped": result.skipped,
            "unresolved_refs": result.unresolved_refs,
            "roots": result.roots,
        }

    # -- roots mosa creates ----------------------------------------------

    def set_created_root(
        self,
        project: str,
        version: str,
        key: str,
        *,
        name: str,
        root_version: str,
        children: list[str],
        user: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Edit a root that mosa created for upload ``key``: its name, version
        and the components it depends on. Refused for an upload whose SBOM
        has its own root. Children must be component keys of the
        version. Returns the root as the assembly now shows it."""
        root_name = _clean_root_text(name, "Root name", MAX_ROOT_NAME_LENGTH)
        label = _clean_root_text(root_version, "Root version", 100)
        if not isinstance(children, list) or len(children) > MAX_ROOT_CHILDREN:
            raise SbomUploadError(f"children must be a list of at most {MAX_ROOT_CHILDREN} component keys")
        if not all(isinstance(child, str) and child for child in children):
            raise SbomUploadError("children must be component keys")
        wanted = list(dict.fromkeys(children))
        with self._lock:
            if not self.is_direct(project):
                raise SbomUploadError(f"{project} is not a direct project", status=404)
            current = self.assembled(project, version)
            root = next((r for r in current["roots"] if r["source"] == key), None)
            if root is None:
                raise SbomUploadError(f"{key} has no upload in {project} {version}", status=404)
            if not root["created"]:
                raise SbomUploadError(
                    f"The root of {key} comes from its SBOM; only roots mosa created can be edited",
                    status=409,
                )
            known = {c.get("bom-ref") for c in current["bom"]["components"]}
            unknown = [child for child in wanted if child not in known or child == root["key"]]
            if unknown:
                raise SbomUploadError(
                    "Unknown components: " + ", ".join(unknown[:10]), status=400,
                )
            stamp = _now_iso(now)
            with self._transaction() as connection:
                connection.execute(
                    """
                    INSERT OR REPLACE INTO sbom_root_overrides (
                        project, version, root_key, root_name, root_version,
                        children, updated_at, updated_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (project, version, key, root_name, label,
                     json.dumps(wanted), stamp, user),
                )
        updated = self.assembled(project, version)
        return next(r for r in updated["roots"] if r["source"] == key)

    def reset_created_root(self, project: str, version: str, key: str) -> None:
        """Drop the edit of a created root, so it shows mosa's defaults again."""
        with self._transaction() as connection:
            cursor = connection.execute(
                "DELETE FROM sbom_root_overrides WHERE project = ? AND version = ? AND root_key = ?",
                (project, version, key),
            )
        if cursor.rowcount == 0:
            raise SbomUploadError(f"{key} has no edited root in {project} {version}", status=404)
