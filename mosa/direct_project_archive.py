"""A direct project version in a project archive (ADR 0024, decision 13).

A direct version is assembled from its uploads and from the edits of the
roots mosa created (ADR 0023). The archive keeps exactly these, so the
version can be rebuilt from them through the upload store:

    uploads.json             the index: every upload and every root edit
    uploads/0001.cdx.json    each upload as it was received, a file of its own

Only the uploads the version is assembled from are kept: the latest upload
of each root. An earlier upload of the same root is not part of the version.

The functions here block (they read and write SQLite) and run in a worker
thread (``DirectProjectBackend``).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from typing import Any

from .bundle_io import stable_json_bytes
from .ports import ArchivedVersion, ArchiveFile, ArchiveRefused
from .sbom_upload_services import SbomUploadError, SbomUploadStore

INDEX_FILE = "uploads.json"
INDEX_SCHEMA = "mosa.direct-version/1"
# The token of an upload is not kept in an archive. A restored upload says
# instead that an archive stored it, as a browser upload says "session".
RESTORED_TOKEN_ID = "archive"


# -- export ------------------------------------------------------------------


def version_files(store: SbomUploadStore, project: str, version: str) -> list[ArchiveFile]:
    """The index and one file for each upload the version is assembled from."""
    sources = store.list_sources(project, version)
    uploads = [_index_entry(number, source) for number, source in enumerate(sources, start=1)]
    index = {
        "schema": INDEX_SCHEMA,
        "uploads": uploads,
        "root_edits": store.root_edits(project, version),
    }
    documents = [
        ArchiveFile(entry["file"], partial(store.upload_document, source["upload_id"]))
        for entry, source in zip(uploads, sources)
    ]
    return [ArchiveFile(INDEX_FILE, lambda: stable_json_bytes(index)), *documents]


def _index_entry(number: int, source: dict[str, Any]) -> dict[str, Any]:
    """What the index says of one upload: where its bytes are, and the facts
    the store recorded when it was accepted."""
    return {
        "file": f"uploads/{number:04d}.cdx.json",
        "key": source["key"],
        "source": source["source"],
        "digest": source["digest"],
        "size_bytes": source["size_bytes"],
        "uploader": source["uploader"],
        "uploaded_at": source["uploaded_at"],
    }


# -- import ------------------------------------------------------------------


@dataclass(frozen=True)
class _Upload:
    """One upload of the index, with the file that holds its bytes."""

    file: ArchiveFile
    key: str
    source: str
    digest: str
    uploader: str
    uploaded_at: datetime


@dataclass(frozen=True)
class _RootEdit:
    key: str
    name: str
    version: str
    children: list[str]
    updated_by: str
    updated_at: datetime


def restore_version(store: SbomUploadStore, archived: ArchivedVersion) -> None:
    """Make the version be assembled from exactly the uploads and root edits
    of the archive, whether it exists or not.

    Every upload goes through ``SbomUploadStore.accept`` and every root edit
    through ``set_created_root``, so both are validated like new ones. An
    upload the version has and the archive does not is removed only after
    all uploads of the archive were accepted. SQLite publishes the new
    version only after every upload and root edit succeeds.
    """
    uploads, root_edits = _read_index(archived)
    # The store derives the key of an upload from its document. It is the key
    # of the archive unless the upload was stored before keys existed.
    with store.atomic_restore():
        keys = {upload.key: _accept(store, archived, upload) for upload in uploads}
        if len(keys) != len(uploads) or len(set(keys.values())) != len(uploads):
            raise ArchiveRefused("A direct project archive contains duplicate SBOM roots")
        _remove_other_uploads(store, archived, kept=set(keys.values()))
        _replace_root_edits(store, archived, {keys.get(edit.key, edit.key): edit for edit in root_edits})


def _read_index(archived: ArchivedVersion) -> tuple[list[_Upload], list[_RootEdit]]:
    """The uploads and root edits the index lists, checked before anything
    is written. An archive is untrusted input."""
    files = {file.name: file for file in archived.files}
    if INDEX_FILE not in files:
        raise ArchiveRefused(
            f"The archive holds no uploads for {archived.project} {archived.version}. A direct "
            "version is rebuilt from its uploads, so only the archive of a direct project can be applied."
        )
    try:
        index = json.loads(files[INDEX_FILE].read())
        if index["schema"] != INDEX_SCHEMA:
            raise ValueError(f"unknown schema {index['schema']!r}")
        uploads = [_upload(entry, files) for entry in index["uploads"]]
        root_edits = [_root_edit(entry) for entry in index["root_edits"]]
    except (KeyError, TypeError, ValueError) as exc:
        raise ArchiveRefused(
            f"The upload index of {archived.project} {archived.version} is invalid: {exc}"
        ) from exc
    if not uploads:
        raise ArchiveRefused(f"The archive lists no upload for {archived.project} {archived.version}")
    return uploads, root_edits


def _text(entry: Any, field: str) -> str:
    value = entry.get(field) if isinstance(entry, dict) else None
    if not isinstance(value, str):
        raise ValueError(f"an entry has no text {field!r}")
    return value


def _time(entry: Any, field: str) -> datetime:
    """A time of the index. One without a zone is refused: the store would
    read it as local time, which the archive cannot have meant."""
    value = datetime.fromisoformat(_text(entry, field))
    if value.tzinfo is None:
        raise ValueError(f"the time {field!r} names no time zone")
    return value


def _upload(entry: Any, files: dict[str, ArchiveFile]) -> _Upload:
    name = _text(entry, "file")
    if name not in files:
        raise ValueError(f"the archive does not hold the file {name}")
    return _Upload(
        file=files[name],
        key=_text(entry, "key"),
        source=_text(entry, "source"),
        digest=_text(entry, "digest"),
        uploader=_text(entry, "uploader"),
        uploaded_at=_time(entry, "uploaded_at"),
    )


def _root_edit(entry: Any) -> _RootEdit:
    children = entry.get("children") if isinstance(entry, dict) else None
    if not isinstance(children, list):
        raise ValueError("a root edit has no list 'children'")
    return _RootEdit(
        key=_text(entry, "key"),
        name=_text(entry, "name"),
        version=_text(entry, "version"),
        children=children,
        updated_by=_text(entry, "updated_by"),
        updated_at=_time(entry, "updated_at"),
    )


def _accept(store: SbomUploadStore, archived: ArchivedVersion, upload: _Upload) -> str:
    """Store one upload with its uploader and time, and return its key."""
    raw = upload.file.read()
    if f"sha256:{hashlib.sha256(raw).hexdigest()}" != upload.digest:
        raise ArchiveRefused(
            f"The upload {upload.source} of {archived.project} {archived.version} "
            "does not have the digest the archive records for it"
        )
    try:
        stored = store.accept(
            archived.project, archived.version, upload.source, raw,
            uploader=upload.uploader, token_id=RESTORED_TOKEN_ID, now=upload.uploaded_at,
        )
    except SbomUploadError as exc:
        raise ArchiveRefused(
            f"The upload {upload.source} of {archived.project} {archived.version} was refused: {exc}"
        ) from exc
    return stored["key"]


def _remove_other_uploads(store: SbomUploadStore, archived: ArchivedVersion, *, kept: set[str]) -> None:
    """Remove the uploads of an existing version that the archive does not
    have, with their root edits."""
    for source in store.list_sources(archived.project, archived.version):
        if source["key"] not in kept:
            store.remove_source(archived.project, archived.version, source["key"])


def _replace_root_edits(
    store: SbomUploadStore, archived: ArchivedVersion, wanted: dict[str, _RootEdit],
) -> None:
    """Leave the version with the root edits of the archive, by upload key,
    and no other."""
    for current in store.root_edits(archived.project, archived.version):
        if current["key"] not in wanted:
            store.reset_created_root(archived.project, archived.version, current["key"])
    for key, edit in wanted.items():
        try:
            store.set_created_root(
                archived.project, archived.version, key,
                name=edit.name, root_version=edit.version, children=edit.children,
                user=edit.updated_by, now=edit.updated_at,
            )
        except SbomUploadError as exc:
            raise ArchiveRefused(
                f"The root edit of {key} in {archived.project} {archived.version} was refused: {exc}"
            ) from exc
