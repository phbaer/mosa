"""Protect persisted records before the first worker of a new image starts."""
import json
import os
import sqlite3
import uuid
import zipfile
from contextlib import ExitStack, closing
from pathlib import Path

from ..bundle_io import atomic_output
from ..file_io_services import atomic_write_bytes
from ..instance_stores import resolve_instance_stores, try_lock_exclusive, unlock
from ..version import BUILD_COMMIT, VERSION
from .errors import DumpError
from .export import export_dump, get_backup_path
from .verify import verify_dump


def image_identity():
    stamp = Path("/app/.mosa-image-id")
    return [VERSION, BUILD_COMMIT, os.getenv("MOSA_BUILD_NUMBER", "unknown"),
            stamp.read_text().strip() if stamp.is_file() else "source"]


def legacy_files(stores):
    for item in stores.legacy_inputs:
        path = Path(item.path)
        if item.name != "dt_cache_json":
            if path.is_file():
                yield path
            continue
        for pattern in ("projects.json", "projects_meta.json", "active_projects.json",
                        "analysis/*.json", "findings/*.json", "boms/*.json", "project_vulnerabilities/*.json"):
            for file in path.glob(pattern):
                if file.resolve() != file or not file.is_file():
                    raise DumpError("upgrade", f"Unexpected legacy input: {file}")
                yield file


def has_unrecognized_database(stores):
    for store in stores.sqlite_records:
        path = Path(store.path)
        if not path.exists():
            continue
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            ledger = db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='schema_migrations'").fetchone()
            if ledger is None:
                return True
            namespaces = {row[0] for row in db.execute("SELECT DISTINCT namespace FROM schema_migrations")}
            if not namespaces or namespaces.difference(store.namespaces):
                return True
    return False


def _say(message):
    """Console line for a step that can take minutes; the server is not up yet, so nothing else shows it."""
    print(f"[upgrade] {message}", flush=True)


def cold_backup(stores, legacy, identity):
    # With all instance and export locks held, WAL and rollback journals can
    # be copied alongside their DB without interpreting the previous schema.
    paths = set(legacy)
    for store in stores.sqlite_records:
        paths.update(Path(store.path + suffix) for suffix in ("", "-wal", "-journal"))
    paths.update(Path(item.path) for item in stores.config)
    target = Path(get_backup_path()) / f"mosa-before-upgrade-{uuid.uuid4().hex}.cold.zip"
    _say(f"Copying {len(paths)} files of the existing data into {target} (no dump could be made of the previous schema).")
    members = {}
    with atomic_output(str(target)) as handle:
        with zipfile.ZipFile(handle, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(paths):
                if path.is_symlink():
                    raise DumpError("upgrade", f"Unexpected symbolic link: {path}")
                if path.exists():
                    if not path.is_file():
                        raise DumpError("upgrade", f"Expected a regular file: {path}")
                    member = f"files/{len(members)}"
                    archive.write(path, member)
                    members[member] = str(path)
            archive.writestr("manifest.json", json.dumps({"target_image": identity, "files": members}, indent=2))
        handle.flush()
        _say("Verifying the copied files.")
        with zipfile.ZipFile(f"/proc/self/fd/{handle.fileno()}") as archive:
            if archive.testzip() is not None:
                raise DumpError("upgrade", "Cold backup failed verification")
    return str(target)


def prepare_upgrade():
    stores = resolve_instance_stores()
    marker = Path(stores.dt_cache_dir) / ".mosa-startup-image.json"
    identity = image_identity()
    with ExitStack() as locks:
        for path in stores.instance_lock_paths():
            fd = try_lock_exclusive(path)
            if fd is None:
                raise DumpError("upgrade", "Another process holds the instance lock")
            locks.callback(unlock, fd)
        if stores.journals():
            raise DumpError("upgrade", "Recover the unfinished restore before upgrading")
        if marker.exists() and json.loads(marker.read_bytes())["image"] == identity:
            return
        legacy = list(legacy_files(stores))
        existing = any(Path(item.path).exists() for item in (*stores.sqlite_records, *stores.config))
        backup = None
        if legacy or existing:
            _say("A new image is starting on existing data. Making a backup before any migration runs; "
                 "this can take several minutes on a large instance.")
            if not legacy and not has_unrecognized_database(stores):
                try:
                    _say("Exporting the instance dump.")
                    result = export_dump(label="mosa-before-upgrade", reason="scheduled", stores=stores)
                except DumpError as exc:
                    if exc.code != "E1":
                        raise
                else:
                    _say("Verifying the dump.")
                    verified = verify_dump(result.path, allow_unknown=False)
                    if verified.errors:
                        raise DumpError("upgrade", str(verified.errors[0]))
                    backup = result.path
            if backup is None:
                fd = try_lock_exclusive(stores.export_lock_path)
                if fd is None:
                    raise DumpError("upgrade", "Another export or restore is running")
                locks.callback(unlock, fd)
                backup = cold_backup(stores, legacy, identity)
            print(f"Verified pre-update backup: {backup}", flush=True)
        atomic_write_bytes(marker, json.dumps({"image": identity, "backup": backup}).encode(), mode=0o600)
        return backup
