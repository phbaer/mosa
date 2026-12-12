"""Recognize retired workspace files without traversing user directories."""
import hashlib
import os
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path

from .instance_stores import resolve_instance_stores, try_lock_exclusive


# Registry key and conventional basename. Never accept a client-supplied path.
ARTIFACTS = {
    "proposals": ("json:tmrescore_proposals", "tmrescore_proposals.json"),
    "guidance": ("config:auto_analysis_guidance", "auto_analysis_guidance.json"),
    "reports": ("legacy:code_analysis_results_json", "code_analysis_results.json"),
    "diagnostics": ("cache:code_analysis_diagnostics", "code_analysis_results.sqlite.diagnostics.sqlite"),
}


class CleanupConflict(Exception):
    pass


@contextmanager
def _workspace_directory():
    try:
        fd = os.open("data", os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        yield None
        return
    try:
        yield fd
    finally:
        os.close(fd)


def _candidate(key, fd, paths):
    registry_key, name = ARTIFACTS[key]
    path = str(Path.cwd() / "data" / name)
    if paths.get(registry_key) != path or any(
        other != registry_key and value == path for other, value in paths.items()
    ):
        return None
    try:
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        return None
    if key == "diagnostics" and any(
        os.path.lexists(path + suffix) for suffix in ("-shm", "-wal", "-journal")
    ):
        return None
    revision = _revision(info)
    return {"id": key, "path": f"data/{name}", "bytes": info.st_size, "revision": revision}


def _revision(info):
    identity = (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size)
    return hashlib.sha256(repr(identity).encode()).hexdigest()


def _remove_reviewed_file(fd, name, revision):
    # Pin the reviewed inode. rename changes ctime, so verify the preview
    # before the move and compare the pinned identity and contents afterwards.
    opened = os.open(name, getattr(os, "O_PATH", os.O_RDONLY | os.O_NONBLOCK) | os.O_NOFOLLOW, dir_fd=fd)
    try:
        reviewed = os.fstat(opened)
        if _revision(reviewed) != revision:
            raise CleanupConflict("The file changed. Refresh the list.")
        directory = ".mosa-cleanup"
        try:
            os.mkdir(directory, mode=0o700, dir_fd=fd)
        except FileExistsError:
            pass
        private = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        try:
            metadata = os.fstat(private)
            if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
                raise CleanupConflict("The cleanup recovery directory must be private and owned by mosa.")
            retained = f"{secrets.token_hex(16)}-{name}"
            os.rename(name, retained, src_dir_fd=fd, dst_dir_fd=private)
            moved = os.stat(retained, dir_fd=private, follow_symlinks=False)
            if (not os.path.samestat(reviewed, moved) or moved.st_nlink != 1
                    or moved.st_size != reviewed.st_size or moved.st_mtime_ns != reviewed.st_mtime_ns):
                raise CleanupConflict(f"The file changed. Recover the retained entry from data/{directory}/{retained}.")
            os.unlink(retained, dir_fd=private)
        finally:
            os.close(private)
    finally:
        os.close(opened)


def _paths(stores):
    paths = stores.as_comparable()
    paths.update({f"legacy:{item.name}": item.path for item in stores.legacy_inputs})
    return paths


def list_artifacts():
    paths = _paths(resolve_instance_stores())
    with _workspace_directory() as fd:
        if fd is None:
            return []
        return [row for key in ARTIFACTS if (row := _candidate(key, fd, paths))]


def remove_artifact(key, revision):
    if key not in ARTIFACTS:
        raise KeyError(key)
    stores = resolve_instance_stores()
    lock = try_lock_exclusive(stores.export_lock_path)
    if lock is None:
        raise CleanupConflict("Workspace maintenance is in progress. Refresh and retry.")
    try:
        with _workspace_directory() as fd:
            row = _candidate(key, fd, _paths(stores)) if fd is not None else None
            if row is None or row["revision"] != revision:
                raise CleanupConflict("The file changed or is no longer available. Refresh the list.")
            try:
                _remove_reviewed_file(fd, ARTIFACTS[key][1], revision)
            except FileNotFoundError as exc:
                raise CleanupConflict("The file has already been removed.") from exc
    finally:
        os.close(lock)
