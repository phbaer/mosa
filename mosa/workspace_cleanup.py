"""List files in the workspace ``data/`` directory that this version does not use.

A file is in use when this version resolves it: a store, setting, cache, legacy
input or lock, or a SQLite side file of one. Mosa's own ``.mosa-*`` files are
in use too. Directories, links and hard links are never listed. A listed file
is removed only if it is still the reviewed file (same identity, size and
modification time) when it is moved aside.
"""
import hashlib
import os
import secrets
import stat
from contextlib import contextmanager

from .instance_stores import resolve_instance_stores, try_lock_exclusive

SIDE_SUFFIXES = ("-wal", "-shm", "-journal")
INTERNAL_PREFIX = ".mosa-"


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


def _owned_paths(stores):
    """Real paths of every file this version resolves, with SQLite side files."""
    paths = [store.path for store in stores.sqlite_records]
    paths += [item.path for item in (*stores.config, *stores.caches, *stores.legacy_inputs)]
    paths += [stores.lock_path, stores.export_lock_path, stores.registry_path]
    paths += [*stores.journals(), *stores.instance_lock_paths()]
    owned = set()
    for path in paths:
        real = os.path.realpath(path)
        owned.add(real)
        owned.update(real + suffix for suffix in SIDE_SUFFIXES)
    return owned


def _listable_name(name):
    return bool(name) and name not in (".", "..") and "/" not in name and "\0" not in name


def _candidate(name, fd, owned):
    if not _listable_name(name) or name.startswith(INTERNAL_PREFIX):
        return None
    path = os.path.realpath(os.path.join(os.getcwd(), "data", name))
    if path in owned:
        return None
    # The side file of a database that is still there belongs to it.
    if any(name.endswith(suffix) and os.path.lexists(path[: -len(suffix)]) for suffix in SIDE_SUFFIXES):
        return None
    try:
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        return None
    return {"id": name, "path": f"data/{name}", "bytes": info.st_size, "revision": _revision(info)}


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


def list_artifacts():
    owned = _owned_paths(resolve_instance_stores())
    with _workspace_directory() as fd:
        if fd is None:
            return []
        return [row for name in sorted(os.listdir(fd)) if (row := _candidate(name, fd, owned))]


def remove_artifact(name, revision):
    if not _listable_name(name):
        raise KeyError(name)
    stores = resolve_instance_stores()
    lock = try_lock_exclusive(stores.export_lock_path)
    if lock is None:
        raise CleanupConflict("Workspace maintenance is in progress. Refresh and retry.")
    try:
        with _workspace_directory() as fd:
            row = _candidate(name, fd, _owned_paths(stores)) if fd is not None else None
            if row is None or row["revision"] != revision:
                raise CleanupConflict("The file changed or is no longer available. Refresh the list.")
            try:
                _remove_reviewed_file(fd, name, revision)
            except FileNotFoundError as exc:
                raise CleanupConflict("The file has already been removed.") from exc
    finally:
        os.close(lock)
