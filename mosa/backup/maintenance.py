"""Packaged instance restore requests. Control state is outside the restored stores."""
import fcntl
import hashlib
import os
import sqlite3
import stat
import uuid
from contextlib import closing, contextmanager
from pathlib import Path

from .errors import DumpError
from .export import DUMP_SUFFIX, get_backup_path
from .restore import RestoreOptions, restore_dump


def control_dir():
    return Path(os.getenv("MOSA_MAINTENANCE_DIR", "/run/mosa-maintenance"))


def supervised():
    try:
        lock = (control_dir() / "supervisor.lock").open("rb")
    except (FileNotFoundError, PermissionError):
        return False
    with lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False


@contextmanager
def database():
    with closing(sqlite3.connect(control_dir() / "jobs.sqlite", timeout=5)) as db:
        db.row_factory = sqlite3.Row
        with db:
            yield db


def initialize():
    with database() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY, filename TEXT NOT NULL, revision TEXT NOT NULL,
            requested_by TEXT NOT NULL, state TEXT NOT NULL, message TEXT NOT NULL DEFAULT '')""")
        db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS one_active ON jobs ((1))
                      WHERE state IN ('queued','running','starting')""")
        db.execute("""UPDATE jobs SET state='interrupted',
                      message='Restore interrupted. Inspect the instance and any restore journal before retrying.'
                      WHERE state='running'""")


def inventory():
    from .instance_check import last_check

    return {"files": list_files(), "automated": supervised(), "job": latest(), "check": last_check()}


def list_files():
    try:
        with os.scandir(get_backup_path()) as entries:
            return sorted((entry.name for entry in entries if entry.name.endswith(DUMP_SUFFIX)
                           and entry.is_file(follow_symlinks=False)), reverse=True)
    except FileNotFoundError:
        return []


@contextmanager
def open_dump(name):
    if not name or Path(name).name != name or not name.endswith(DUMP_SUFFIX):
        raise DumpError("restore", "Choose a dump in the configured backup directory")
    folder = os.open(get_backup_path(), os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    finally:
        os.close(folder)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise DumpError("restore", "The selected dump must be a regular file")
        revision = hashlib.sha256(repr((info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns)).encode()).hexdigest()
        yield f"/proc/self/fd/{fd}", revision
    finally:
        os.close(fd)


def preview(name):
    with open_dump(name) as (path, revision):
        result = restore_dump(path, options=RestoreOptions(replace=True), dry_run=True)
        return {"filename": name, "revision": revision, "dump_id": result.dump_id,
                "records": sum(result.records.values()), "warnings": list(map(str, result.warnings)),
                "refusals": list(map(str, result.refusals))}


def submit(name, revision, requested_by):
    if not supervised():
        raise DumpError("restore", "Start mosa with the maintenance supervisor or use offline CLI restore")
    with open_dump(name) as (_, current):
        if revision != current:
            raise DumpError("restore", "The selected dump changed. Preview it again.")
    job = uuid.uuid4().hex
    try:
        with database() as db:
            db.execute("INSERT INTO jobs(id, filename, revision, requested_by, state) VALUES(?,?,?,?, 'queued')",
                       (job, name, revision, requested_by))
            db.execute("DELETE FROM jobs WHERE rowid NOT IN (SELECT rowid FROM jobs ORDER BY rowid DESC LIMIT 100)")
    except sqlite3.IntegrityError as exc:
        raise DumpError("restore", "Another restore is already queued or running") from exc
    return job


def latest(job=None):
    if not (control_dir() / "jobs.sqlite").is_file():
        return None
    with database() as db:
        row = (db.execute("SELECT * FROM jobs WHERE id=?", (job,)) if job else
               db.execute("SELECT * FROM jobs ORDER BY rowid DESC LIMIT 1")).fetchone()
        return dict(row) if row else None


def update(job, state, message=""):
    with database() as db:
        db.execute("UPDATE jobs SET state=?, message=? WHERE id=?", (state, message, job))


def report_startup(error=None):
    """Only the replacement backend may acknowledge its own readiness."""
    job = os.getenv("MOSA_RESTORE_JOB")
    if job:
        with database() as db:
            if error:
                db.execute("UPDATE jobs SET state='failed', message=message || ? WHERE id=? AND state='starting'",
                           (" Startup failed: " + error, job))
            else:
                db.execute("UPDATE jobs SET state='restored' WHERE id=? AND state='starting'", (job,))


def apply(job, stop_backend):
    update(job["id"], "running")
    try:
        with open_dump(job["filename"]) as (path, revision):
            if revision != job["revision"]:
                raise DumpError("restore", "The selected dump changed; restore cancelled")
            options = RestoreOptions(replace=True)
            plan = restore_dump(path, options=options, dry_run=True)
            if plan.refusals:
                raise DumpError("restore", str(plan.refusals[0]))
            stop_backend()
            result = restore_dump(path, options=options)
        update(job["id"], "starting", f"Restored {result.dump_id}. Previous files have suffix .pre-restore-{result.run_id}.")
    except Exception as exc:
        update(job["id"], "failed", str(exc))
