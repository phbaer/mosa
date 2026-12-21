"""The local SQLite databases: what they hold, how large they are, and when they are rebuilt.

Only the stores this code opens are managed. Other SQLite files in the data
directories are listed as unmanaged and are never opened or changed here.

A VACUUM rewrites a database and holds an exclusive lock while it runs. The
scheduled rebuild therefore runs only when the policy allows it: enabled, the
database is under the size limit, the last rebuild is older than the interval,
and enough of the file is free pages. A manual rebuild needs none of these.
"""

import asyncio
import json
import logging
import os
import shutil
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import system_settings, system_timers

logger = logging.getLogger(__name__)
MIB = 1024 * 1024
COUNT_TTL_SECONDS = 600
_rebuild_lock = threading.Lock()
_counts_lock = threading.Lock()
_counts_cache: dict[str, tuple[float, dict[str, Any]]] = {}


class MaintenanceBusy(RuntimeError):
    """Another rebuild is running."""


@dataclass(frozen=True)
class ManagedDatabase:
    key: str
    label: str
    path: str


def _data_dir() -> Path:
    return Path(os.getenv("MOSA_DT_CACHE_PATH", "data/dt_cache"))


def _managed_candidates() -> list[tuple[str, str, str]]:
    from .assessment_outbox_services import get_assessment_outbox_path
    from .backup.maintenance import control_dir
    from .code_evidence_paths import get_code_analysis_results_path
    from .epss_services import get_epss_cache_path
    from .grouped_vuln_summary_index_services import get_grouped_vuln_summary_index_path
    from .local_store import get_default_database_path
    from .ssvc_enrichment_services import get_ssvc_cache_path

    return [
        (
            "main",
            "Main database (tokens, saved views, assessments, lifecycle)",
            get_default_database_path(),
        ),
        (
            "assessment_outbox",
            "Assessment outbox and finding lifecycle",
            get_assessment_outbox_path(),
        ),
        (
            "code_analysis",
            "Code evidence store (also holds retired code-analysis tables)",
            get_code_analysis_results_path(),
        ),
        (
            "grouped_index",
            "Grouped vulnerability index",
            get_grouped_vuln_summary_index_path(),
        ),
        ("ssvc", "CISA KEV and SSVC evidence cache", get_ssvc_cache_path()),
        ("epss", "FIRST EPSS cache", get_epss_cache_path()),
        ("backup_jobs", "Backup job log", str(control_dir() / "jobs.sqlite")),
    ]


def managed_databases() -> list[ManagedDatabase]:
    """The managed stores, each file once; a store that shares a file with another is not listed twice."""
    seen: set[str] = set()
    result = []
    for key, label, path in _managed_candidates():
        real = os.path.realpath(path)
        if real in seen:
            continue
        seen.add(real)
        result.append(ManagedDatabase(key, label, real))
    return result


def _find(key: str) -> ManagedDatabase:
    for database in managed_databases():
        if database.key == key:
            return database
    raise KeyError(key)


def _file_sizes(path: str) -> dict[str, int]:
    sizes = {"main": 0, "wal": 0, "shm": 0}
    for part, suffix in (("main", ""), ("wal", "-wal"), ("shm", "-shm")):
        try:
            sizes[part] = os.path.getsize(path + suffix)
        except OSError:
            pass
    return sizes


def _readonly(path: str) -> sqlite3.Connection:
    return sqlite3.connect(f"{Path(path).as_uri()}?mode=ro", uri=True, timeout=5)


def page_stats(path: str) -> dict[str, Any]:
    """Page and free-space figures, read without changing the file."""
    with _readonly(path) as connection:
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        page_count = connection.execute("PRAGMA page_count").fetchone()[0]
        freelist = connection.execute("PRAGMA freelist_count").fetchone()[0]
        journal = connection.execute("PRAGMA journal_mode").fetchone()[0]
        auto_vacuum = connection.execute("PRAGMA auto_vacuum").fetchone()[0]
    connection.close()
    free_ratio = (freelist / page_count) if page_count else 0.0
    return {
        "page_size": page_size,
        "page_count": page_count,
        "free_pages": freelist,
        "reclaimable_bytes": freelist * page_size,
        "free_ratio": round(free_ratio, 4),
        "journal_mode": journal,
        "auto_vacuum": {0: "none", 1: "full", 2: "incremental"}.get(
            auto_vacuum, str(auto_vacuum)
        ),
    }


def table_counts(path: str) -> list[dict[str, Any]]:
    """Row count of every table. Counted at most every ten minutes per file."""
    now = time.time()
    with _counts_lock:
        cached = _counts_cache.get(path)
        if cached and now - cached[0] < COUNT_TTL_SECONDS:
            return cached[1]["tables"]
    with _readonly(path) as connection:
        names = [
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        tables = []
        for name in names:
            quoted = '"' + name.replace('"', '""') + '"'
            tables.append(
                {
                    "name": name,
                    "rows": connection.execute(
                        f"SELECT COUNT(*) FROM {quoted}"
                    ).fetchone()[0],
                }
            )
    connection.close()
    tables.sort(key=lambda table: (-table["rows"], table["name"]))
    with _counts_lock:
        _counts_cache[path] = (now, {"tables": tables})
    return tables


def inspect(database: ManagedDatabase) -> dict[str, Any]:
    sizes = _file_sizes(database.path)
    row: dict[str, Any] = {
        "key": database.key,
        "label": database.label,
        "file": os.path.basename(database.path),
        "exists": os.path.isfile(database.path),
        "size_bytes": sizes["main"] + sizes["wal"] + sizes["shm"],
        "wal_bytes": sizes["wal"],
        "shm_bytes": sizes["shm"],
        "tables": [],
        "error": None,
        "state": last_rebuild(database.key),
    }
    if not row["exists"]:
        return row
    try:
        row.update(page_stats(database.path))
        row["tables"] = table_counts(database.path)
        row["entries"] = sum(table["rows"] for table in row["tables"])
    except sqlite3.Error as exc:
        row["error"] = str(exc)[:200]
    return row


def _state_path() -> Path:
    configured = os.getenv("MOSA_MAINTENANCE_STATE_PATH", "").strip()
    return Path(configured) if configured else _data_dir() / "database_maintenance.json"


def _read_state() -> dict[str, Any]:
    try:
        parsed = json.loads(_state_path().read_text(encoding="utf-8"))
    except OSError, ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def last_rebuild(key: str) -> dict[str, Any] | None:
    return _read_state().get(key)


def _save_rebuild(key: str, result: dict[str, Any]) -> None:
    state = _read_state()
    state[key] = result
    path = _state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, path)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def rebuild(key: str, *, reason: str) -> dict[str, Any]:
    """Checkpoint the write-ahead log and rebuild the file. Raises MaintenanceBusy when another rebuild runs."""
    database = _find(key)
    if not _rebuild_lock.acquire(blocking=False):
        raise MaintenanceBusy("Another database rebuild is running")
    try:
        started = _now()
        began = time.monotonic()
        result: dict[str, Any] = {"key": key, "reason": reason, "started_at": started}
        if not os.path.isfile(database.path):
            result.update(
                status="missing", error="The database file does not exist yet"
            )
        else:
            before = sum(_file_sizes(database.path).values())
            directory = os.path.dirname(database.path) or "."
            if shutil.disk_usage(directory).free < before * 1.1:
                result.update(
                    status="skipped",
                    error="Not enough free disk space to rebuild the file",
                )
            else:
                try:
                    connection = sqlite3.connect(
                        database.path, timeout=60, isolation_level=None
                    )
                    try:
                        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                        connection.execute("VACUUM")
                        connection.execute("PRAGMA optimize")
                    finally:
                        connection.close()
                    result.update(status="ok", error=None)
                except sqlite3.OperationalError as exc:
                    locked = "locked" in str(exc).lower() or "busy" in str(exc).lower()
                    result.update(
                        status="busy" if locked else "failed", error=str(exc)[:200]
                    )
                result["bytes_before"] = before
                result["bytes_after"] = sum(_file_sizes(database.path).values())
        result["finished_at"] = _now()
        result["duration_ms"] = int((time.monotonic() - began) * 1000)
        _save_rebuild(key, result)
        return result
    finally:
        _rebuild_lock.release()


def due_reason(
    database: ManagedDatabase, policy: dict[str, Any], now: float
) -> str | None:
    """Why the scheduled rebuild should run now, or None."""
    if not policy["enabled"] or not os.path.isfile(database.path):
        return None
    size = sum(_file_sizes(database.path).values())
    if size > policy["max_size_mb"] * MIB:
        return None
    last = last_rebuild(database.key)
    if last and last.get("finished_at"):
        finished = datetime.fromisoformat(last["finished_at"]).timestamp()
        if now - finished < policy["interval_hours"] * 3600:
            return None
    stats = page_stats(database.path)
    if stats["free_ratio"] < policy["min_free_ratio"]:
        return None
    return f"scheduled: {stats['free_ratio'] * 100:.0f}% of pages free"


def run_due(now: float | None = None) -> list[dict[str, Any]]:
    """Rebuild every database that the policy says is due. Stops when another rebuild is running."""
    policy = system_settings.vacuum_policy()
    moment = time.time() if now is None else now
    results = []
    for database in managed_databases():
        try:
            reason = due_reason(database, policy, moment)
        except sqlite3.Error as exc:
            logger.warning(
                "Database check failed for %s: %s", database.key, type(exc).__name__
            )
            continue
        if reason is None:
            continue
        try:
            results.append(rebuild(database.key, reason=reason))
        except MaintenanceBusy:
            break
    return results


async def run_maintenance_loop() -> None:
    while True:
        try:
            with system_timers.tick("database_maintenance"):
                await asyncio.to_thread(run_due)
        except Exception:
            logger.exception("Database maintenance check failed")
        await asyncio.sleep(max(1, system_timers.seconds("database_maintenance")))


def unmanaged_files() -> list[dict[str, Any]]:
    """SQLite files in the data directories that no managed store uses. Listed only; never opened."""
    managed = {os.path.realpath(database.path) for database in managed_databases()}
    found = []
    for directory in {_data_dir(), _data_dir().parent}:
        if not directory.is_dir():
            continue
        for entry in sorted(directory.iterdir()):
            if not entry.is_file() or entry.suffix not in {
                ".sqlite",
                ".sqlite3",
                ".db",
            }:
                continue
            real = os.path.realpath(entry)
            if real in managed:
                continue
            stat = entry.stat()
            found.append(
                {
                    "path": str(entry),
                    "size_bytes": stat.st_size,
                    "modified_at": datetime.fromtimestamp(
                        stat.st_mtime, UTC
                    ).isoformat(),
                }
            )
    return found
