"""The background timers of this instance: their intervals, overrides and last runs.

A timer's interval is its override from ``system_settings`` when one is
saved, otherwise its default (often an environment variable). Each loop reads
its interval again on every cycle, so a saved change applies without a restart.
Run state lives in memory and starts again with the process.
"""

import asyncio
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from . import system_settings

PROCESS_STARTED = time.time()
MESSAGE_LIMIT = 200
_lock = threading.Lock()


class TimerError(ValueError):
    """The timer cannot take the requested interval."""


@dataclass(frozen=True)
class TimerSpec:
    name: str
    label: str
    description: str
    owner: str
    minimum: int
    maximum: int
    default: Callable[[], int]


@dataclass
class TimerState:
    runs: int = 0
    failures: int = 0
    last_started: str | None = None
    last_finished: str | None = None
    last_status: str = "never"
    last_error: str | None = None
    last_duration_ms: int | None = None


def _kev_ttl() -> int:
    from .ssvc_enrichment_services import SOURCES

    return int(SOURCES["kev"]["ttl_seconds"])


def _epss_ttl() -> int:
    from .epss_services import TTL_SECONDS

    return TTL_SECONDS


def _dt_cache_refresh_default() -> int:
    from .dt_cache import refresh_seconds_from_env

    return refresh_seconds_from_env()


def _archive_interval() -> int:
    from .project_archive_services import get_project_archive_interval_seconds

    return get_project_archive_interval_seconds()


def _backup_interval() -> int:
    from .backup.schedule import get_backup_interval_seconds

    return get_backup_interval_seconds()


TIMERS: dict[str, TimerSpec] = {
    spec.name: spec
    for spec in (
        TimerSpec(
            "grouped_task_cleanup",
            "Grouped task cleanup",
            "Removes finished grouped-vulnerability tasks after their retention period.",
            "main",
            10,
            3600,
            lambda: 60,
        ),
        TimerSpec(
            "dt_cache_refresh",
            "Dependency-Track sync interval",
            "How often the local cache reads the project list from Dependency-Track.",
            "dt_cache",
            10,
            3600,
            _dt_cache_refresh_default,
        ),
        TimerSpec(
            "kev_refresh",
            "CISA KEV cache lifetime",
            "How long a downloaded KEV catalogue is used before it is fetched again.",
            "ssvc_enrichment",
            600,
            604800,
            _kev_ttl,
        ),
        TimerSpec(
            "epss_refresh",
            "FIRST EPSS cache lifetime",
            "How long a downloaded EPSS table is used before it is fetched again.",
            "epss",
            3600,
            604800,
            _epss_ttl,
        ),
        TimerSpec(
            "project_archive_snapshot",
            "Project archive snapshots",
            "Interval between scheduled project archive snapshots, when they are enabled.",
            "project_archive",
            3600,
            2592000,
            _archive_interval,
        ),
        TimerSpec(
            "backup",
            "Scheduled instance backup",
            "Interval between scheduled instance backups. Off unless MOSA_BACKUP_INTERVAL_SECONDS is set.",
            "backup",
            3600,
            2592000,
            _backup_interval,
        ),
        TimerSpec(
            "database_maintenance",
            "Database maintenance check",
            "How often the local databases are checked against the vacuum policy.",
            "database_maintenance",
            300,
            86400,
            lambda: 3600,
        ),
    )
}

_states: dict[str, TimerState] = {name: TimerState() for name in TIMERS}


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _spec(name: str) -> TimerSpec:
    try:
        return TIMERS[name]
    except KeyError as exc:
        raise TimerError(f"Unknown timer: {name}") from exc


def default_seconds(name: str) -> int:
    return int(_spec(name).default())


def seconds(name: str) -> int:
    """The effective interval in seconds; 0 means the timer is off."""
    override = system_settings.timer_overrides().get(name)
    return override if override is not None else default_seconds(name)


def set_override(name: str, value: int | None) -> None:
    spec = _spec(name)
    if value is None:
        system_settings.set_timer_override(name, None)
        return
    if isinstance(value, bool) or not isinstance(value, int):
        raise TimerError("The interval must be a whole number of seconds")
    if name == "backup" and default_seconds(name) == 0:
        raise TimerError(
            "Scheduled backups are off; set MOSA_BACKUP_INTERVAL_SECONDS to enable them"
        )
    if not spec.minimum <= value <= spec.maximum:
        raise TimerError(
            f"The interval must be between {spec.minimum} and {spec.maximum} seconds"
        )
    system_settings.set_timer_override(name, value)


@dataclass
class TimerRun:
    """Handle for one run of a timer; ``fail`` records a failure the loop catches itself."""

    name: str
    _failed: str | None = field(default=None, init=False)

    def fail(self, message: str) -> None:
        self._failed = _message(message)


def _message(text: str) -> str:
    first = (text.strip().splitlines() or ["failed"])[0]
    return first[:MESSAGE_LIMIT]


@contextmanager
def tick(name: str) -> Iterator[TimerRun]:
    """Record one run of a timer. Exceptions are recorded and raised again."""
    _spec(name)
    run = TimerRun(name)
    started = time.monotonic()
    with _lock:
        _states[name].last_started = _now_iso()
    try:
        yield run
    except asyncio.CancelledError:
        _finish(name, started, "cancelled", None)
        raise
    except Exception as exc:
        _finish(name, started, "error", _message(str(exc) or type(exc).__name__))
        raise
    else:
        if run._failed is not None:
            _finish(name, started, "error", run._failed)
        else:
            _finish(name, started, "ok", None)


def _finish(name: str, started: float, status: str, error: str | None) -> None:
    with _lock:
        state = _states[name]
        state.runs += 1
        state.last_status = status
        state.last_error = error
        if status == "error":
            state.failures += 1
        state.last_finished = _now_iso()
        state.last_duration_ms = int((time.monotonic() - started) * 1000)


def snapshot() -> list[dict[str, Any]]:
    rows = []
    for name, spec in TIMERS.items():
        with _lock:
            state = _states[name]
            last_started, last_finished = state.last_started, state.last_finished
            row = {
                "name": name,
                "label": spec.label,
                "description": spec.description,
                "owner": spec.owner,
                "minimum_seconds": spec.minimum,
                "maximum_seconds": spec.maximum,
                "default_seconds": default_seconds(name),
                "override_seconds": system_settings.timer_overrides().get(name),
                "effective_seconds": seconds(name),
                "runs": state.runs,
                "failures": state.failures,
                "last_status": state.last_status,
                "last_error": state.last_error,
                "last_started_at": last_started,
                "last_finished_at": last_finished,
                "last_duration_ms": state.last_duration_ms,
            }
        effective = row["effective_seconds"]
        row["next_due_at"] = None
        if last_finished and effective > 0:
            finished = datetime.fromisoformat(last_finished)
            row["next_due_at"] = finished.timestamp() + effective
            row["next_due_at"] = datetime.fromtimestamp(
                row["next_due_at"], UTC
            ).isoformat()
        row["configurable"] = not (name == "backup" and default_seconds(name) == 0)
        rows.append(row)
    return rows


def reset_for_tests() -> None:
    with _lock:
        for name in TIMERS:
            _states[name] = TimerState()
