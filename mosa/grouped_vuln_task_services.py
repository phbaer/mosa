from datetime import UTC, datetime
from pathlib import Path
from typing import Any

TERMINAL_GROUPED_VULN_TASK_STATUSES = {"completed", "failed"}


def memory_pressure(root: Path = Path("/sys/fs/cgroup")) -> bool:
    """Best-effort cgroup v2 admission guard, excluding inactive file cache."""
    try:
        limit = int((root / "memory.max").read_text())
        used = int((root / "memory.current").read_text())
        stats = dict(line.split() for line in (root / "memory.stat").read_text().splitlines())
        working = used - int(stats["inactive_file"])
    except (OSError, ValueError, KeyError):
        # No visible finite limit. The regular job limits still apply.
        return False
    return limit > 0 and working * 10 >= limit * 9


def _task_timestamp_seconds(task: dict[str, Any]) -> float | None:
    value = (
        task.get("_last_accessed_at")
        or task.get("completed_at")
        or task.get("updated_at")
        or task.get("created_at")
    )
    if isinstance(value, datetime):
        return value.timestamp()
    if isinstance(value, (int, float)):
        return float(value)
    return None


def prune_grouped_vuln_tasks(
    tasks: dict[str, dict[str, Any]],
    *,
    ttl_seconds: int,
    max_terminal_tasks: int = 0,
    max_rows: int = 0,
    now: datetime | None = None,
) -> list[str]:
    if ttl_seconds <= 0:
        return []

    now_seconds = (now or datetime.now(UTC)).timestamp()
    removed: list[str] = []
    for task_id, task in list(tasks.items()):
        status = str(task.get("status") or "").lower()
        if status not in TERMINAL_GROUPED_VULN_TASK_STATUSES:
            continue

        timestamp = _task_timestamp_seconds(task)
        if timestamp is None or now_seconds - timestamp < ttl_seconds:
            continue

        tasks.pop(task_id, None)
        removed.append(task_id)

    if max_terminal_tasks > 0 or max_rows > 0:
        terminal_tasks = []
        for task_id, task in tasks.items():
            status = str(task.get("status") or "").lower()
            if status not in TERMINAL_GROUPED_VULN_TASK_STATUSES:
                continue
            timestamp = _task_timestamp_seconds(task)
            if timestamp is not None:
                terminal_tasks.append((timestamp, task_id))

        # Keep the most recent snapshot usable even when it alone exceeds
        # the budget. Evict a contiguous oldest-first prefix.
        ordered = sorted(terminal_tasks)
        rows = sum(tasks[key].get("_snapshot_rows", 0) for _, key in ordered)
        for position, (_, task_id) in enumerate(ordered[:-1]):
            over_count = max_terminal_tasks and len(ordered) - position > max_terminal_tasks
            if not over_count and (not max_rows or rows <= max_rows):
                break
            rows -= tasks.pop(task_id).get("_snapshot_rows", 0)
            removed.append(task_id)

    return removed
