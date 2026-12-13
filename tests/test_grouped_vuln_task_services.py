from datetime import UTC, datetime, timedelta

from mosa.grouped_vuln_task_services import prune_grouped_vuln_tasks


def test_prune_grouped_vuln_tasks_removes_expired_terminal_tasks():
    now = datetime(2026, 7, 1, 12, 0, 0, tzinfo=UTC)
    tasks = {
        "old-completed": {
            "status": "completed",
            "completed_at": now - timedelta(seconds=120),
        },
        "old-failed": {
            "status": "failed",
            "updated_at": now - timedelta(seconds=120),
        },
        "fresh-completed": {
            "status": "completed",
            "completed_at": now - timedelta(seconds=10),
        },
        "running": {
            "status": "running",
            "updated_at": now - timedelta(seconds=120),
        },
    }

    removed = prune_grouped_vuln_tasks(tasks, ttl_seconds=60, now=now)

    assert removed == ["old-completed", "old-failed"]
    assert set(tasks) == {"fresh-completed", "running"}


def test_prune_grouped_vuln_tasks_keeps_legacy_tasks_without_timestamps():
    tasks = {
        "legacy": {
            "status": "completed",
            "result": [],
        },
    }

    removed = prune_grouped_vuln_tasks(
        tasks,
        ttl_seconds=60,
        now=datetime(2026, 7, 1, 12, 0, 0, tzinfo=UTC),
    )

    assert removed == []
    assert "legacy" in tasks


def test_prune_grouped_vuln_tasks_uses_last_access_time_for_active_clients():
    now = datetime(2026, 7, 1, 12, 0, 0, tzinfo=UTC)
    tasks = {
        "leased": {
            "status": "completed",
            "completed_at": now - timedelta(seconds=600),
            "_last_accessed_at": now - timedelta(seconds=10),
        },
        "idle": {
            "status": "completed",
            "completed_at": now - timedelta(seconds=600),
            "_last_accessed_at": now - timedelta(seconds=120),
        },
    }

    removed = prune_grouped_vuln_tasks(tasks, ttl_seconds=60, now=now)

    assert removed == ["idle"]
    assert set(tasks) == {"leased"}


def test_prune_grouped_vuln_tasks_caps_terminal_tasks_by_recent_access():
    now = datetime(2026, 7, 1, 12, 0, 0, tzinfo=UTC)
    tasks = {
        f"task-{index}": {
            "status": "completed",
            "_last_accessed_at": now - timedelta(seconds=10 - index),
        }
        for index in range(5)
    }
    tasks["running"] = {
        "status": "running",
        "updated_at": now - timedelta(seconds=600),
    }

    removed = prune_grouped_vuln_tasks(
        tasks,
        ttl_seconds=3600,
        max_terminal_tasks=3,
        now=now,
    )

    assert removed == ["task-0", "task-1"]
    assert set(tasks) == {"task-2", "task-3", "task-4", "running"}


def test_row_budget_keeps_latest_oversized_snapshot_and_active_builds():
    tasks = {
        name: {"status": "completed", "completed_at": i, "_snapshot_rows": size}
        for i, (name, size) in enumerate([("old", 20), ("middle", 30), ("latest", 80)], 1)
    }
    tasks["building"] = {"status": "running", "_snapshot_rows": 500}
    now = datetime.fromtimestamp(4, UTC)
    assert prune_grouped_vuln_tasks(tasks, ttl_seconds=60, max_rows=110, now=now) == ["old"]
    assert prune_grouped_vuln_tasks(tasks, ttl_seconds=60, max_rows=50, now=now) == ["middle"]
    assert set(tasks) == {"latest", "building"}


def test_project_admission_recovers_when_memory_pressure_clears(tmp_path):
    import pytest

    from mosa.grouped_vuln_task_services import memory_pressure
    from mosa.query_execution_services import JobCapacity, QueryCapacityError

    assert not memory_pressure(tmp_path)
    (tmp_path / "memory.max").write_text("1000")
    (tmp_path / "memory.current").write_text("950")
    stats = tmp_path / "memory.stat"
    stats.write_text("anon 900\ninactive_file 50\n")
    capacity = JobCapacity(1, under_pressure=lambda: memory_pressure(tmp_path))
    with pytest.raises(QueryCapacityError, match="memory pressure"):
        capacity.acquire("reviewer")
    assert capacity.stats()["active"] == 0
    stats.write_text("inactive_file 100\n")
    capacity.acquire("reviewer")
    capacity.release("reviewer")
    (tmp_path / "memory.max").write_text("max")
    assert not memory_pressure(tmp_path)
