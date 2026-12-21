import sqlite3

import pytest

from mosa import database_maintenance as dm
from mosa import system_settings


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    data = tmp_path / "data" / "dt_cache"
    data.mkdir(parents=True)
    monkeypatch.setenv("MOSA_DT_CACHE_PATH", str(data))
    monkeypatch.setenv(
        "MOSA_MAINTENANCE_STATE_PATH", str(data / "database_maintenance.json")
    )
    monkeypatch.setenv("MOSA_SYSTEM_SETTINGS_PATH", str(data / "system_settings.json"))
    dm._counts_cache.clear()

    main = data / "mosa.sqlite3"
    other = data / "other.sqlite3"
    for path in (main, other):
        with sqlite3.connect(path) as connection:
            connection.execute(
                "CREATE TABLE items (id INTEGER PRIMARY KEY, payload TEXT)"
            )
            connection.executemany(
                "INSERT INTO items (payload) VALUES (?)",
                [("x" * 500,) for _ in range(4000)],
            )
    monkeypatch.setattr(
        dm,
        "_managed_candidates",
        lambda: [
            ("main", "Main test database", str(main)),
            ("missing", "Not created yet", str(data / "absent.sqlite3")),
        ],
    )
    return data, main


def _shrink(path):
    """Delete most rows so that the file holds a large share of free pages."""
    with sqlite3.connect(path) as connection:
        connection.execute("DELETE FROM items WHERE id % 10 != 0")
        connection.commit()


def _bloat(path):
    """Add rows and delete them again, leaving free pages behind."""
    with sqlite3.connect(path) as connection:
        connection.executemany(
            "INSERT INTO items (payload) VALUES (?)",
            [("y" * 500,) for _ in range(2000)],
        )
        connection.execute("DELETE FROM items WHERE payload LIKE 'y%'")
        connection.commit()


def test_inspect_reports_size_pages_and_row_counts(workspace):
    _, main = workspace
    row = dm.inspect(dm.managed_databases()[0])

    assert row["key"] == "main"
    assert row["exists"] is True
    assert row["size_bytes"] > 0
    assert row["page_size"] > 0
    assert row["page_count"] >= 1
    assert row["journal_mode"] in {"wal", "delete"}
    assert row["auto_vacuum"] == "none"
    assert row["tables"] == [{"name": "items", "rows": 4000}]
    assert row["entries"] == 4000
    assert row["error"] is None


def test_missing_database_is_reported_as_missing(workspace):
    database = next(item for item in dm.managed_databases() if item.key == "missing")
    row = dm.inspect(database)

    assert row["exists"] is False
    assert row["size_bytes"] == 0
    assert row["tables"] == []
    assert row["state"] is None


def test_rebuild_reclaims_free_pages_and_records_the_run(workspace):
    _, main = workspace
    _shrink(main)
    before = main.stat().st_size

    result = dm.rebuild("main", reason="test")

    assert result["status"] == "ok"
    assert result["reason"] == "test"
    assert result["bytes_before"] >= before
    assert result["bytes_after"] < result["bytes_before"]
    saved = dm.last_rebuild("main")
    assert saved["status"] == "ok"
    assert saved["finished_at"]
    assert dm.inspect(dm.managed_databases()[0])["state"]["status"] == "ok"


def test_rebuild_of_missing_file_is_reported_not_created(workspace, tmp_path):
    result = dm.rebuild("missing", reason="test")

    assert result["status"] == "missing"
    assert not (workspace[0] / "absent.sqlite3").exists()


def test_unknown_database_key_is_refused(workspace):
    with pytest.raises(KeyError):
        dm.rebuild("nope", reason="test")


def test_second_rebuild_is_refused_while_one_runs(workspace):
    assert dm._rebuild_lock.acquire(blocking=False)
    try:
        with pytest.raises(dm.MaintenanceBusy):
            dm.rebuild("main", reason="test")
    finally:
        dm._rebuild_lock.release()


def test_scheduled_rebuild_waits_for_the_interval_and_free_ratio(workspace):
    _, main = workspace
    database = dm.managed_databases()[0]
    system_settings.save_vacuum_policy(
        {
            "enabled": True,
            "interval_hours": 24,
            "min_free_ratio": 0.2,
            "max_size_mb": 1024,
        }
    )
    policy = system_settings.vacuum_policy()

    # Freshly filled file: nothing reclaimable yet.
    assert dm.due_reason(database, policy, 0) is None

    _shrink(main)
    reason = dm.due_reason(database, policy, 0)
    assert reason is not None and reason.startswith("scheduled:")

    dm.rebuild("main", reason="test")
    finished = dm.last_rebuild("main")["finished_at"]
    from datetime import datetime

    moment = datetime.fromisoformat(finished).timestamp()
    _bloat(main)
    assert dm.due_reason(database, policy, moment + 3600) is None
    assert dm.due_reason(database, policy, moment + 25 * 3600) is not None


def test_disabled_policy_never_schedules_a_rebuild(workspace):
    _, main = workspace
    _shrink(main)
    system_settings.save_vacuum_policy(
        {
            "enabled": False,
            "interval_hours": 24,
            "min_free_ratio": 0.2,
            "max_size_mb": 1024,
        }
    )
    assert (
        dm.due_reason(dm.managed_databases()[0], system_settings.vacuum_policy(), 0)
        is None
    )


def test_file_over_the_size_limit_is_not_scheduled(workspace):
    _, main = workspace
    _shrink(main)
    system_settings.save_vacuum_policy(
        {
            "enabled": True,
            "interval_hours": 24,
            "min_free_ratio": 0.0,
            "max_size_mb": 1024,
        }
    )
    policy = dict(system_settings.vacuum_policy(), max_size_mb=0.001)
    assert dm.due_reason(dm.managed_databases()[0], policy, 0) is None


def test_run_due_rebuilds_only_what_is_due(workspace):
    _, main = workspace
    _shrink(main)
    system_settings.save_vacuum_policy(
        {
            "enabled": True,
            "interval_hours": 24,
            "min_free_ratio": 0.2,
            "max_size_mb": 1024,
        }
    )

    results = dm.run_due(now=0)

    assert [result["key"] for result in results] == ["main"]
    assert dm.run_due(now=0) == []


def test_unmanaged_files_are_listed_and_left_alone(workspace):
    data, main = workspace
    orphan = data / "advisory_index.sqlite3"
    orphan.write_bytes(b"not opened")
    (data / "notes.txt").write_text("ignored")

    found = [item["path"] for item in dm.unmanaged_files()]

    assert str(orphan) in found
    assert str(main) not in found
    assert all(not path.endswith("notes.txt") for path in found)
    assert orphan.read_bytes() == b"not opened"


def test_table_counts_are_cached_between_calls(workspace):
    _, main = workspace
    first = dm.table_counts(str(main))
    with sqlite3.connect(main) as connection:
        connection.execute("DELETE FROM items")
    assert dm.table_counts(str(main)) == first
