import asyncio

import pytest

from mosa import system_settings, system_timers


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "MOSA_SYSTEM_SETTINGS_PATH", str(tmp_path / "system_settings.json")
    )
    system_timers.reset_for_tests()
    yield
    system_timers.reset_for_tests()


def test_effective_interval_is_the_override_when_saved_else_the_default():
    default = system_timers.default_seconds("grouped_task_cleanup")
    assert system_timers.seconds("grouped_task_cleanup") == default

    system_timers.set_override("grouped_task_cleanup", 120)

    assert system_timers.seconds("grouped_task_cleanup") == 120
    assert system_settings.timer_overrides() == {"grouped_task_cleanup": 120}

    system_timers.set_override("grouped_task_cleanup", None)

    assert system_timers.seconds("grouped_task_cleanup") == default
    assert system_settings.timer_overrides() == {}


@pytest.mark.parametrize("value", [9, 3601, 0, -5])
def test_out_of_range_interval_is_refused(value):
    with pytest.raises(system_timers.TimerError):
        system_timers.set_override("grouped_task_cleanup", value)
    assert "grouped_task_cleanup" not in system_settings.timer_overrides()


@pytest.mark.parametrize("value", [True, 120.5, "120"])
def test_interval_must_be_a_whole_number(value):
    with pytest.raises(system_timers.TimerError):
        system_timers.set_override("grouped_task_cleanup", value)


def test_unknown_timer_is_refused():
    with pytest.raises(system_timers.TimerError):
        system_timers.set_override("no_such_timer", 60)
    with pytest.raises(system_timers.TimerError):
        system_timers.seconds("no_such_timer")


def test_backup_timer_cannot_be_enabled_when_backups_are_off_by_default(monkeypatch):
    monkeypatch.setattr(
        system_timers, "default_seconds", lambda name: 0 if name == "backup" else 60
    )
    with pytest.raises(system_timers.TimerError, match="MOSA_BACKUP_INTERVAL_SECONDS"):
        system_timers.set_override("backup", 3600)


def test_successful_run_is_recorded():
    with system_timers.tick("grouped_task_cleanup"):
        pass

    row = next(
        row for row in system_timers.snapshot() if row["name"] == "grouped_task_cleanup"
    )
    assert row["runs"] == 1
    assert row["failures"] == 0
    assert row["last_status"] == "ok"
    assert row["last_error"] is None
    assert row["next_due_at"] is not None


def test_exception_is_recorded_and_raised_again():
    with pytest.raises(RuntimeError, match="boom"):
        with system_timers.tick("kev_refresh"):
            raise RuntimeError("boom\nsecond line")

    row = next(row for row in system_timers.snapshot() if row["name"] == "kev_refresh")
    assert row["failures"] == 1
    assert row["last_status"] == "error"
    assert row["last_error"] == "boom"


def test_reported_failure_is_recorded_without_raising():
    with system_timers.tick("database_maintenance") as run:
        run.fail("disk full")

    row = next(
        row for row in system_timers.snapshot() if row["name"] == "database_maintenance"
    )
    assert row["last_status"] == "error"
    assert row["last_error"] == "disk full"


def test_cancellation_is_recorded_as_cancelled():
    async def cancelled():
        with system_timers.tick("epss_refresh"):
            raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(cancelled())

    row = next(row for row in system_timers.snapshot() if row["name"] == "epss_refresh")
    assert row["last_status"] == "cancelled"
    assert row["failures"] == 0


def test_snapshot_lists_every_timer_with_bounds_and_override():
    system_timers.set_override("kev_refresh", 7200)
    rows = {row["name"]: row for row in system_timers.snapshot()}

    assert set(rows) == set(system_timers.TIMERS)
    assert rows["kev_refresh"]["override_seconds"] == 7200
    assert rows["kev_refresh"]["effective_seconds"] == 7200
    assert rows["kev_refresh"]["minimum_seconds"] == 600
    assert rows["grouped_task_cleanup"]["override_seconds"] is None
