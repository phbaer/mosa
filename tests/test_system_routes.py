import sqlite3

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mosa import auth, system_timers
from mosa import database_maintenance as dm
from mosa.system_routes import system_router


@pytest.fixture
def client(tmp_path, monkeypatch):
    data = tmp_path / "data" / "dt_cache"
    data.mkdir(parents=True)
    monkeypatch.setenv("MOSA_DT_CACHE_PATH", str(data))
    monkeypatch.setenv(
        "MOSA_MAINTENANCE_STATE_PATH", str(data / "database_maintenance.json")
    )
    monkeypatch.setenv("MOSA_SYSTEM_SETTINGS_PATH", str(data / "system_settings.json"))
    dm._counts_cache.clear()
    system_timers.reset_for_tests()

    main = data / "mosa.sqlite3"
    with sqlite3.connect(main) as connection:
        connection.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")
        connection.executemany(
            "INSERT INTO items DEFAULT VALUES", [() for _ in range(10)]
        )
    monkeypatch.setattr(
        dm, "_managed_candidates", lambda: [("main", "Main test database", str(main))]
    )

    app = FastAPI()
    current = {"user": "admin"}
    app.include_router(system_router(lambda user: user == "admin"))
    app.dependency_overrides[auth.get_session_user] = lambda: current["user"]
    test_client = TestClient(app)
    test_client.current = current
    yield test_client
    system_timers.reset_for_tests()


def test_overview_requires_a_system_administrator(client):
    client.current["user"] = "alice"
    response = client.get("/settings/system")
    assert response.status_code == 403


def test_overview_lists_timers_databases_policy_and_process(client):
    response = client.get("/settings/system")

    assert response.status_code == 200
    body = response.json()
    assert {row["name"] for row in body["timers"]} == set(system_timers.TIMERS)
    assert body["databases"][0]["key"] == "main"
    assert body["databases"][0]["entries"] == 10
    assert body["vacuum_policy"]["enabled"] is True
    assert body["process"]["pid"] > 0
    assert "unmanaged_files" in body


def test_timer_override_is_saved_and_reported(client):
    response = client.put("/settings/system/timers/kev_refresh", json={"seconds": 7200})

    assert response.status_code == 200
    row = response.json()
    assert row["override_seconds"] == 7200
    assert row["effective_seconds"] == 7200


def test_timer_override_outside_bounds_is_refused(client):
    response = client.put("/settings/system/timers/kev_refresh", json={"seconds": 10})
    assert response.status_code == 422


def test_timer_override_can_be_cleared(client):
    client.put("/settings/system/timers/kev_refresh", json={"seconds": 7200})
    response = client.put("/settings/system/timers/kev_refresh", json={"seconds": None})

    assert response.status_code == 200
    assert response.json()["override_seconds"] is None


def test_unknown_timer_is_not_found_or_refused(client):
    response = client.put("/settings/system/timers/nope", json={"seconds": 60})
    assert response.status_code == 422


def test_timer_change_is_refused_for_non_admin(client):
    client.current["user"] = "bob"
    response = client.put("/settings/system/timers/kev_refresh", json={"seconds": 7200})
    assert response.status_code == 403


def test_vacuum_policy_is_saved(client):
    body = {
        "enabled": False,
        "interval_hours": 48,
        "min_free_ratio": 0.3,
        "max_size_mb": 512,
    }
    response = client.put("/settings/system/vacuum-policy", json=body)

    assert response.status_code == 200
    assert response.json() == body
    assert client.get("/settings/system").json()["vacuum_policy"] == body


@pytest.mark.parametrize(
    "body",
    [
        {
            "enabled": True,
            "interval_hours": 0,
            "min_free_ratio": 0.2,
            "max_size_mb": 1024,
        },
        {
            "enabled": "yes",
            "interval_hours": 24,
            "min_free_ratio": 0.2,
            "max_size_mb": 1024,
        },
        {"enabled": True, "interval_hours": 24, "min_free_ratio": 0.2},
    ],
)
def test_invalid_vacuum_policy_is_refused(client, body):
    response = client.put("/settings/system/vacuum-policy", json=body)
    assert response.status_code == 422


def test_manual_vacuum_rebuilds_the_database(client):
    response = client.post("/settings/system/databases/main/vacuum")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["reason"].startswith("manual by admin")


def test_manual_vacuum_of_unknown_database_is_not_found(client):
    response = client.post("/settings/system/databases/nope/vacuum")
    assert response.status_code == 404


def test_manual_vacuum_while_another_runs_is_conflict(client):
    assert dm._rebuild_lock.acquire(blocking=False)
    try:
        response = client.post("/settings/system/databases/main/vacuum")
    finally:
        dm._rebuild_lock.release()
    assert response.status_code == 409


def test_manual_vacuum_is_refused_for_non_admin(client):
    client.current["user"] = "bob"
    response = client.post("/settings/system/databases/main/vacuum")
    assert response.status_code == 403
