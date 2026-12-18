import time
from datetime import timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mosa.advisory_feed_routes import create_advisory_feed_router
from mosa.matcher.advisory import SourceDescription
from mosa.matcher.mirror import AdvisoryMirror, AdvisoryScheduler, MirrorStore, Unit


def _unit(key, *, enabled=True):
    description = SourceDescription(name=key, licence="test", attribution="test", role="matching", enabled=enabled)
    return Unit(key=key, description=description, bulk=lambda cursor: (cursor, ()))


@pytest.fixture
def mirror(tmp_path):
    return AdvisoryMirror(MirrorStore(path=str(tmp_path / "index.sqlite3")),
                          [_unit("osv:PyPI"), _unit("csaf:bsi-wid-white", enabled=False)])


def _client(mirror, sysadmins, recheck=None):
    app = FastAPI()
    app.include_router(create_advisory_feed_router(
        mirror,
        get_session_user=lambda: "someone",
        is_sysadmin=lambda user: user in sysadmins,
        interval_hours=24,
        recheck=recheck,
    ))
    return TestClient(app)


def _wait_idle(mirror, timeout=5.0):
    deadline = time.monotonic() + timeout
    while mirror.running and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not mirror.running


def test_only_a_sysadmin_sees_or_runs_the_feeds(mirror):
    client = _client(mirror, sysadmins=set())
    assert client.get("/settings/advisory-feeds").status_code == 403
    assert client.post("/settings/advisory-feeds/run").status_code == 403


def test_the_status_lists_every_unit_with_its_licence_and_state(mirror):
    client = _client(mirror, sysadmins={"someone"})
    body = client.get("/settings/advisory-feeds").json()
    assert body["running"] is False and body["interval_hours"] == 24
    feeds = {feed["key"]: feed for feed in body["feeds"]}
    assert feeds["osv:PyPI"]["status"] == "never"
    assert feeds["osv:PyPI"]["licence"] == "test"
    assert feeds["csaf:bsi-wid-white"]["enabled"] is False


def test_a_run_starts_in_the_background_and_reports_its_result(mirror):
    client = _client(mirror, sysadmins={"someone"})
    assert client.post("/settings/advisory-feeds/osv:PyPI/run").status_code == 202
    _wait_idle(mirror)
    feed = next(f for f in client.get("/settings/advisory-feeds").json()["feeds"] if f["key"] == "osv:PyPI")
    assert feed["status"] == "ok" and feed["mode"] == "bulk"


def test_unknown_and_disabled_units_are_refused(mirror):
    client = _client(mirror, sysadmins={"someone"})
    assert client.post("/settings/advisory-feeds/osv:Nope/run").status_code == 404
    assert client.post("/settings/advisory-feeds/csaf:bsi-wid-white/run").status_code == 400


def test_a_run_while_another_is_busy_is_a_conflict(mirror):
    client = _client(mirror, sysadmins={"someone"})
    assert mirror._running.acquire(blocking=False)
    try:
        assert client.post("/settings/advisory-feeds/run").status_code == 409
    finally:
        mirror._running.release()


def test_a_recheck_asks_for_every_version_and_counts_what_was_new(mirror):
    asked = []

    async def recheck(user):
        asked.append(user)
        return [
            {"project_uuid": "a", "new": True},
            {"project_uuid": "b", "new": True},
            {"project_uuid": "c", "new": False},
        ]

    client = _client(mirror, sysadmins={"someone"}, recheck=recheck)
    response = client.post("/settings/advisory-feeds/recheck")

    assert response.status_code == 202
    assert response.json() == {"requested": 2, "already_requested": 1}
    assert asked == ["someone"]
    # No feed is read for it.
    assert not mirror.running


def test_a_recheck_is_the_sysadmins(mirror):
    asked = []

    async def recheck(user):
        asked.append(user)
        return []

    client = _client(mirror, sysadmins=set(), recheck=recheck)
    assert client.post("/settings/advisory-feeds/recheck").status_code == 403
    assert asked == []


def test_a_recheck_without_a_scheduler_says_so(mirror):
    client = _client(mirror, sysadmins={"someone"})
    response = client.post("/settings/advisory-feeds/recheck")
    assert response.status_code == 503
    assert "scheduler" in response.json()["detail"]


def test_the_scheduler_does_nothing_when_its_interval_is_zero(mirror):
    scheduler = AdvisoryScheduler(mirror, timedelta(0), first_delay=0)
    scheduler.start()
    assert scheduler._thread is None
    scheduler.stop()


def test_the_scheduler_runs_a_pass_and_stops(mirror):
    scheduler = AdvisoryScheduler(mirror, timedelta(hours=1), first_delay=0)
    scheduler.start()
    deadline = time.monotonic() + 5
    while mirror.store.state("osv:PyPI") is None and time.monotonic() < deadline:
        time.sleep(0.01)
    scheduler.stop()
    assert mirror.store.state("osv:PyPI").status == "ok"
    assert mirror.store.state("csaf:bsi-wid-white") is None  # disabled units are skipped


def test_the_interval_comes_from_the_environment(monkeypatch):
    from mosa.matcher.mirror import sync_interval_from_env

    monkeypatch.delenv("MOSA_ADVISORY_SYNC_HOURS", raising=False)
    assert sync_interval_from_env() == timedelta(hours=24)
    monkeypatch.setenv("MOSA_ADVISORY_SYNC_HOURS", "0")
    assert sync_interval_from_env() == timedelta(0)
    monkeypatch.setenv("MOSA_ADVISORY_SYNC_HOURS", "soon")
    assert sync_interval_from_env() == timedelta(hours=24)
