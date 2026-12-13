import fcntl
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from mosa.backup import instance_check, maintenance
from mosa.backup.errors import DumpError
from mosa.backup.export import export_dump
from mosa.instance_stores import resolve_instance_stores, write_instance_registry
from tests.backup_instance import backup_instance  # noqa: F401 (pytest fixture)


def test_after_update_checks(backup_instance, monkeypatch):
    first = instance_check.run_check()
    assert first["errors"] == []
    assert first["evidence"]["unversioned_links"] == 1
    assert first["evidence"]["issues"] == []
    assert first["completeness"] == "unverified"
    assert instance_check.run_check()["completeness"] == "matches"
    dump = export_dump()
    (backup_instance.root / "data/team_mapping.json").write_text("{}")
    with closing(sqlite3.connect(backup_instance.database)) as db, db:
        db.execute("UPDATE known_projects SET name = ?", ("Changed",))
    report = instance_check.run_check(against=dump.path)
    assert report["integrity"] == "passed"
    assert report["completeness"] == "different"
    assert "known_project" in report["differences"]
    assert any("team_mapping" in key for key in report["differences"])
    instance_check.run_check(checkpoint=True)
    assert instance_check.run_check()["completeness"] == "matches"
    def unavailable(*args):
        raise sqlite3.OperationalError("diagnostic failed")

    monkeypatch.setattr(instance_check, "snapshot_summary", unavailable)
    report = instance_check.run_check()
    assert report["integrity"] == "passed" and "evidence" not in report
    Path(backup_instance.database).write_bytes(b"damaged")
    report = instance_check.run_check()
    assert report["errors"]
    assert report["integrity"] == "failed"


def test_supervised_restore(backup_instance, tmp_path, monkeypatch):
    write_instance_registry(resolve_instance_stores())
    monkeypatch.setenv("MOSA_MAINTENANCE_DIR", str(tmp_path / "control"))
    maintenance.control_dir().mkdir(mode=0o700)
    maintenance.initialize()
    privacy = backup_instance.root / "data/assessment_emails.json"
    privacy.write_text('{"display":true,"export":false}')
    dump = Path(export_dump().path)
    privacy.write_text('{"display":false,"export":true}')
    selected = maintenance.preview(dump.name)
    assert selected["refusals"] == []
    settings = backup_instance.root / "data/team_mapping.json"
    original = settings.read_bytes()
    settings.write_text("{}")
    with (maintenance.control_dir() / "supervisor.lock").open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        job = maintenance.submit(dump.name, selected["revision"], "admin")
        with pytest.raises(DumpError, match="already queued"):
            maintenance.submit(dump.name, selected["revision"], "admin")
        stopped = []
        maintenance.apply(maintenance.latest(job), lambda: stopped.append(True))
        assert stopped == [True]
        assert maintenance.latest(job)["state"] == "starting", maintenance.latest(job)
        assert settings.read_bytes() == original
        assert privacy.read_text() == '{"display":true,"export":false}'
        monkeypatch.setenv("MOSA_RESTORE_JOB", job)
        maintenance.report_startup()
        assert maintenance.latest(job)["state"] == "restored"
    with pytest.raises(DumpError):
        maintenance.preview("../" + dump.name)


def test_settings_api_requires_session_and_sysadmin(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from mosa import auth
    from mosa.access_token_services import TOKEN_PREFIX
    from mosa.backup_routes import backup_router

    app = FastAPI()
    app.include_router(backup_router(lambda user: user == "admin"))
    with TestClient(app) as client:
        url = "/settings/instance-backups"
        assert client.get(url, headers={"Authorization": f"Bearer {TOKEN_PREFIX}test"}).status_code == 403
        monkeypatch.setitem(app.dependency_overrides, auth.get_session_user, lambda: "reviewer")
        assert client.get(url).status_code == 403
        assert client.post(url + "/check", json={}).status_code == 403
        assert client.post(url + "/restore", json={"filename": "file", "revision": "rev"}).status_code == 403
