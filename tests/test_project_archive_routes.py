import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient

from mosa.project_archive_routes import (
    ProjectArchiveRouteDeps,
    _task_for_user,
    create_project_archive_router,
    prune_archive_tasks,
)
from mosa.project_archive_services import ProjectArchiveServiceDeps


class FakeLogger:
    def exception(self, *args, **kwargs):
        return None


def test_project_archive_tasks_are_scoped_to_user():
    deps = SimpleNamespace(archive_tasks={"task-1": {"_owner": "alice"}})

    assert _task_for_user(deps, "task-1", "alice") is deps.archive_tasks["task-1"]
    assert _task_for_user(deps, "task-1", "bob") is None


def test_project_archive_route_permissions_and_uploads(tmp_path, monkeypatch):
    app = FastAPI()
    role = "ANALYST"

    def schedule(coro):
        coro.close()
        job = asyncio.get_running_loop().create_future()
        job.set_result(None)
        return job

    service_deps = ProjectArchiveServiceDeps(
        cache_manager=object(),
        logger=FakeLogger(),
        sort_projects_by_version=lambda versions: versions,
        version="1.0.0",
        build_commit="abc",
        archive_path_provider=lambda: str(tmp_path),
    )
    route_deps = ProjectArchiveRouteDeps(
        archive_tasks={},
        service_deps=service_deps,
        logger=FakeLogger(),
        get_user_role=lambda _user: role,
        dt_settings_cls=lambda: object(),
        get_dt_client_cls=lambda: object,
        create_tracked_task=schedule,
        archive_path_provider=lambda: str(tmp_path),
    )
    app.include_router(
        create_project_archive_router(
            route_deps,
            current_user_dependency=lambda: "analyst",
        ),
        prefix="/api",
    )

    client = TestClient(app)
    assert client.get("/api/project-archives/snapshots").status_code == 403
    url = "/api/project-archives/imports"

    def upload(content):
        return client.post(url, files={"file": ("sample.zip", content)})

    assert upload(b"zip").status_code == 403
    monkeypatch.setattr("mosa.project_archive_routes.ARCHIVE_MAX_TOTAL_UNCOMPRESSED", 3)
    role = "REVIEWER"
    assert upload(b"").status_code == 400
    assert upload(b"long").status_code == 413
    assert route_deps.archive_tasks == {}
    task_id = upload(b"zip").json()["task_id"]
    assert (tmp_path / "uploads" / f"{task_id}-sample.zip").read_bytes() == b"zip"

    assert route_deps.review_capacity.stats()['active'] == 0
    task = route_deps.archive_tasks[task_id]
    apply_url = f"{url}/{task_id}/apply"
    monkeypatch.setenv("MOSA_EXPORT_MODE", "auto")
    for kind, status in [("import_preview", "pending"), ("import_preview", "failed"),
                         ("export", "completed"), ("import_apply", "completed")]:
        task.update(kind=kind, status=status)
        assert client.post(apply_url, json={}).status_code == 409
    task.update(kind="import_preview", status="completed")
    assert client.post(apply_url, json={}).status_code == 200
    assert client.post(apply_url, json={}).status_code == 409

    def prune():
        asyncio.run(prune_archive_tasks(route_deps.archive_tasks, ttl_seconds=60,
                                        max_retained=2, logger=route_deps.logger))

    path = tmp_path / "uploads" / f"{task_id}-sample.zip"
    task["updated_at"] = datetime(2000, 1, 1, tzinfo=UTC)
    prune()
    assert path.exists() and task_id in route_deps.archive_tasks
    task["status"] = "completed"
    prune()
    assert not path.exists() and task_id not in route_deps.archive_tasks
    path.write_bytes(b"replacement")
    task["_upload"].discard()
    assert path.read_bytes() == b"replacement"
