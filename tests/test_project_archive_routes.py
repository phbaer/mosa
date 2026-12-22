import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient

from mosa.project_archive_reader import ProjectArchiveForbidden
from mosa.project_archive_routes import (
    ProjectArchiveRouteDeps,
    _task_for_user,
    create_project_archive_router,
    prune_archive_tasks,
)
from mosa.project_archive_services import ArchiveActor, ProjectArchiveServiceDeps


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


def test_archive_export_reads_the_dt_prefix_as_the_plain_name(tmp_path, monkeypatch):
    """``dt:<name>`` names the Dependency-Track project ``<name>`` (ADR 0026)."""
    exported = []
    jobs = []

    async def export(_deps, _client, *, project_name, **_kwargs):
        exported.append(project_name)
        return {"archive_path": str(tmp_path / "archive.zip")}

    class Client:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

    def schedule(coro):
        jobs.append(coro)
        job = asyncio.get_running_loop().create_future()
        job.set_result(None)
        return job

    monkeypatch.setattr("mosa.project_archive_routes.export_project_archive", export)
    route_deps = ProjectArchiveRouteDeps(
        archive_tasks={},
        service_deps=object(),
        logger=FakeLogger(),
        get_user_role=lambda _user: "REVIEWER",
        dt_settings_cls=lambda: SimpleNamespace(api_url="http://dt", api_key="key"),
        get_dt_client_cls=lambda: Client,
        create_tracked_task=schedule,
        archive_path_provider=lambda: str(tmp_path),
    )
    app = FastAPI()
    app.include_router(
        create_project_archive_router(route_deps, current_user_dependency=lambda: "rita"), prefix="/api",
    )

    for name in ("dt:Example", "Example", "direct:Example"):
        assert TestClient(app).post("/api/project-archives/exports", json={"project_name": name}).status_code == 200
        asyncio.run(jobs.pop())

    assert exported == ["Example", "Example", "direct:Example"]


class _Client:
    """Stands in for the Dependency-Track client of a task."""

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _previewed(tmp_path, monkeypatch, preview, *, sysadmins=()):
    """An app with one completed import preview of the user ``rita``. Returns
    a function that applies it and the actors the service was called with."""
    actors = []
    jobs = []

    async def apply(_deps, backends, *, archive_path, mode, actor):
        actors.append(actor)
        return {"project_name": preview.get("project_name")}

    def schedule(coro):
        jobs.append(coro)
        job = asyncio.get_running_loop().create_future()
        job.set_result(None)
        return job

    monkeypatch.setattr("mosa.project_archive_routes.apply_project_archive", apply)
    route_deps = ProjectArchiveRouteDeps(
        archive_tasks={},
        service_deps=object(),
        logger=FakeLogger(),
        get_user_role=lambda _user: "REVIEWER",
        dt_settings_cls=lambda: SimpleNamespace(api_url="http://dt", api_key="key"),
        get_dt_client_cls=lambda: _Client,
        create_tracked_task=schedule,
        archive_path_provider=lambda: str(tmp_path),
        is_sysadmin=lambda user: user in sysadmins,
    )
    app = FastAPI()
    app.include_router(
        create_project_archive_router(route_deps, current_user_dependency=lambda: "rita"), prefix="/api",
    )
    upload = SimpleNamespace(path=str(tmp_path / "archive.zip"), unchanged=lambda: True)

    def apply_preview():
        route_deps.archive_tasks["task"] = task = {
            "id": "task", "_owner": "rita", "_upload": upload, "kind": "import_preview",
            "status": "completed", "result": dict(preview), "log": [],
        }
        response = TestClient(app).post("/api/project-archives/imports/task/apply", json={})
        while jobs:
            asyncio.run(jobs.pop())
        return response, task

    return apply_preview, actors


def test_export_mode_disabled_blocks_only_an_import_that_writes_to_the_source(tmp_path, monkeypatch):
    monkeypatch.setenv("MOSA_EXPORT_MODE", "disabled")

    # A Dependency-Track archive, and a preview that does not say: blocked.
    for preview in ({"writes_to_source": True}, {}):
        apply_preview, actors = _previewed(tmp_path, monkeypatch, preview)
        response, task = apply_preview()
        assert response.status_code == 409
        assert "read-only" in response.json()["detail"]
        # The preview stays, so the import can be applied once the mode allows it.
        assert (task["kind"], task["status"], actors) == ("import_preview", "completed", [])

    # The archive of a direct project is written inside mosa.
    apply_preview, actors = _previewed(tmp_path, monkeypatch, {"writes_to_source": False})
    response, task = apply_preview()
    assert response.status_code == 200
    assert (task["kind"], task["status"], len(actors)) == ("import_apply", "completed", 1)


def test_an_import_that_creates_a_project_needs_a_sysadmin(tmp_path, monkeypatch):
    monkeypatch.setenv("MOSA_EXPORT_MODE", "auto")
    preview = {"project_name": "direct:shop", "writes_to_source": False, "creates_project": True}

    apply_preview, actors = _previewed(tmp_path, monkeypatch, preview)
    response, task = apply_preview()
    assert response.status_code == 403
    assert response.json()["detail"] == (
        "The project shop (direct) does not exist. Applying this archive would create it, "
        "and only a sysadmin can create a project."
    )
    assert (task["kind"], actors) == ("import_preview", [])

    # The service gets the right with the user's name and checks it again.
    apply_preview, actors = _previewed(tmp_path, monkeypatch, preview, sysadmins={"rita"})
    assert apply_preview()[0].status_code == 200
    assert actors == [ArchiveActor("rita", may_create_projects=True)]

    # A reviewer applies an archive that creates no project, without that right.
    apply_preview, actors = _previewed(tmp_path, monkeypatch, {**preview, "creates_project": False})
    assert apply_preview()[0].status_code == 200
    assert actors == [ArchiveActor("rita", may_create_projects=False)]


def test_the_service_refusing_to_create_a_project_fails_the_task(tmp_path, monkeypatch):
    """The project was deleted between the preview and the apply."""
    apply_preview, _actors = _previewed(tmp_path, monkeypatch, {"writes_to_source": False})

    async def refuse(*_args, **_kwargs):
        raise ProjectArchiveForbidden("only a sysadmin can create a project")

    monkeypatch.setattr("mosa.project_archive_routes.apply_project_archive", refuse)
    response, task = apply_preview()

    assert response.status_code == 200
    assert (task["status"], task["error"]) == ("failed", "only a sysadmin can create a project")
    assert task["_error_type"] == "ProjectArchiveForbidden"


def test_the_task_messages_name_no_backend(tmp_path, monkeypatch):
    """They are shown for a direct project as well."""
    apply_preview, _actors = _previewed(tmp_path, monkeypatch, {"writes_to_source": False})
    _response, task = apply_preview()
    assert "Dependency-Track" not in " ".join(task["log"])
    assert "Applying project archive..." in task["log"]
