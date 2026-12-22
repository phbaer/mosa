import asyncio
import shutil
import sqlite3
from contextlib import closing

import pytest

from mosa.code_evidence_paths import (
    CODE_EVIDENCE_MIGRATION_NAMESPACE,
    get_code_evidence_migrations_path,
)
from mosa.code_evidence_services import CodeEvidenceStore
from mosa.sqlite_migration_services import load_sqlite_migrations, run_sqlite_migrations
from mosa.startup_services import (
    StartupServiceDeps,
    start_application_runtime,
    stop_application_runtime,
)


class FakeLogger:
    def __init__(self):
        self.messages = []

    def info(self, message, *args):
        self.messages.append(message % args if args else message)


async def _idle_loop():
    await asyncio.sleep(3600)


@pytest.mark.asyncio
async def test_start_application_runtime_migrates_evidence_and_logs_details(tmp_path):
    logger = FakeLogger()
    console_lines = []
    path = tmp_path / "code_evidence.sqlite"
    previous_migrations = tmp_path / "previous_migrations"
    previous_migrations.mkdir()
    migrations = load_sqlite_migrations(get_code_evidence_migrations_path())
    for migration in migrations:
        if migration.version <= 5:
            shutil.copyfile(migration.path, previous_migrations / migration.path.name)
    with closing(sqlite3.connect(path)) as connection:
        run_sqlite_migrations(
            connection,
            namespace=CODE_EVIDENCE_MIGRATION_NAMESPACE,
            migrations_path=previous_migrations,
        )
    store = CodeEvidenceStore(path_provider=lambda: str(path))

    deps = StartupServiceDeps(
        logger=logger,
        version="1.2.3",
        build_commit="abc123",
        runtime_details_provider=lambda: {
            "runtime": {
                "python": "3.14.0",
                "hostname": "mosa-test",
                "container": "docker",
            },
            "environment": {
                "context_path": "/mosa",
                "dependency_track": "configured",
            },
        },
        initialize_cache_manager=lambda: asyncio.sleep(0),
        migrate_code_evidence=store.migrate_existing,
        run_background_sync_loop=_idle_loop,
        create_task=asyncio.create_task,
        console_writer=console_lines.append,
    )

    runtime_tasks = await start_application_runtime(deps)
    try:
        with closing(sqlite3.connect(path)) as connection:
            applied = connection.execute(
                "SELECT version, checksum FROM schema_migrations WHERE namespace = ? ORDER BY version",
                (CODE_EVIDENCE_MIGRATION_NAMESPACE,),
            ).fetchall()
        assert applied == [(migration.version, migration.checksum) for migration in migrations]
        assert console_lines[:3] == [
            "mosa startup: name=mosa, version=1.2.3, build=abc123",
            "mosa runtime: python=3.14.0, hostname=mosa-test, container=docker",
            "mosa environment: context_path=/mosa, dependency_track=configured",
        ]
        assert any(
            line.startswith(
                "mosa startup step completed: Dependency-Track cache initialized"
            )
            for line in console_lines
        )
        assert any(
            line.startswith("mosa startup ready: runtime tasks starting")
            for line in console_lines
        )
        joined_logs = "\n".join(logger.messages)
        assert "Starting mosa version 1.2.3 (build abc123)" in joined_logs
        assert "mosa runtime: python=3.14.0, hostname=mosa-test, container=docker" in joined_logs
        assert "mosa environment: context_path=/mosa, dependency_track=configured" in joined_logs
        assert "mosa startup step completed: Dependency-Track cache initialized" in joined_logs
        assert "mosa startup ready: runtime tasks starting" in joined_logs
    finally:
        await stop_application_runtime(runtime_tasks, set())
