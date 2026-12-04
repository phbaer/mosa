import asyncio
import os
import shutil
import tempfile
import time
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

# Importing mosa opens the local database at the configured path and imports
# an existing JSON cache into it. Point it at a throwaway directory first so
# a test run never touches the developer's real data directory.
_IMPORT_TIME_DATA = tempfile.TemporaryDirectory(prefix="mosa-test-import-")
os.environ["MOSA_DT_CACHE_PATH"] = os.path.join(_IMPORT_TIME_DATA.name, "dt_cache")
# Use the database under each temporary cache even if a developer configured
# separate database files for their running instance.
os.environ["MOSA_DATABASE_PATH"] = ""
os.environ["MOSA_ASSESSMENT_OUTBOX_PATH"] = ""
# mosa refuses to start without a strong session signing key. Assign (not
# setdefault) so a developer .env or the CI copy of .env.test cannot supply a
# weaker one or a key file; process variables take precedence over .env.
os.environ["MOSA_SESSION_SECRET_KEY"] = "mosa-dev-only-test-session-signing-key-0123456789"
os.environ["MOSA_SESSION_ALLOW_DEV_KEY"] = "true"
os.environ["MOSA_SESSION_SECRET_KEY_FILE"] = ""
os.environ.pop("MOSA_SESSION_TTL_HOURS", None)
os.environ.pop("MOSA_SESSION_MAX_AGE_HOURS", None)
# The records and caches that otherwise resolve from the working directory:
# the backend locks their directories, which must not be the checkout's data/.
os.environ["MOSA_CODE_ANALYSIS_RESULTS_PATH"] = os.path.join(
    _IMPORT_TIME_DATA.name, "code_analysis_results.sqlite"
)
os.environ["MOSA_TMRESCORE_CACHE_PATH"] = os.path.join(
    _IMPORT_TIME_DATA.name, "tmrescore_proposals.json"
)

from mosa import dt_cache, main  # noqa: E402
from mosa.access_token_services import access_token_store  # noqa: E402
from mosa.saved_view_services import saved_view_store  # noqa: E402
from mosa.dt_client import DTClient  # noqa: E402
from mosa.local_store import DATABASE_FILENAME  # noqa: E402


@pytest.fixture
def make_cache_manager(request):
    """Create isolated cache managers and close their stores and writer threads."""
    def make(**kwargs):
        manager = dt_cache.CacheManager(**kwargs)
        request.addfinalizer(lambda: asyncio.run(manager.close()))
        return manager

    return make


@pytest.fixture(scope="session")
def populated_backup_template(tmp_path_factory):
    """Create the shared source records lazily, without changing later tests' paths."""
    from tests.backup_instance import configure_instance, populate

    with pytest.MonkeyPatch.context() as patch:
        template = configure_instance(patch, tmp_path_factory.mktemp("backup-template"))
        template.keys = populate(template)
    return template


@pytest.fixture(scope="session")
def empty_cache_database(tmp_path_factory):
    """Migrate an empty database once and close it before copying it."""
    cache_dir = tmp_path_factory.mktemp("empty-cache")
    manager = dt_cache.CacheManager(base_path=str(cache_dir))
    asyncio.run(manager.close())
    return cache_dir / DATABASE_FILENAME


@pytest.fixture(autouse=True)
def reset_cache_manager(tmp_path, monkeypatch, empty_cache_database):
    monkeypatch.setenv("MOSA_SSVC_ENRICHMENT_ENABLED", "false")
    cache_dir = tmp_path / "dt_cache"
    analysis_results_path = tmp_path / "code_analysis_results.json"
    monkeypatch.setenv("MOSA_DT_CACHE_PATH", str(cache_dir))
    monkeypatch.setenv("MOSA_CODE_ANALYSIS_RESULTS_PATH", str(analysis_results_path))
    # Defaults to data/ in the working directory, the developer's real data.
    monkeypatch.setenv(
        "MOSA_TMRESCORE_CACHE_PATH", str(tmp_path / "tmrescore_proposals.json")
    )
    monkeypatch.setenv(
        "MOSA_ACCESS_TOKENS_PATH", str(tmp_path / "access_tokens.sqlite")
    )
    monkeypatch.delenv("MOSA_ACCESS_TOKENS_ENABLED", raising=False)
    access_token_store.reset()
    # Follows MOSA_DT_CACHE_PATH: the database of this test.
    saved_view_store.reset()
    # A project load left over from the previous test must not be joined by
    # this one: it read that test's source and may still be writing.
    main.tasks.clear()
    cache_dir.mkdir()
    shutil.copyfile(empty_cache_database, cache_dir / DATABASE_FILENAME)
    dt_cache.cache_manager.reset(str(cache_dir))
    main.code_analysis_result_store.reset()
    yield
    _wait_for_project_loads()
    asyncio.run(dt_cache.cache_manager.close())
    main.code_analysis_result_store.reset()


def _wait_for_project_loads(timeout: float = 5.0) -> None:
    """Let project loads started by a test finish before the next test gets a
    new store. On a slow machine they otherwise write into it."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        unfinished = [
            task
            for task in list(main.tasks.values())
            if isinstance(task, dict)
            and task.get("status") not in ("completed", "failed")
        ]
        if not unfinished:
            return
        time.sleep(0.02)


# Mock Dependency Track Client
class MockDTClient:
    async def get_projects(self, name: str = None):
        return []

    async def get_vulnerabilities(self, project_uuid: str):
        return []

    async def update_analysis(self, **kwargs):
        pass


@pytest.fixture
def mock_dt_client():
    client = AsyncMock(spec=DTClient)
    client.get_projects.return_value = []
    client.get_vulnerabilities.return_value = []
    client.update_analysis.return_value = None
    return client


@pytest.fixture
def client(mock_dt_client):
    # Override dependencies
    main.app.dependency_overrides[main.get_client] = lambda: mock_dt_client

    # Disable background sync loop during tests to prevent race conditions
    async def _noop_sync():
        pass

    with (
        patch.object(dt_cache.cache_manager, "background_sync_loop", _noop_sync),
        patch.object(dt_cache.cache_manager, "initialize", _noop_sync),
    ):
        with TestClient(main.app) as test_client:
            yield test_client

    main.app.dependency_overrides.clear()
