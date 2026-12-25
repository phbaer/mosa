"""Helpers shared by tests that drive the application through its API."""

import json
import os
import time

from mosa import main


def wait_for_grouped_task(test_client, task_id: str, *, timeout: float = 30.0) -> dict:
    """Wait until a grouped-vulnerability task has finished and everything it
    imported is stored.

    The task runs in the background and the cache writes through a separate
    thread. Polling a fixed number of times only works on a fast machine;
    this waits on the actual conditions with a deadline.
    """
    deadline = time.monotonic() + timeout
    status: dict = {}
    while time.monotonic() < deadline:
        status = test_client.get(f"/api/tasks/{task_id}?include_result=false").json()
        if status.get("status") == "failed":
            raise AssertionError(f"Grouped task failed: {status}")
        if status.get("status") == "completed":
            stats = main.cache_manager.get_runtime_stats()
            if not stats["write_pending"] and stats["dirty_entries"] == 0:
                return status
        time.sleep(0.02)
    raise AssertionError(f"Grouped task did not finish in {timeout}s: {status}")


def wait_for_task_end(test_client, task_id: str, *, timeout: float = 30.0) -> dict:
    """The task with its result, once it has completed or failed. A deadline,
    not a number of polls: the CI runner can be many times slower."""
    deadline = time.monotonic() + timeout
    while True:
        status = test_client.get(f"/api/tasks/{task_id}").json()
        if status["status"] in ("completed", "failed") or time.monotonic() > deadline:
            return status
        time.sleep(0.02)


def wait_for_bulk_workflow_task(test_client, task_id: str, *, timeout: float = 30.0) -> dict:
    """Wait until a bulk workflow task (preview or apply) has finished.

    It runs in the background; a fixed number of polls is not enough on a
    slow machine, so this waits with a deadline.
    """
    deadline = time.monotonic() + timeout
    status: dict = {}
    while time.monotonic() < deadline:
        response = test_client.get(f"/api/bulk-workflows/tasks/{task_id}")
        assert response.status_code == 200
        status = response.json()
        if status.get("status") in {"completed", "failed"}:
            return status
        time.sleep(0.02)
    raise AssertionError(f"Bulk workflow task did not finish in {timeout}s: {status}")


def grant_access(*usernames: str, role: str = "ANALYST") -> None:
    """Give users an entry in the user directory, so they may use mosa
    (ADR 0042). Entries that exist are kept as they are."""
    path = os.environ["USER_ROLES_PATH"]
    try:
        with open(path, encoding="utf-8") as handle:
            directory = json.load(handle)
    except FileNotFoundError:
        directory = {}
    for name in usernames:
        directory.setdefault(name, {"role": role})
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(directory, handle)
