import asyncio
import threading

import pytest

from mosa.query_execution_services import (
    BoundedQueryExecutor,
    BoundedWorkExecutor,
    JobCapacity,
    QueryCapacityError,
    QuerySupersededError,
)


async def _wait_until(predicate, timeout: float = 1.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() >= deadline:
            raise TimeoutError("condition was not reached")
        await asyncio.sleep(0.005)


@pytest.mark.asyncio
async def test_bounded_query_executor_supersedes_queued_generations():
    executor = BoundedQueryExecutor(
        workers_provider=lambda: 1,
        max_pending_provider=lambda: 2,
    )
    started = threading.Event()
    release = threading.Event()

    def blocking_query():
        started.set()
        assert release.wait(timeout=1)
        return "first"

    first = asyncio.create_task(
        executor.run(blocking_query, key=("user", "task"), generation=1)
    )
    await _wait_until(started.is_set)
    second = asyncio.create_task(
        executor.run(lambda: "second", key=("user", "task"), generation=2)
    )
    await asyncio.sleep(0)
    third = asyncio.create_task(
        executor.run(lambda: "third", key=("user", "task"), generation=3)
    )
    await asyncio.sleep(0)

    release.set()

    with pytest.raises(QuerySupersededError):
        await first
    with pytest.raises(QuerySupersededError):
        await second
    assert await third == "third"
    executor.shutdown()


@pytest.mark.asyncio
async def test_bounded_query_executor_rejects_requests_above_capacity():
    executor = BoundedQueryExecutor(
        workers_provider=lambda: 1,
        max_pending_provider=lambda: 1,
    )
    release = threading.Event()

    def blocking_query():
        assert release.wait(timeout=1)
        return "done"

    first = asyncio.create_task(executor.run(blocking_query, key="first", generation=1))
    second = asyncio.create_task(executor.run(blocking_query, key="second"))
    await asyncio.sleep(0)

    for key in ("first", "third"):
        with pytest.raises(QueryCapacityError):
            await executor.run(lambda: "overflow", key=key, generation=2)

    release.set()
    assert await first == "done"
    assert await second == "done"
    assert executor.stats()["rejected_total"] == 2
    assert not executor._latest_generations
    executor.shutdown()


@pytest.mark.asyncio
async def test_cancelled_query_keeps_capacity_until_worker_finishes():
    executor = BoundedQueryExecutor(
        workers_provider=lambda: 1,
        max_pending_provider=lambda: 0,
    )
    started = threading.Event()
    release = threading.Event()

    def blocking_query():
        started.set()
        assert release.wait(timeout=1)

    request = asyncio.create_task(executor.run(blocking_query, key="cancelled"))
    await _wait_until(started.is_set)
    request.cancel()
    with pytest.raises(asyncio.CancelledError):
        await request

    assert executor.stats()["outstanding"] == 1
    with pytest.raises(QueryCapacityError):
        await executor.run(lambda: None, key="overflow")

    release.set()
    await _wait_until(lambda: executor.stats()["outstanding"] == 0)
    assert executor.stats()["rejected_total"] == 1
    executor.shutdown()


@pytest.mark.asyncio
async def test_cancelled_queued_query_releases_capacity_after_worker_runs():
    executor = BoundedQueryExecutor(
        workers_provider=lambda: 1,
        max_pending_provider=lambda: 1,
    )
    started = threading.Event()
    release = threading.Event()

    def blocking_query():
        started.set()
        assert release.wait(timeout=1)

    first = asyncio.create_task(executor.run(blocking_query, key="first"))
    await _wait_until(started.is_set)
    queued = asyncio.create_task(executor.run(lambda: "queued", key="queued"))
    await _wait_until(lambda: executor.stats()["queued"] == 1)

    queued.cancel()
    with pytest.raises(asyncio.CancelledError):
        await queued
    assert executor.stats()["outstanding"] == 2

    release.set()
    await first
    await _wait_until(lambda: executor.stats()["outstanding"] == 0)
    assert await executor.run(lambda: "next", key="next") == "next"
    executor.shutdown()


@pytest.mark.asyncio
async def test_bounded_work_executor_applies_async_backpressure():
    executor = BoundedWorkExecutor(
        name="test-work",
        workers_provider=lambda: 1,
        max_pending_provider=lambda: 1,
    )
    started = threading.Event()
    release = threading.Event()

    def first_job():
        started.set()
        assert release.wait(timeout=1)
        return "first"

    first = asyncio.create_task(executor.run(first_job))
    await _wait_until(started.is_set)
    second = asyncio.create_task(executor.run(lambda: "second"))
    third = asyncio.create_task(executor.run(lambda: "third"))
    await _wait_until(lambda: executor.stats()["waiting"] == 1)

    stats = executor.stats()
    assert stats["outstanding"] == 2
    assert stats["active"] == 1
    assert stats["queued"] == 1
    with pytest.raises(QueryCapacityError):
        await executor.run(lambda: "interactive", wait_for_capacity=False)
    assert executor.stats()["rejected_total"] == 1

    release.set()
    assert await asyncio.gather(first, second, third) == [
        "first",
        "second",
        "third",
    ]
    stats = executor.stats()
    assert stats["completed_total"] == 3
    assert stats["max_outstanding"] == 2
    executor.shutdown()


@pytest.mark.asyncio
async def test_cancelled_queued_work_releases_semaphore_after_worker_runs():
    executor = BoundedWorkExecutor(
        name="test-work-cancel",
        workers_provider=lambda: 1,
        max_pending_provider=lambda: 1,
    )
    started = threading.Event()
    release = threading.Event()

    def blocking_job():
        started.set()
        assert release.wait(timeout=1)

    first = asyncio.create_task(executor.run(blocking_job))
    await _wait_until(started.is_set)
    queued = asyncio.create_task(executor.run(lambda: "queued"))
    await _wait_until(lambda: executor.stats()["queued"] == 1)

    queued.cancel()
    with pytest.raises(asyncio.CancelledError):
        await queued
    assert executor.stats()["outstanding"] == 2

    release.set()
    await first
    await _wait_until(lambda: executor.stats()["outstanding"] == 0)
    assert await executor.run(lambda: "next") == "next"
    executor.shutdown()


@pytest.mark.asyncio
async def test_full_query_pool_hands_off_slots_and_cleans_cancelled_waiters():
    pool = BoundedQueryExecutor(workers_provider=lambda: 1, max_pending_provider=lambda: 1)
    release = threading.Event()
    try:
        running = asyncio.create_task(pool.run(release.wait, 2))
        queued = asyncio.create_task(pool.run(lambda: "queued"))
        await _wait_until(lambda: pool.stats()["outstanding"] == 2)
        cancelled = asyncio.create_task(pool.run(lambda: None))
        await _wait_until(lambda: pool.stats()["waiting"] == 1)
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled

        waiting = asyncio.create_task(pool.run(lambda: "waiting"))
        await _wait_until(lambda: pool.stats()["waiting"] == 1)
        with pytest.raises(QueryCapacityError):
            await pool.run(lambda: "late")
        release.set()
        assert await asyncio.gather(running, queued, waiting) == [True, "queued", "waiting"]
        assert pool.stats()["waiting"] == 0
        assert pool.stats()["max_outstanding"] == 2
    finally:
        release.set()
        pool.shutdown()


@pytest.mark.asyncio
async def test_cached_query_passes_blocked_filter_and_cancelled_miss_keeps_its_slot():
    pool = BoundedQueryExecutor(workers_provider=lambda: 1, max_pending_provider=lambda: 1)
    release = threading.Event()
    probed = threading.Event()
    filtered = threading.Event()

    def miss(*, cache_only=False):
        if cache_only:
            probed.set()
            return None
        filtered.set()
        return "filtered"

    first = asyncio.create_task(pool.run(release.wait, 3))
    try:
        await _wait_until(lambda: pool.stats()["active"] == 1)
        result = await asyncio.wait_for(
            pool.run(lambda *, cache_only=False: cache_only, probe_cache=True), 1
        )
        assert result is True
        assert pool.stats()["cache_probe_hits"] == 1
        request = asyncio.create_task(pool.run(miss, probe_cache=True))
        await _wait_until(probed.is_set)
        request.cancel()
        with pytest.raises(asyncio.CancelledError):
            await request
        assert pool.stats()["outstanding"] == 2
        assert not filtered.is_set()
        release.set()
        assert await first
        await _wait_until(lambda: pool.stats()["outstanding"] == 0)
        assert filtered.is_set()
        assert pool.stats()["completed_total"] == 3
    finally:
        release.set()
        pool.shutdown()


async def test_one_user_cannot_consume_all_query_and_build_slots():
    builds = JobCapacity(2)
    builds.acquire("alice")
    with pytest.raises(QueryCapacityError):
        builds.acquire("alice")
    builds.acquire("bob")
    builds.release("alice")
    builds.acquire("alice")

    pool = BoundedQueryExecutor(workers_provider=lambda: 2, max_pending_provider=lambda: 0)
    release = threading.Event()
    first = asyncio.create_task(pool.run(release.wait, 3, owner="alice", key="tab1"))
    try:
        await _wait_until(lambda: pool.stats()["active"] == 1)
        with pytest.raises(QueryCapacityError):
            await pool.run(lambda: True, owner="alice", key="tab2")
        assert await pool.run(lambda: True, owner="bob")
        release.set()
        assert await first
        assert await pool.run(lambda: True, owner="alice")
    finally:
        release.set()
        pool.shutdown()


async def test_review_job_releases_capacity_even_if_cancelled_before_start():
    from mosa.review_jobs import ReviewJob

    pool = JobCapacity(1)
    pool.acquire("alice")
    record = {"status": "pending", "id": "test", "kind": "export"}

    def schedule(work):
        task = asyncio.create_task(work)
        task.cancel()
        return task

    ReviewJob(pool, "alice", schedule).start(record, asyncio.sleep(0))
    await _wait_until(lambda: pool.stats()["active"] == 0)
    assert record["status"] == "failed"
