import asyncio
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Hashable
from concurrent.futures import ThreadPoolExecutor
from typing import Any


class QueryCapacityError(RuntimeError):
    pass


class QuerySupersededError(RuntimeError):
    pass


async def _await_thread_future(future: asyncio.Future[Any]) -> Any:
    if sys.version_info[:3] != (3, 14, 0):
        return await future

    # CPython 3.14.0 can leave the selector asleep when a concurrent worker
    # completes during callback registration. Patch releases use the normal
    # await path; only the affected initial release gets a timer-backed wakeup.
    while not future.done():
        await asyncio.sleep(0.01)
    return future.result()


def _user_limit(capacity: int) -> int:
    # Preserve the last slot for another identity even on small installations.
    return (capacity + 1) // 2


class BoundedQueryExecutor:
    """Isolate CPU-heavy task queries and keep their pending queue bounded."""

    def __init__(
        self,
        *,
        workers_provider: Callable[[], int],
        max_pending_provider: Callable[[], int],
    ):
        self.workers_provider = workers_provider
        self.max_pending_provider = max_pending_provider
        self._lock = threading.RLock()
        self._executor: ThreadPoolExecutor | None = None
        self._cache_executor: ThreadPoolExecutor | None = None
        self._cache_hits = 0
        self._workers = 0
        self._max_pending = 0
        self._by_user: Counter[str] = Counter()
        self._waiting = 0
        self._outstanding = 0
        self._active = 0
        self._key_outstanding: dict[Hashable, int] = {}
        self._latest_generations: dict[Hashable, int] = {}
        self._accepted_total = 0
        self._completed_total = 0
        self._rejected_total = 0
        self._superseded_total = 0
        self._failed_total = 0
        self._queue_seconds_total = 0.0
        self._execution_seconds_total = 0.0
        self._max_outstanding = 0

    async def _admit(self, user: str | None) -> tuple[ThreadPoolExecutor, asyncio.Semaphore]:
        with self._lock:
            if self._executor is None:
                self._workers = max(1, int(self.workers_provider()))
                self._max_pending = max(0, int(self.max_pending_provider()))
                self._executor = ThreadPoolExecutor(
                    max_workers=self._workers, thread_name_prefix="mosa-group-query"
                )
                self._slots = asyncio.Semaphore(self._workers + self._max_pending)
            executor, slots = self._executor, self._slots
            if user is not None and self._by_user[user] >= _user_limit(self._workers + self._max_pending):
                self._rejected_total += 1
                raise QueryCapacityError("Too many concurrent searches for this user")
            waiting = slots.locked()
            if waiting:
                # Reserve the next openings in arrival order, with at most
                # one coroutine per worker outside the submitted work limit.
                if not self._max_pending or self._waiting >= self._workers:
                    self._reject()
                self._waiting += 1
            if user is not None:
                self._by_user[user] += 1
        try:
            if waiting:
                async with asyncio.timeout(0.2):
                    await slots.acquire()
            else:
                await slots.acquire()
        except BaseException as exc:
            with self._lock:
                self._release_user(user)
                if isinstance(exc, TimeoutError):
                    self._reject()
            raise
        finally:
            if waiting:
                with self._lock:
                    self._waiting -= 1
        return executor, slots

    def _release_user(self, user: str | None) -> None:
        if user is not None:
            self._by_user[user] -= 1
            if self._by_user[user] <= 0:
                del self._by_user[user]

    def _reject(self) -> None:
        self._rejected_total += 1
        raise QueryCapacityError(
            f"Grouped-query capacity is full ({self._workers + self._max_pending} requests)"
        )

    def _is_superseded(self, key: Hashable | None, generation: int) -> bool:
        if key is None or generation <= 0:
            return False
        with self._lock:
            return self._latest_generations.get(key, generation) > generation

    async def run(
        self,
        function: Callable[..., Any],
        *args: Any,
        key: Hashable | None = None,
        generation: int = 0,
        probe_cache: bool = False,
        owner: str | None = None,
        **kwargs: Any,
    ) -> Any:
        queued_at = time.perf_counter()
        loop = asyncio.get_running_loop()
        executor, slots = await self._admit(owner)

        def finish_outstanding() -> None:
            with self._lock:
                self._release_user(owner)
                self._outstanding = max(0, self._outstanding - 1)
                if key is not None:
                    remaining = self._key_outstanding.get(key, 1) - 1
                    if remaining > 0:
                        self._key_outstanding[key] = remaining
                    else:
                        self._key_outstanding.pop(key, None)
                        self._latest_generations.pop(key, None)

        def invoke(cache_only: bool, submitted: float) -> Any:
            started_at = time.perf_counter()
            with self._lock:
                self._active += 1
                self._queue_seconds_total += started_at - submitted
            try:
                if self._is_superseded(key, generation):
                    raise QuerySupersededError("Grouped query was superseded")
                if cache_only:
                    result = function(*args, cache_only=True, **kwargs)
                    if result is None:
                        return None
                else:
                    result = function(*args, **kwargs)
                if self._is_superseded(key, generation):
                    raise QuerySupersededError("Grouped query was superseded")
                with self._lock:
                    self._completed_total += 1
                    if cache_only:
                        self._cache_hits += 1
                return result
            except QuerySupersededError:
                with self._lock:
                    self._superseded_total += 1
                raise
            except BaseException:
                with self._lock:
                    self._failed_total += 1
                raise
            finally:
                finished_at = time.perf_counter()
                with self._lock:
                    self._active = max(0, self._active - 1)
                    self._execution_seconds_total += finished_at - started_at

        with self._lock:
            # Probe only under contention. A miss retains its original slot
            # and generation while moving to the normal filtering workers.
            probing = probe_cache and self._outstanding >= self._workers
            try:
                if probing and self._cache_executor is None:
                    self._cache_executor = ThreadPoolExecutor(
                        max_workers=1, thread_name_prefix="mosa-query-cache"
                    )
                future = loop.run_in_executor(
                    self._cache_executor if probing else executor, invoke, probing, queued_at
                )
            except BaseException:
                self._release_user(owner)
                slots.release()
                raise
            if key is not None and generation > 0:
                self._latest_generations[key] = max(
                    generation,
                    self._latest_generations.get(key, generation),
                )

            self._outstanding += 1
            self._accepted_total += 1
            self._max_outstanding = max(
                self._max_outstanding,
                self._outstanding,
            )
            if key is not None:
                self._key_outstanding[key] = self._key_outstanding.get(key, 0) + 1

        async def complete() -> Any:
            try:
                result = await _await_thread_future(future)
                if probing and result is None:
                    result = await _await_thread_future(
                        loop.run_in_executor(executor, invoke, False, time.perf_counter())
                    )
                return result
            finally:
                finish_outstanding()
                slots.release()

        # Keep the entire handoff alive when the HTTP caller disconnects.
        return await asyncio.shield(complete())

    def stats(self) -> dict[str, Any]:
        with self._lock:
            workers = self._workers or max(1, int(self.workers_provider()))
            max_pending = (
                self._max_pending if self._executor else max(0, int(self.max_pending_provider()))
            )
            return {
                "workers": workers,
                "max_pending": max_pending,
                "capacity": workers + max_pending,
                "per_user": _user_limit(workers + max_pending),
                "waiting": self._waiting,
                "outstanding": self._outstanding,
                "active": self._active,
                "queued": max(0, self._outstanding - self._active),
                "accepted_total": self._accepted_total,
                "completed_total": self._completed_total,
                "cache_probe_hits": self._cache_hits,
                "rejected_total": self._rejected_total,
                "superseded_total": self._superseded_total,
                "failed_total": self._failed_total,
                "max_outstanding": self._max_outstanding,
                "queue_time_ms_total": round(self._queue_seconds_total * 1000, 3),
                "execution_time_ms_total": round(
                    self._execution_seconds_total * 1000,
                    3,
                ),
            }

    def shutdown(self) -> None:
        with self._lock:
            executor = self._executor
            cache_executor, self._cache_executor = self._cache_executor, None
            self._executor = None
            self._workers = 0
            self._outstanding = 0
            self._active = 0
            self._key_outstanding.clear()
            self._latest_generations.clear()
        if cache_executor is not None:
            cache_executor.shutdown(wait=False, cancel_futures=True)
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)


class JobCapacity:
    """Limit whole jobs, including their I/O phases, globally and per user."""

    def __init__(self, limit: int, *, under_pressure: Callable[[], bool] | None = None):
        self.limit = limit
        self._under_pressure = under_pressure
        self._by_user: Counter[str] = Counter()
        self._active = 0
        self._rejected = 0
        self._lock = threading.Lock()

    def acquire(self, user: str) -> None:
        with self._lock:
            if self._active >= self.limit or self._by_user[user] >= _user_limit(self.limit):
                self._rejected += 1
                raise QueryCapacityError("Job capacity is full. Please retry shortly.")
            if self._under_pressure and self._under_pressure():
                self._rejected += 1
                raise QueryCapacityError("Project memory pressure. Please retry shortly.")
            self._active += 1
            self._by_user[user] += 1

    def release(self, user: str) -> None:
        with self._lock:
            self._active -= 1
            self._by_user[user] -= 1
            if not self._by_user[user]:
                del self._by_user[user]

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {"capacity": self.limit, "per_user": _user_limit(self.limit),
                    "active": self._active, "rejected_total": self._rejected}


class BoundedWorkExecutor:
    """Run background CPU work in a dedicated pool with async backpressure."""

    def __init__(
        self,
        *,
        name: str,
        workers_provider: Callable[[], int],
        max_pending_provider: Callable[[], int],
    ):
        self.name = name
        self.workers_provider = workers_provider
        self.max_pending_provider = max_pending_provider
        self._lock = threading.RLock()
        self._executor: ThreadPoolExecutor | None = None
        self._semaphore: asyncio.Semaphore | None = None
        self._workers = 0
        self._max_pending = 0
        self._waiting = 0
        self._rejected_total = 0
        self._outstanding = 0
        self._active = 0
        self._accepted_total = 0
        self._completed_total = 0
        self._failed_total = 0
        self._queue_seconds_total = 0.0
        self._execution_seconds_total = 0.0
        self._max_outstanding = 0

    def _initialize_locked(
        self,
    ) -> tuple[ThreadPoolExecutor, asyncio.Semaphore]:
        if self._executor is None:
            self._workers = max(1, int(self.workers_provider()))
            self._max_pending = max(0, int(self.max_pending_provider()))
            self._executor = ThreadPoolExecutor(
                max_workers=self._workers,
                thread_name_prefix=self.name,
            )
            self._semaphore = asyncio.Semaphore(
                self._workers + self._max_pending
            )
        assert self._semaphore is not None
        return self._executor, self._semaphore

    async def run(
        self,
        function: Callable[..., Any],
        *args: Any,
        wait_for_capacity: bool = True,
        **kwargs: Any,
    ) -> Any:
        loop = asyncio.get_running_loop()
        with self._lock:
            executor, semaphore = self._initialize_locked()
            if not wait_for_capacity and semaphore.locked():
                self._rejected_total += 1
                raise QueryCapacityError("Detail workers are busy. Please retry shortly.")
            self._waiting += 1
        try:
            await semaphore.acquire()
        finally:
            with self._lock:
                self._waiting = max(0, self._waiting - 1)

        queued_at = time.perf_counter()
        with self._lock:
            self._outstanding += 1
            self._accepted_total += 1
            self._max_outstanding = max(
                self._max_outstanding,
                self._outstanding,
            )

        def invoke() -> Any:
            started_at = time.perf_counter()
            with self._lock:
                self._active += 1
                self._queue_seconds_total += started_at - queued_at
            try:
                result = function(*args, **kwargs)
                with self._lock:
                    self._completed_total += 1
                return result
            except BaseException:
                with self._lock:
                    self._failed_total += 1
                raise
            finally:
                finished_at = time.perf_counter()
                with self._lock:
                    self._active = max(0, self._active - 1)
                    self._outstanding = max(0, self._outstanding - 1)
                    self._execution_seconds_total += finished_at - started_at
                try:
                    loop.call_soon_threadsafe(semaphore.release)
                except RuntimeError:
                    pass

        try:
            future = loop.run_in_executor(executor, invoke)
        except BaseException:
            with self._lock:
                self._outstanding = max(0, self._outstanding - 1)
            semaphore.release()
            raise
        # Keep queued work alive after caller cancellation so invoke() can
        # release its reserved semaphore slot and outstanding counter.
        return await _await_thread_future(asyncio.shield(future))

    def stats(self) -> dict[str, Any]:
        with self._lock:
            workers = self._workers or max(1, int(self.workers_provider()))
            max_pending = (
                self._max_pending
                if self._executor is not None
                else max(0, int(self.max_pending_provider()))
            )
            return {
                "workers": workers,
                "max_pending": max_pending,
                "capacity": workers + max_pending,
                "waiting": self._waiting,
                "rejected_total": self._rejected_total,
                "outstanding": self._outstanding,
                "active": self._active,
                "queued": max(0, self._outstanding - self._active),
                "accepted_total": self._accepted_total,
                "completed_total": self._completed_total,
                "failed_total": self._failed_total,
                "max_outstanding": self._max_outstanding,
                "queue_time_ms_total": round(self._queue_seconds_total * 1000, 3),
                "execution_time_ms_total": round(
                    self._execution_seconds_total * 1000,
                    3,
                ),
            }

    def shutdown(self) -> None:
        with self._lock:
            executor = self._executor
            self._executor = None
            self._semaphore = None
            self._workers = 0
            self._max_pending = 0
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)
