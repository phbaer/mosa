"""Transfer one reviewer job slot from an HTTP request to its tracked task."""

import asyncio
import time
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Depends, HTTPException

from .query_execution_services import JobCapacity
from .request_diagnostics import log_review_job


class ReviewJob:
    def __init__(self, capacity: JobCapacity, user: str, schedule: Callable):
        self.capacity = capacity
        self.user = user
        self.schedule = schedule
        self.transferred = False

    def start(self, record: dict, work: Coroutine[Any, Any, None]) -> None:
        started = time.perf_counter()

        def failed():
            record.update(status="failed", progress=100, updated_at=datetime.now(UTC),
                          message="Job interrupted. Check the current state before retrying.")

        def finished(task: asyncio.Task) -> None:
            self.capacity.release(self.user)
            if task.cancelled():
                failed()
            elif error := task.exception():
                record["_error_type"] = type(error).__name__
                failed()
            log_review_job(record, (time.perf_counter() - started) * 1000)

        try:
            task = self.schedule(work)
        except BaseException:
            work.close()
            failed()
            raise
        # A coroutine cancelled before its first instruction never runs finally.
        task.add_done_callback(finished)
        self.transferred = True


def reviewer_job(deps, current_user_dependency):
    async def reserve(user: Annotated[str, Depends(current_user_dependency)]):
        if deps.get_user_role(user).upper() != "REVIEWER":
            raise HTTPException(status_code=403, detail="Reviewer role required")
        job = ReviewJob(deps.review_capacity, user, deps.create_tracked_task)
        job.capacity.acquire(user)
        try:
            yield job
        finally:
            if not job.transferred:
                job.capacity.release(user)

    return reserve
