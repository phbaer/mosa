"""Owner checks shared by HTTP routes that consume in-process tasks."""

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from fastapi import HTTPException

if TYPE_CHECKING:
    from .general_api_routes import GeneralApiRouteDeps


def task_for_user(
    deps: GeneralApiRouteDeps,
    task_id: str,
    user: str,
) -> dict[str, Any] | None:
    task = deps.tasks.get(task_id)
    if not isinstance(task, dict):
        return None
    owners = task.get("_owners")
    if task.get("_owner") != user and (
        not isinstance(owners, set) or user not in owners
    ):
        return None
    task["_last_accessed_at"] = datetime.now(UTC)
    return task


def completed_task_full_groups(
    deps: GeneralApiRouteDeps,
    task_id: str,
    user: str,
) -> list[dict[str, Any]]:
    task = task_for_user(deps, task_id, user)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if task.get("status") != "completed":
        raise HTTPException(status_code=409, detail="Task is not completed")

    full_result = task.get("_full_result")
    if isinstance(full_result, list):
        return full_result
    result = task.get("result")
    if isinstance(result, list) and task.get("result_mode") != "summary":
        return result
    raise HTTPException(status_code=409, detail="Full task result is unavailable")
