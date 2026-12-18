"""System administrator routes for the advisory feeds (ADR 0009, decision 5).

Status is read from the local mirror. A sync runs in the background; the
caller polls the status while ``running`` is true.

``POST /settings/advisory-feeds/recheck`` asks for every project version
mosa checks itself to be matched against the mirror again. mosa does that on
its own after a feed sync, an upload and an upgrade; the route is for the
administrator who wants it now.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from .matcher.mirror import AdvisoryMirror, MirrorBusy


def create_advisory_feed_router(
    mirror: AdvisoryMirror,
    *,
    get_session_user: Callable[..., Any],
    is_sysadmin: Callable[[str], bool],
    interval_hours: float,
    recheck: Callable[[str], Awaitable[list[dict[str, Any]]]] | None = None,
) -> APIRouter:
    """``recheck(user)`` asks the sync scheduler to read every version of the
    local backends again and returns one entry per version, with ``new``
    false for a version whose read was already waiting
    (``SourceSync.request_local_reads``). None: no scheduler is running."""
    router = APIRouter(prefix="/settings/advisory-feeds")

    def admin(user: str = Depends(get_session_user)) -> str:
        if not is_sysadmin(user):
            raise HTTPException(status_code=403, detail="Feed maintenance requires a system administrator")
        return user

    @router.get("")
    async def list_feeds(_user: str = Depends(admin)):
        return {
            # The status reads the index: off the event loop, like every other store read.
            "feeds": await asyncio.to_thread(mirror.status),
            "running": mirror.running,
            "interval_hours": interval_hours,
        }

    def start(keys: list[str] | None) -> dict[str, Any]:
        try:
            mirror.start(keys)
        except MirrorBusy as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=f"Unknown feed {exc.args[0]}") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"started": True}

    @router.post("/run", status_code=202)
    async def run_all(_user: str = Depends(admin)):
        return start(None)

    @router.post("/recheck", status_code=202)
    async def recheck_all(user: str = Depends(admin)):
        """Match every version of every project mosa checks itself again, now.
        The reads run in the background, before the scheduler's other work.
        Each version reports its sync state, and ``version.synced`` when what
        was found changed."""
        if recheck is None:
            raise HTTPException(status_code=503, detail="The sync scheduler is not running")
        requests = await recheck(user)
        return {
            "requested": sum(1 for entry in requests if entry["new"]),
            "already_requested": sum(1 for entry in requests if not entry["new"]),
        }

    @router.post("/{key}/run", status_code=202)
    async def run_one(key: str, _user: str = Depends(admin)):
        return start([key])

    return router
