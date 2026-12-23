"""Session-only sysadmin view of this instance: timers, local databases and their maintenance."""

import asyncio
import os
import platform
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from . import auth, database_maintenance, system_settings, system_timers, user_access
from .version import VERSION


class TimerBody(BaseModel):
    seconds: int | None = None


def system_router(is_sysadmin):
    router = APIRouter(prefix="/settings/system")

    def admin(user: str = Depends(auth.get_session_user)):
        if not is_sysadmin(user):
            raise HTTPException(403, "System statistics require a system administrator")
        return user

    @router.get("")
    async def overview(user=Depends(admin)) -> dict[str, Any]:
        databases = await asyncio.to_thread(
            lambda: [
                database_maintenance.inspect(database)
                for database in database_maintenance.managed_databases()
            ]
        )
        unmanaged = await asyncio.to_thread(database_maintenance.unmanaged_files)
        return {
            "process": {
                "version": VERSION,
                "python": platform.python_version(),
                "pid": os.getpid(),
                "started_at": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime(system_timers.PROCESS_STARTED)
                ),
                "uptime_seconds": int(time.time() - system_timers.PROCESS_STARTED),
            },
            "timers": system_timers.snapshot(),
            "databases": databases,
            "unmanaged_files": unmanaged,
            "vacuum_policy": system_settings.vacuum_policy(),
            # ADR 0042: "open" lets everyone the identity provider admits read all data.
            "access_mode": user_access.access_mode(),
        }

    @router.put("/timers/{name}")
    async def set_timer(
        name: str, body: TimerBody, user=Depends(admin)
    ) -> dict[str, Any]:
        try:
            system_timers.set_override(name, body.seconds)
        except system_timers.TimerError as exc:
            raise HTTPException(422, str(exc)) from exc
        except (OSError, system_settings.SystemSettingsError) as exc:
            raise HTTPException(
                503, "The timer setting could not be saved. Check the server logs."
            ) from exc
        return next(row for row in system_timers.snapshot() if row["name"] == name)

    @router.put("/vacuum-policy")
    async def set_policy(body: dict[str, Any], user=Depends(admin)) -> dict[str, Any]:
        try:
            return system_settings.save_vacuum_policy(body)
        except system_settings.SystemSettingsError as exc:
            raise HTTPException(422, str(exc)) from exc
        except OSError as exc:
            raise HTTPException(
                503, "The maintenance policy could not be saved. Check the server logs."
            ) from exc

    @router.post("/databases/{key}/vacuum")
    async def vacuum_now(key: str, user=Depends(admin)) -> dict[str, Any]:
        try:
            return await asyncio.to_thread(
                database_maintenance.rebuild, key, reason=f"manual by {user}"
            )
        except KeyError as exc:
            raise HTTPException(404, "Unknown database") from exc
        except database_maintenance.MaintenanceBusy as exc:
            raise HTTPException(409, str(exc)) from exc

    return router
