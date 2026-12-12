"""Session-only sysadmin operations on backups selected from the instance directory."""
import asyncio
import logging
import sqlite3

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from . import auth
from .backup import instance_check, maintenance
from .backup.errors import DumpError
from .backup.export import export_dump


class Selection(BaseModel):
    filename: str


class Confirmation(Selection):
    revision: str


class CheckRequest(BaseModel):
    filename: str | None = None


def backup_router(is_sysadmin):
    router = APIRouter(prefix="/settings/instance-backups")
    expensive = asyncio.Lock()

    def admin(user: str = Depends(auth.get_session_user)):
        if not is_sysadmin(user):
            raise HTTPException(403, "Instance maintenance requires a system administrator")
        return user

    async def work(fn, *args, **kwargs):
        if expensive.locked():
            raise HTTPException(409, "Instance maintenance is busy")
        async with expensive:
            try:
                return await asyncio.to_thread(fn, *args, **kwargs)
            except DumpError as exc:
                raise HTTPException(409, str(exc)) from exc
            except FileNotFoundError as exc:
                raise HTTPException(404, "Backup file is no longer available") from exc
            except (OSError, sqlite3.Error) as exc:
                logging.getLogger(__name__).exception("Instance maintenance failed")
                raise HTTPException(503, "Instance maintenance failed. Check the server logs.") from exc

    @router.get("")
    def inventory(user=Depends(admin)):
        return {"files": maintenance.list_files(), "automated": maintenance.supervised(),
                "job": maintenance.latest(), "check": instance_check.last_check()}

    @router.post("")
    async def create(user=Depends(admin)):
        result = await work(export_dump, created_by=user)
        return {"bytes": result.bytes, "warnings": result.warnings}

    @router.post("/preview")
    async def preview(body: Selection, user=Depends(admin)):
        return await work(maintenance.preview, body.filename)

    @router.post("/restore", status_code=202)
    async def restore(body: Confirmation, user=Depends(admin)):
        job = await work(maintenance.submit, body.filename, body.revision, user)
        return {"id": job}

    @router.post("/check")
    async def check(body: CheckRequest, user=Depends(admin)):
        def verify():
            if body.filename is None:
                return instance_check.run_check()
            with maintenance.open_dump(body.filename) as (path, _):
                return instance_check.run_check(against=path)
        return await work(verify)

    return router
