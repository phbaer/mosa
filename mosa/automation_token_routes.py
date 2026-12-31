"""SBOM upload tokens of automation users (ADR 0025).

An automation user is an account for a machine, such as a CI pipeline. A
sysadmin marks it in the user directory (Settings → User Roles). It cannot
sign in, so a sysadmin creates, lists and revokes its tokens here, in a
browser session. Its tokens carry ``sbom:upload:<project>`` scopes and
nothing else.
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .access_token_services import (
    DEFAULT_EXPIRY_DAYS,
    MAX_EXPIRY_DAYS,
    AccessTokenError,
    AccessTokenStore,
    access_tokens_enabled,
    sbom_upload_scope,
)
from .sbom_assembly import root_identity

logger = logging.getLogger(__name__)

MAX_PROJECTS_PER_TOKEN = 50


class AutomationTokenCreateRequest(BaseModel):
    username: str
    name: str
    # The direct projects the token may upload SBOMs for.
    projects: list[str] = Field(min_length=1, max_length=MAX_PROJECTS_PER_TOKEN)
    # Exactly one of the two. ``root`` names the root without its version: the
    # token uploads every version of it. ``root_key`` is one exact root key.
    root: str | None = Field(default=None, min_length=1, max_length=200)
    root_key: str | None = Field(default=None, min_length=1, max_length=200)
    expires_in_days: int = DEFAULT_EXPIRY_DAYS


def create_automation_token_router(
    store: AccessTokenStore,
    *,
    session_user_dependency: Callable[..., Any],
    is_sysadmin: Callable[[str], bool],
    automation_users: Callable[[], list[str]],
    is_direct_project: Callable[[str], Awaitable[bool]],
) -> APIRouter:
    """Requires a sysadmin in an interactive session: a token can never
    create, list or revoke tokens."""
    router = APIRouter()
    SessionUser = Annotated[str, Depends(session_user_dependency)]

    def require_sysadmin(user: str) -> None:
        if not is_sysadmin(user):
            raise HTTPException(status_code=403, detail="Only a sysadmin can manage the tokens of automation users")

    def require_enabled() -> None:
        if not access_tokens_enabled():
            raise HTTPException(status_code=404, detail="Access tokens are disabled")

    @router.get("/settings/automation-tokens")
    async def list_automation_tokens(user: SessionUser):
        require_sysadmin(user)
        enabled = access_tokens_enabled()
        users = []
        for name in automation_users():
            tokens = await asyncio.to_thread(store.list_for_user, name) if enabled else []
            users.append({"username": name, "tokens": [token.public() for token in tokens]})
        return {
            "enabled": enabled,
            "default_expiry_days": DEFAULT_EXPIRY_DAYS,
            "max_expiry_days": MAX_EXPIRY_DAYS,
            "users": users,
        }

    @router.post("/settings/automation-tokens", status_code=201)
    async def create_automation_token(req: AutomationTokenCreateRequest, user: SessionUser):
        require_sysadmin(user)
        require_enabled()
        if req.username not in automation_users():
            raise HTTPException(
                status_code=404,
                detail="Not an automation user. Mark the user as an automation user under User Roles first.",
            )
        if (req.root is None) == (req.root_key is None):
            raise HTTPException(status_code=422, detail="Name either root or root_key")
        try:
            root = root_identity(req.root) if req.root is not None else req.root_key
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        for project in req.projects:
            # A token for a mistyped name would be accepted and never work.
            if not await is_direct_project(project):
                raise HTTPException(status_code=422, detail=f"{project} is not a direct project")
        try:
            record, plain = await asyncio.to_thread(
                store.create,
                username=req.username,
                name=req.name,
                scopes=[
                    sbom_upload_scope(project, root, any_version=req.root is not None)
                    for project in req.projects
                ],
                expires_in_days=req.expires_in_days,
            )
        except AccessTokenError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        logger.info("%s created upload token %s for automation user %r", user, record.token_id, req.username)
        # The plain value is shown once and cannot be recovered afterwards.
        return {**record.public(), "username": req.username, "token": plain}

    @router.delete("/settings/automation-tokens/{token_id}")
    async def revoke_automation_token(token_id: str, user: SessionUser):
        require_sysadmin(user)
        require_enabled()
        # Only a token of an automation user: a person's tokens stay their own.
        for name in automation_users():
            if await asyncio.to_thread(store.revoke, username=name, token_id=token_id):
                logger.info("%s revoked upload token %s of automation user %r", user, token_id, name)
                return {"status": "revoked", "id": token_id}
        raise HTTPException(status_code=404, detail="Token not found")

    return router
