"""HTTP routes for direct projects and SBOM uploads (ADR 0038).

These routes, the upload store and the ``sbom:upload:<project>`` scopes name
a direct project by its local name (``Shop API``). Everywhere else in mosa
it carries its full name (``direct:Shop API``, ADR 0026).

Uploads authenticate with an access token whose ``sbom:upload:<project>``
scope names the project. Such a token has no read scope, so it cannot use
any other REST route. Creating a direct project and reading the assembled
SBOM use the normal session or read-token dependencies.

These routes manage what a version is assembled from, and answer from the
uploads as they are. The findings of a version, its dependency tree, what
its vulnerability check covered and its CycloneDX export are served by the
general project routes, as for every project (``general_api_routes.py``).

A route that changes what a version is assembled from tells the sync
scheduler (``version_changed``, ``version_removed``): the version is then
read into the store like a Dependency-Track version, or forgotten
(ADR 0024).
"""

import asyncio
import logging
import time
from collections import Counter, deque
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    UploadFile,
)
from pydantic import BaseModel, Field

from .project_backends import (
    ORIGIN_DEPENDENCY_TRACK,
    ORIGIN_DIRECT,
    direct_project_uuid,
    find_name_clashes,
)
from .project_names import DIRECT_NAMESPACE, full_name
from .sbom_upload_services import SbomUploadError

logger = logging.getLogger(__name__)

UPLOADS_PER_TOKEN_MINUTE = 30
UPLOADS_PER_INSTANCE_MINUTE = 120
CONCURRENT_AUTOMATION_UPLOADS = 4
UPLOAD_READ_TIMEOUT_SECONDS = 60


class UploadAdmission:
    """Bound concurrent bodies and recent authenticated requests per worker."""

    def __init__(self) -> None:
        self.recent: deque[tuple[float, str]] = deque()
        self.by_token: Counter[str] = Counter()
        self.slots = asyncio.Semaphore(CONCURRENT_AUTOMATION_UPLOADS)

    def admit(self, token: str) -> None:
        now = time.monotonic()
        while self.recent and self.recent[0][0] <= now - 60:
            _, expired = self.recent.popleft()
            self.by_token[expired] -= 1
            if not self.by_token[expired]:
                del self.by_token[expired]
        if (len(self.recent) >= UPLOADS_PER_INSTANCE_MINUTE
                or self.by_token[token] >= UPLOADS_PER_TOKEN_MINUTE or self.slots.locked()):
            raise self.busy()
        self.recent.append((now, token))
        self.by_token[token] += 1

    @staticmethod
    def busy() -> HTTPException:
        return HTTPException(
            status_code=429, detail="SBOM upload capacity reached", headers={"Retry-After": "60"},
        )


class NewDirectProject(BaseModel):
    name: str = Field(min_length=1, max_length=200)


class RootEdit(BaseModel):
    """An edit of a root mosa created: its name, version and the component
    keys it depends on."""

    name: str = Field(min_length=1, max_length=200)
    version: str = Field(min_length=1, max_length=100)
    children: list[str] = Field(default_factory=list, max_length=50_000)


def _bearer(request: Request) -> str | None:
    header = request.headers.get("authorization") or ""
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


async def _nothing(*_args: Any) -> None:
    """The default of the scheduler callbacks: a router without a scheduler."""


async def _read_limited(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise HTTPException(status_code=413, detail="SBOM exceeds the size limit")
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise HTTPException(status_code=413, detail="SBOM exceeds the size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def create_direct_project_router(
    *,
    store: Any,
    get_session_user: Callable[..., Any],
    get_current_user: Callable[..., Any],
    authenticate_token: Callable[[str], Awaitable[Any]],
    is_sysadmin: Callable[[str], bool],
    remote_project_names: Callable[[], Awaitable[set[str]]],
    can_manage: Callable[[str], bool],
    is_automation_user: Callable[[str], bool],
    max_bytes: int,
    version_changed: Callable[[str, str], Awaitable[None]] = _nothing,
    version_removed: Callable[[str], Awaitable[None]] = _nothing,
) -> APIRouter:
    """``version_changed(project_uuid, user)`` is called after an upload, a
    deleted source or a root edit; ``version_removed(project_uuid)`` after a
    version or its project was deleted (``SourceSync.local_version_changed``
    and ``forget_version``)."""
    router = APIRouter(prefix="/direct", tags=["direct projects"])
    uploads = UploadAdmission()

    def _translate(error: SbomUploadError) -> HTTPException:
        return HTTPException(status_code=error.status, detail=str(error))

    async def _changed(project: str, version: str, user: str) -> None:
        """Have the changed version read. A failure does not fail the
        request: the change is stored, and the scheduler finds it when it
        next records the list of direct versions."""
        try:
            await version_changed(direct_project_uuid(project, version), user)
        except Exception:
            logger.exception("Could not request a read of %s %s after a change", project, version)

    async def _removed(project: str, version: str) -> None:
        """Have the deleted version forgotten. A failure does not fail the
        request: the version is deleted. What was read of it then stays
        stored, which the error log says."""
        try:
            await version_removed(direct_project_uuid(project, version))
        except Exception:
            logger.exception("Could not forget what was read of %s %s after its deletion", project, version)

    @router.get("/projects")
    async def list_direct_projects(user: str = Depends(get_current_user)):
        return {"projects": await asyncio.to_thread(store.list_direct_projects)}

    @router.post("/projects", status_code=201)
    async def create_direct_project(body: NewDirectProject, user: str = Depends(get_session_user)):
        if not is_sysadmin(user):
            raise HTTPException(status_code=403, detail="Only a sysadmin can create a direct project")
        try:
            remote = await remote_project_names()
        except Exception as exc:
            # Fail closed: without the remote list the name cannot be checked.
            raise HTTPException(
                status_code=503,
                detail="The remote project list is unavailable, so the name cannot be checked",
            ) from exc
        # The namespace keeps the new project apart from a Dependency-Track
        # project of the same name. One clash is left: Dependency-Track holds
        # a project whose own name is this project's full name. A name that
        # another direct project holds is refused by the store, which strips
        # the name as well.
        new_name = full_name(DIRECT_NAMESPACE, body.name.strip())
        clashes = find_name_clashes({ORIGIN_DEPENDENCY_TRACK: remote, ORIGIN_DIRECT: [new_name]})
        if clashes:
            # The clash is named in Dependency-Track's spelling, its first holder.
            raise HTTPException(
                status_code=409,
                detail=f"Dependency-Track holds a project named {clashes[0].name}, which is the "
                "full name of this direct project; a direct project needs another name",
            )
        try:
            return await asyncio.to_thread(store.create_direct_project, body.name, created_by=user)
        except SbomUploadError as exc:
            raise _translate(exc) from exc

    @router.delete("/projects/{project}")
    async def delete_direct_project(project: str, user: str = Depends(get_session_user)):
        """Delete a direct project and all its SBOMs. Sysadmin only, like its creation."""
        if not is_sysadmin(user):
            raise HTTPException(status_code=403, detail="Only a sysadmin can delete a direct project")
        # Listed before the deletion: afterwards nothing names its versions.
        versions = await asyncio.to_thread(store.list_versions, project.strip())
        try:
            result = await asyncio.to_thread(store.delete_direct_project, project)
        except SbomUploadError as exc:
            raise _translate(exc) from exc
        logger.info("%s deleted direct project %s (%s uploads)", user, project, result["uploads_removed"])
        for entry in versions:
            await _removed(result["name"], entry["version"])
        return result

    @router.post("/projects/{project}/versions/{version}/sboms", status_code=201)
    async def upload_sbom(project: str, version: str, source: str, request: Request):
        plain = _bearer(request)
        if plain is None:
            raise HTTPException(
                status_code=401,
                detail="An sbom:upload access token is required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        record = await authenticate_token(plain)
        allowed_roots = record.sbom_roots(project)
        allowed_identities = record.sbom_root_identities(project)
        if not allowed_roots and not allowed_identities:
            # %r: the project comes from the URL and is not validated yet.
            logger.warning("Refused an SBOM upload: token %s has no scope for %r", record.token_id, project)
            raise HTTPException(status_code=403, detail="This token has no SBOM root binding for this project")
        # Upload tokens belong to automation users (ADR 0025). The directory is
        # read on every upload, so removing the user there stops its tokens.
        if not is_automation_user(record.username):
            logger.warning("Refused an SBOM upload: the owner of token %s is not an automation user", record.token_id)
            raise HTTPException(
                status_code=403,
                detail="The owner of this token is not an automation user; a sysadmin must create the token",
            )
        uploads.admit(record.token_id)
        async with uploads.slots:
            try:
                async with asyncio.timeout(UPLOAD_READ_TIMEOUT_SECONDS):
                    raw = await _read_limited(request, max_bytes)
            except TimeoutError as exc:
                raise HTTPException(status_code=408, detail="SBOM upload timed out") from exc
            try:
                meta = await asyncio.to_thread(
                    store.accept, project, version, source, raw,
                    uploader=record.username, token_id=record.token_id,
                    allowed_roots=allowed_roots, allowed_identities=allowed_identities,
                )
            except SbomUploadError as exc:
                raise _translate(exc) from exc
        await _changed(meta["project"], meta["version"], record.username)
        return meta

    def _require_manager(user: str) -> None:
        if not can_manage(user):
            raise HTTPException(
                status_code=403,
                detail="Only a sysadmin or reviewer can manage SBOM uploads",
            )

    @router.get("/projects/{project}/versions/{version}/sources")
    async def list_sources(project: str, version: str, user: str = Depends(get_current_user)):
        if not await asyncio.to_thread(store.is_direct, project):
            raise HTTPException(status_code=404, detail=f"{project} is not a direct project")
        return {"sources": await asyncio.to_thread(store.list_sources, project, version)}

    @router.post("/projects/{project}/versions/{version}/uploads", status_code=201)
    async def manual_upload(
        project: str,
        version: str,
        source: str = Form(...),
        file: UploadFile = File(...),
        user: str = Depends(get_session_user),
    ):
        """An SBOM uploaded from the browser. Same validation as a CI upload,
        within the same number of uploads at a time; the session user is
        recorded as the uploader."""
        _require_manager(user)
        raw = await file.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise HTTPException(status_code=413, detail="SBOM exceeds the size limit")
        if uploads.slots.locked():
            raise uploads.busy()
        async with uploads.slots:
            try:
                meta = await asyncio.to_thread(
                    store.accept, project, version, source, raw,
                    uploader=user, token_id="session",
                )
            except SbomUploadError as exc:
                raise _translate(exc) from exc
        logger.info("%s uploaded %s to %s %s", user, source, project, version)
        await _changed(meta["project"], meta["version"], user)
        return meta

    @router.delete("/projects/{project}/versions/{version}/sources/{key:path}")
    async def delete_source(
        project: str, version: str, key: str, user: str = Depends(get_session_user)
    ):
        """Remove the uploads of one SBOM, named by its upload key (its root)."""
        _require_manager(user)
        try:
            removed = await asyncio.to_thread(store.remove_source, project, version, key)
        except SbomUploadError as exc:
            raise _translate(exc) from exc
        logger.info("%s removed %s from %s %s", user, key, project, version)
        # The version is read again, or forgotten when this was its last upload.
        await _changed(project, version, user)
        return {"removed": removed}

    @router.delete("/projects/{project}/versions/{version}")
    async def delete_version(project: str, version: str, user: str = Depends(get_session_user)):
        _require_manager(user)
        try:
            removed = await asyncio.to_thread(store.remove_version, project, version)
        except SbomUploadError as exc:
            raise _translate(exc) from exc
        logger.info("%s removed version %s of %s", user, version, project)
        await _removed(project, version)
        return {"removed": removed}

    @router.get("/projects/{project}/versions")
    async def list_versions(project: str, user: str = Depends(get_current_user)):
        if not await asyncio.to_thread(store.is_direct, project):
            raise HTTPException(status_code=404, detail=f"{project} is not a direct project")
        return {"versions": await asyncio.to_thread(store.list_versions, project)}

    @router.get("/projects/{project}/versions/{version}/roots")
    async def list_roots(project: str, version: str, user: str = Depends(get_current_user)):
        """The root of each source of a version. ``created`` marks the roots
        mosa made, which a manager can edit."""
        if not await asyncio.to_thread(store.is_direct, project):
            raise HTTPException(status_code=404, detail=f"{project} is not a direct project")
        try:
            assembled = await asyncio.to_thread(store.assembled, project, version)
        except SbomUploadError as exc:
            raise _translate(exc) from exc
        return {"roots": assembled["roots"]}

    @router.put("/projects/{project}/versions/{version}/roots/{key:path}")
    async def edit_root(
        project: str,
        version: str,
        key: str,
        body: RootEdit,
        user: str = Depends(get_session_user),
    ):
        _require_manager(user)
        try:
            root = await asyncio.to_thread(
                store.set_created_root,
                project,
                version,
                key,
                name=body.name,
                root_version=body.version,
                children=body.children,
                user=user,
            )
        except SbomUploadError as exc:
            raise _translate(exc) from exc
        logger.info("%s edited the root of %s in %s %s", user, key, project, version)
        await _changed(project, version, user)
        return root

    @router.delete("/projects/{project}/versions/{version}/roots/{key:path}")
    async def reset_root(project: str, version: str, key: str, user: str = Depends(get_session_user)):
        _require_manager(user)
        try:
            await asyncio.to_thread(store.reset_created_root, project, version, key)
        except SbomUploadError as exc:
            raise _translate(exc) from exc
        logger.info("%s reset the root of %s in %s %s", user, key, project, version)
        await _changed(project, version, user)
        return {"reset": True}

    @router.get("/projects/{project}/versions/{version}/sbom")
    async def assembled_sbom(project: str, version: str, user: str = Depends(get_current_user)):
        if not await asyncio.to_thread(store.is_direct, project):
            raise HTTPException(status_code=404, detail=f"{project} is not a direct project")
        try:
            return await asyncio.to_thread(store.assembled, project, version)
        except SbomUploadError as exc:
            raise _translate(exc) from exc

    return router
