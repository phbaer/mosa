import asyncio
import hashlib
import json
import logging
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import (
    APIRouter,
    Depends,
    File,
    Header,
    HTTPException,
    Query,
    Response,
    UploadFile,
)
from pydantic import BaseModel, Field, field_validator

from . import (
    assessment_emails,
    auth,
    managed_feed_findings,
    user_access,
    workspace_cleanup,
)
from .access_token_services import access_token_store
from .backup_routes import backup_router
from .behaviour_settings import BehaviourSetting, ticket_required_states
from .logic import is_automation_user
from .project_names import canonical_project_name
from .rescore_rule_services import rescore_editor_catalog
from .settings_files import UnreadableSettingsError, require_readable
from .settings_files import write_settings_file as default_write_settings_file
from .system_routes import system_router
from .team_config import (
    is_team_format,
    selector_mapping,
    team_config_errors,
    team_config_from_document,
)

MAX_SETTINGS_BYTES = 8 * 1024**2


async def _read_settings_upload(file: UploadFile) -> bytes:
    content = await file.read(MAX_SETTINGS_BYTES + 1)
    if len(content) > MAX_SETTINGS_BYTES:
        raise HTTPException(status_code=413, detail="Settings upload exceeds 8 MiB")
    return content


@dataclass(frozen=True)
class SettingsRouteDeps:
    is_sysadmin: Callable[[str], bool]
    load_team_mapping: Callable[[], dict[str, Any]]
    load_team_groups: Callable[[], dict[str, Any]]
    load_user_roles: Callable[[], dict[str, Any] | None]
    load_rescore_rules: Callable[[], dict[str, Any] | None]
    get_team_mapping_path: Callable[[], str]
    get_team_groups_path: Callable[[], str]
    get_user_roles_path: Callable[[], str]
    get_rescore_rules_path: Callable[[], str]
    managed_matches_changed: Callable[[], None] = lambda: None
    connected_users: Callable[[], list[str]] = list
    # Validates the document of a settings file, then writes it atomically
    # (``mosa.settings_files.write_settings_file``).
    write_settings_file: Callable[..., str] = default_write_settings_file
    # ``TeamMappingReportService.current`` (mosa.team_mapping_report).
    mapping_report: Callable[..., Awaitable[dict[str, Any]]] | None = None
    # The mapping file as stored (either format); defaults to
    # ``load_team_mapping``, which is the same for the older format.
    load_team_mapping_document: Callable[[], dict[str, Any]] | None = None
    # ``TeamMappingReportService.tree`` and ``.preview``.
    mapping_tree: Callable[..., Awaitable[dict[str, Any]]] | None = None
    mapping_preview: Callable[..., Awaitable[dict[str, Any]]] | None = None


def _require_sysadmin(deps: SettingsRouteDeps, user: str, detail: str) -> None:
    if not deps.is_sysadmin(user):
        raise HTTPException(status_code=403, detail=detail)


def _require_readable(name: str, path: str) -> None:
    """Report a settings file that cannot be read instead of showing it, or
    editing it, as if it were empty."""
    try:
        require_readable(name, path)
    except UnreadableSettingsError as exc:
        raise HTTPException(409, str(exc)) from exc


def _ensure_parent_dir(path: str) -> None:
    dir_path = os.path.dirname(path)
    if dir_path:
        os.makedirs(dir_path, exist_ok=True)


async def _write(
    deps: SettingsRouteDeps,
    name: str,
    target_path: str,
    success_message: str,
    *,
    payload: Any = None,
    content: bytes | None = None,
    context: dict[str, Any] | None = None,
    replace_unreadable: bool = False,
) -> dict[str, str]:
    """Validate and write a settings file; errors are reported, not raised.
    ``replace_unreadable`` is for uploads, which bring the whole file."""
    _ensure_parent_dir(target_path)
    kwargs: dict[str, Any] = {"path": target_path, "context": context}
    if replace_unreadable:
        kwargs["replace_unreadable"] = True
    if content is not None:
        kwargs["content"] = content
    else:
        kwargs["payload"] = payload
    try:
        await asyncio.to_thread(deps.write_settings_file, name, **kwargs)
    except Exception as exc:
        return {"status": "error", "message": str(exc)}
    return {"status": "success", "message": success_message}


def _team_mapping_payload(payload: Any) -> tuple[Any, list[str]]:
    """What a save writes: the team format. A document in the older
    selector format is converted; one organised by team is checked as sent,
    then written normalised."""
    if not isinstance(payload, dict):
        return payload, ["Team mapping must be a JSON object"]
    if is_team_format(payload):
        errors = team_config_errors(payload)
        if errors:
            return payload, errors
    return team_config_from_document(payload).document(), []


def _register_mapping_routes(
    router: APIRouter,
    deps: SettingsRouteDeps,
    forbidden_response: dict[int | str, dict[str, Any]],
    current_user_dependency: Callable[..., Any],
) -> None:
    CurrentUser = Annotated[str, Depends(current_user_dependency)]
    edit_lock = asyncio.Lock()

    def load_document() -> Any:
        return (deps.load_team_mapping_document or deps.load_team_mapping)()

    @router.get("/settings/mapping", responses=forbidden_response)
    async def get_team_mapping(user: CurrentUser):
        # Component ownership is part of the analyst review context.  Keep the
        # mutating endpoints below administrator-only, but let every authenticated
        # user resolve team-owned components consistently with the backend
        # filters.
        _ = user
        return deps.load_team_mapping()

    @router.get("/settings/mapping/report", responses=forbidden_response)
    async def get_team_mapping_report(
        user: CurrentUser,
        refresh: Annotated[bool, Query()] = False,
    ):
        """Findings that fall to ``*`` by project root and top-level
        component, findings owned per entry, and the component inventory.
        Built in the background: ``status`` is ``building`` (with the last
        report, ``stale`` when its inputs changed), ``ready`` or ``failed``.
        Everyone reads it; ``refresh`` (build again) is administrator-only."""
        if deps.mapping_report is None:
            raise HTTPException(status_code=503, detail="The mapping report is not available")
        if refresh:
            _require_sysadmin(deps, user, "Only system administrators can rebuild the mapping report")
        return await deps.mapping_report(refresh=refresh)

    @router.get("/settings/mapping/tree", responses=forbidden_response)
    async def get_team_mapping_tree(
        user: CurrentUser,
        project_uuid: Annotated[str, Query(min_length=1, max_length=200)],
        ref: Annotated[str | None, Query(max_length=2000)] = None,
    ):
        """One level of a version's BOM tree: the root, or the children of
        ``ref``, each with its owner (team and why) and finding counts."""
        _ = user
        if deps.mapping_tree is None:
            raise HTTPException(status_code=503, detail="The mapping tree is not available")
        try:
            return await deps.mapping_tree(project_uuid, ref)
        except LookupError as exc:
            raise HTTPException(
                status_code=404, detail="No active version or component with this id"
            ) from exc

    @router.post("/settings/mapping/tree", responses=forbidden_response)
    async def draft_team_mapping_tree(
        body: dict[str, Any],
        *,
        user: CurrentUser,
    ):
        """One level of a version's BOM tree as ``mapping`` (either format,
        not saved yet) would own it; a node whose owner differs under the
        saved mapping carries that as ``saved_owner``. Administrator-only, like
        the preview."""
        _require_sysadmin(deps, user, "Only system administrators can preview team mapping changes")
        if deps.mapping_tree is None:
            raise HTTPException(status_code=503, detail="The mapping tree is not available")
        mapping = body.get("mapping")
        project_uuid = body.get("project_uuid")
        ref = body.get("ref")
        if not isinstance(mapping, dict):
            raise HTTPException(status_code=422, detail="mapping must be an object")
        if not isinstance(project_uuid, str) or not 0 < len(project_uuid) <= 200:
            raise HTTPException(status_code=422, detail="project_uuid must be a version id")
        if ref is not None and (not isinstance(ref, str) or len(ref) > 2000):
            raise HTTPException(status_code=422, detail="ref must be a component reference")
        try:
            return await deps.mapping_tree(project_uuid, ref, selector_mapping(mapping))
        except LookupError as exc:
            raise HTTPException(
                status_code=404, detail="No active version or component with this id"
            ) from exc

    @router.post("/settings/mapping/preview", responses=forbidden_response)
    async def preview_team_mapping(
        body: dict[str, Any],
        *,
        user: CurrentUser,
    ):
        """Findings that would change owner if ``mapping`` (either format)
        replaced the saved one; ``projects`` limits it to these projects.
        Administrator-only, like saving."""
        _require_sysadmin(deps, user, "Only system administrators can preview team mapping changes")
        if deps.mapping_preview is None:
            raise HTTPException(status_code=503, detail="The mapping preview is not available")
        mapping = body.get("mapping")
        projects = body.get("projects")
        if not isinstance(mapping, dict):
            raise HTTPException(status_code=422, detail="mapping must be an object")
        if projects is not None and (
            not isinstance(projects, list) or not all(isinstance(item, str) for item in projects)
        ):
            raise HTTPException(status_code=422, detail="projects must be a list of names")
        if projects:
            projects = [canonical_project_name(name) for name in projects]
        return await deps.mapping_preview(selector_mapping(mapping), projects or None)

    @router.post("/settings/mapping", responses=forbidden_response)
    async def upload_team_mapping(
        file: Annotated[UploadFile, File(...)],
        *,
        user: CurrentUser,
    ):
        _require_sysadmin(deps, user, "Only system administrators can modify team mapping")
        target_path = deps.get_team_mapping_path()
        content = await _read_settings_upload(file)
        try:
            parsed = json.loads(content)
        except ValueError:
            return {"status": "error", "message": "Invalid JSON"}
        except Exception as exc:
            return {"status": "error", "message": str(exc)}
        payload, errors = _team_mapping_payload(parsed)
        if errors:
            return {"status": "error", "message": "; ".join(errors)}
        return await _write(
            deps,
            "team_mapping",
            target_path,
            f"Team mapping updated at {target_path}",
            payload=payload,
            replace_unreadable=True,
        )

    @router.put("/settings/mapping", responses=forbidden_response)
    async def update_team_mapping(
        mapping: dict[str, Any],
        if_match: Annotated[str | None, Header()] = None,
        *,
        user: CurrentUser,
    ):
        _require_sysadmin(deps, user, "Only system administrators can modify team mapping")
        target_path = deps.get_team_mapping_path()
        payload, errors = _team_mapping_payload(mapping)
        if errors:
            return {"status": "error", "message": "; ".join(errors)}
        async with edit_lock:
            _require_readable("team_mapping", target_path)
            _require_revision(if_match, load_document(), "The team mapping")
            return await _write(
                deps,
                "team_mapping",
                target_path,
                f"Team mapping updated at {target_path}",
                payload=payload,
            )

    @router.get("/settings/mapping/teams", responses=forbidden_response)
    async def get_team_mapping_teams(user: CurrentUser, response: Response):
        """The mapping organised by team, for the editor. ``format`` says
        how the file is stored; a file in the older selector format is
        converted here (``warnings`` name what the conversion dropped) and
        written by team on the next save."""
        _ = user
        _require_readable("team_mapping", deps.get_team_mapping_path())
        document = load_document()
        response.headers["ETag"] = _revision(document)
        config = team_config_from_document(document)
        return {
            "format": config.source_format,
            "teams": config.document(),
            "warnings": config.warnings,
        }


def _revision(document: Any) -> str:
    """The ``ETag`` of a settings document: the same for the same content."""
    data = json.dumps(document, sort_keys=True).encode()
    return '"' + hashlib.sha256(data).hexdigest() + '"'


def _outdated(if_match: str | None, document: Any) -> bool:
    # A proxy that compresses the answer marks its ETag as weak (``W/``).
    return if_match is not None and if_match.removeprefix("W/") != _revision(document)


def _require_revision(if_match: str | None, document: Any, name: str) -> None:
    """Refuse a save that is based on an older document. Without ``If-Match``
    (an API client that replaces the document) nothing is checked."""
    if _outdated(if_match, document):
        raise HTTPException(412, f"{name} changed. Reload before saving.")


def _register_team_group_routes(
    router: APIRouter,
    deps: SettingsRouteDeps,
    forbidden_response: dict[int | str, dict[str, Any]],
    current_user_dependency: Callable[..., Any],
) -> None:
    CurrentUser = Annotated[str, Depends(current_user_dependency)]
    edit_lock = asyncio.Lock()

    @router.get("/settings/team-groups", responses=forbidden_response)
    async def get_team_groups(user: CurrentUser, response: Response):
        _require_sysadmin(deps, user, "Only system administrators can view team groups")
        _require_readable("team_groups", deps.get_team_groups_path())
        groups = deps.load_team_groups()
        response.headers["ETag"] = _revision(groups)
        return groups

    @router.put("/settings/team-groups", responses=forbidden_response)
    async def update_team_groups(
        groups: dict[str, Any],
        if_match: Annotated[str | None, Header()] = None,
        *,
        user: CurrentUser,
    ):
        _require_sysadmin(deps, user, "Only system administrators can modify team groups")
        target_path = deps.get_team_groups_path()
        async with edit_lock:
            _require_readable("team_groups", target_path)
            _require_revision(if_match, deps.load_team_groups(), "The team groups")
            return await _write(
                deps,
                "team_groups",
                target_path,
                f"Team groups updated at {target_path}",
                payload=groups,
                # The team document: it also names teams without selectors.
                context={
                    "team_mapping": (deps.load_team_mapping_document or deps.load_team_mapping)()
                },
            )


logger = logging.getLogger(__name__)


class _AccessSubject(BaseModel, extra="forbid"):
    username: str = Field(min_length=1, max_length=256)

    @field_validator("username", mode="before")
    @classmethod
    def _strip(cls, value):
        return value.strip() if isinstance(value, str) else value


class _AccessGrant(_AccessSubject):
    role: str = Field(default="ANALYST", pattern="^(ANALYST|REVIEWER)$")


class _GroupSubject(BaseModel, extra="forbid"):
    group: str = Field(min_length=1, max_length=user_access.MAX_GROUP_LENGTH)

    @field_validator("group", mode="before")
    @classmethod
    def _strip(cls, value):
        return value.strip() if isinstance(value, str) else value


class _GroupGrant(_GroupSubject):
    role: str = Field(pattern="^(ANALYST|REVIEWER)$")


class _AccessBlock(_AccessSubject):
    reason: str = Field(min_length=1, max_length=user_access.MAX_REASON_LENGTH)

    @field_validator("reason", mode="before")
    @classmethod
    def _strip_reason(cls, value):
        return " ".join(value.split()) if isinstance(value, str) else value


def _register_role_routes(
    router: APIRouter,
    deps: SettingsRouteDeps,
    forbidden_response: dict[int | str, dict[str, Any]],
    current_user_dependency: Callable[..., Any],
) -> None:
    CurrentUser = Annotated[str, Depends(current_user_dependency)]

    edit_lock = asyncio.Lock()

    @router.get("/settings/assessment-emails")
    def email_settings(response: Response, user: Annotated[str, Depends(auth.get_session_user)]):
        _require_sysadmin(deps, user, "Only system administrators can view email settings")
        values = assessment_emails.settings()
        response.headers["ETag"] = _revision(values)
        return values

    @router.put("/settings/assessment-emails")
    async def save_email_settings(
        payload: dict, response: Response, user: Annotated[str, Depends(auth.get_session_user)],
        if_match: Annotated[str | None, Header()] = None,
    ):
        _require_sysadmin(deps, user, "Only system administrators can modify email settings")
        errors = assessment_emails.settings_errors(payload)
        if errors:
            raise HTTPException(422, errors[0])
        async with edit_lock:
            current = await asyncio.to_thread(assessment_emails.settings)
            if _outdated(if_match, current):
                raise HTTPException(412, "Email settings changed. Reload before saving.")
            payload.setdefault("export_agent_label", current["export_agent_label"])
            await asyncio.to_thread(deps.write_settings_file, "assessment_emails", payload=payload)
        response.headers["ETag"] = _revision(payload)
        return payload

    def register_behaviour_setting(setting: BehaviourSetting):
        path = "/settings/" + setting.name.replace("_", "-")

        @router.get(path, name=setting.name)
        def read_setting(response: Response, user: Annotated[str, Depends(auth.get_session_user)]):
            _require_sysadmin(deps, user, "Only system administrators can view this setting")
            values = setting.settings()
            response.headers["ETag"] = _revision(values)
            return values

        @router.put(path, name="save_" + setting.name)
        async def save_setting(
            payload: dict, response: Response, user: Annotated[str, Depends(auth.get_session_user)],
            if_match: Annotated[str | None, Header()] = None,
        ):
            _require_sysadmin(deps, user, "Only system administrators can modify this setting")
            errors = setting.settings_errors(payload)
            if errors:
                raise HTTPException(422, errors[0])
            async with edit_lock:
                current = await asyncio.to_thread(setting.settings)
                if _outdated(if_match, current):
                    raise HTTPException(412, "Setting changed. Reload before saving.")
                await asyncio.to_thread(deps.write_settings_file, setting.name, payload=payload)
            response.headers["ETag"] = _revision(payload)
            return payload

    register_behaviour_setting(ticket_required_states)
    @router.get("/settings/managed-feed-findings")
    def managed_feed_findings_settings(response: Response, user: Annotated[str, Depends(auth.get_session_user)]):
        _require_sysadmin(deps, user, "Only system administrators can view this setting")
        values = managed_feed_findings.settings()
        response.headers["ETag"] = _revision(values)
        return values

    @router.put("/settings/managed-feed-findings")
    async def save_managed_feed_findings_settings(
        payload: dict, response: Response, user: Annotated[str, Depends(auth.get_session_user)],
        if_match: Annotated[str | None, Header()] = None,
    ):
        _require_sysadmin(deps, user, "Only system administrators can modify this setting")
        errors = managed_feed_findings.settings_errors(payload)
        if errors:
            raise HTTPException(422, errors[0])
        async with edit_lock:
            current = await asyncio.to_thread(managed_feed_findings.settings)
            if _outdated(if_match, current):
                raise HTTPException(412, "Setting changed. Reload before saving.")
            await asyncio.to_thread(deps.write_settings_file, "managed_feed_findings", payload=payload)
        deps.managed_matches_changed()
        response.headers["ETag"] = _revision(payload)
        return payload

    @router.get("/settings/roles", responses=forbidden_response)
    async def get_roles(user: CurrentUser, response: Response):
        _require_sysadmin(deps, user, "Only system administrators can view roles")
        _require_readable("user_roles", deps.get_user_roles_path())
        directory = deps.load_user_roles()
        response.headers["ETag"] = _revision(directory)
        return directory

    async def write_directory(user: str, *, payload: Any = None, content: bytes | None = None) -> dict[str, str]:
        """Write the directory, record what changed and end the sessions of
        users who lost access (ADR 0042). Call under ``edit_lock``."""
        before = deps.load_user_roles()
        after = payload
        if content is not None:
            try:
                after = json.loads(content)
            except ValueError:
                after = None  # _write reports the invalid JSON
        if user_access.removes_own_access(user, before, after):
            raise HTTPException(422, "You cannot remove your own access; ask another system administrator")
        target_path = deps.get_user_roles_path()
        result = await _write(deps, "user_roles", target_path, f"User roles updated at {target_path}",
                              payload=payload, content=content, replace_unreadable=content is not None)
        if result["status"] != "success":
            return result
        changes, revoke = user_access.directory_changes(before, after)
        if changes:
            try:
                await asyncio.to_thread(access_token_store.record_access_changes, user, changes, revoke=revoke)
            except Exception:
                # The directory is written and access is checked per request,
                # so the removed users are already refused.
                logger.exception("Could not record user directory changes by %s", user)
        return result

    @router.post("/settings/roles", responses=forbidden_response)
    async def upload_roles(
        file: Annotated[UploadFile, File(...)],
        *,
        user: CurrentUser,
    ):
        _require_sysadmin(deps, user, "Only system administrators can modify roles")
        content = await _read_settings_upload(file)
        async with edit_lock:
            _require_sysadmin(deps, user, "Only system administrators can modify roles")
            return await write_directory(user, content=content)

    @router.put("/settings/roles", responses=forbidden_response)
    async def update_roles(
        roles: dict[str, Any],
        if_match: Annotated[str | None, Header()] = None,
        *,
        user: CurrentUser,
    ):
        async with edit_lock:
            _require_sysadmin(deps, user, "Only system administrators can modify roles")
            _require_readable("user_roles", deps.get_user_roles_path())
            if _outdated(if_match, deps.load_user_roles()):
                raise HTTPException(412, "User assignments changed. Reload before saving.")
            return await write_directory(user, payload=roles)

    SessionUser = Annotated[str, Depends(auth.get_session_user)]

    def access_overview() -> dict[str, Any]:
        roles = deps.load_user_roles()
        return {
            "mode": user_access.access_mode(),
            "pending": user_access.pending_users(access_token_store, roles),
            "blocked": access_token_store.blocks(),
            "bootstrap_sysadmin": user_access.bootstrap_sysadmin(),
            "groups": user_access.group_overview(access_token_store),
        }

    @router.get("/settings/access", responses=forbidden_response)
    async def get_access(user: SessionUser):
        _require_sysadmin(deps, user, "Only system administrators can view access")
        return await asyncio.to_thread(access_overview)

    @router.post("/settings/access/grant", responses=forbidden_response)
    async def grant_access(body: _AccessGrant, user: SessionUser):
        async with edit_lock:
            _require_sysadmin(deps, user, "Only system administrators can grant access")
            _require_readable("user_roles", deps.get_user_roles_path())
            directory = deps.load_user_roles() or {}
            if user_access.is_granted(body.username, directory):
                raise HTTPException(409, f"{body.username} already has access")
            result = await write_directory(user, payload={**directory, body.username: {"role": body.role}})
            if result["status"] != "success":
                raise HTTPException(422, result["message"])
        return await asyncio.to_thread(access_overview)

    @router.post("/settings/access/groups/grant", responses=forbidden_response)
    async def grant_group(body: _GroupGrant, user: SessionUser):
        """Grant a group a role, or change its role. A group never grants
        the sysadmin capability (ADR 0042 decision 3)."""
        async with edit_lock:
            _require_sysadmin(deps, user, "Only system administrators can grant groups access")
            before = await asyncio.to_thread(
                user_access.change_group_grant, access_token_store, body.group, body.role, by=user,
            )
        if before != body.role:
            logger.info("%s granted the group %s the role %s", user, body.group, body.role)
        return await asyncio.to_thread(access_overview)

    @router.post("/settings/access/groups/remove", responses=forbidden_response)
    async def remove_group(body: _GroupSubject, user: SessionUser):
        async with edit_lock:
            _require_sysadmin(deps, user, "Only system administrators can remove group access")
            before = await asyncio.to_thread(
                user_access.change_group_grant, access_token_store, body.group, None, by=user,
                roles_map=deps.load_user_roles(),
            )
            if before is None:
                raise HTTPException(404, f"The group {body.group} has no access")
        logger.info("%s removed the access of the group %s", user, body.group)
        return await asyncio.to_thread(access_overview)

    @router.post("/settings/access/dismiss", responses=forbidden_response)
    async def dismiss_pending(body: _AccessSubject, user: SessionUser):
        _require_sysadmin(deps, user, "Only system administrators can dismiss pending users")
        await asyncio.to_thread(access_token_store.dismiss_pending, body.username)
        return await asyncio.to_thread(access_overview)

    @router.post("/settings/access/block", responses=forbidden_response)
    async def block_user(body: _AccessBlock, user: SessionUser):
        _require_sysadmin(deps, user, "Only system administrators can block users")
        if body.username == user:
            raise HTTPException(422, "You cannot block your own account")
        if body.username == user_access.bootstrap_sysadmin():
            raise HTTPException(422, "The bootstrap sysadmin (MOSA_BOOTSTRAP_SYSADMIN) cannot be blocked")
        if not await asyncio.to_thread(access_token_store.block, body.username, by=user, reason=body.reason):
            raise HTTPException(409, f"{body.username} is already blocked")
        logger.info("%s blocked %s", user, body.username)
        return await asyncio.to_thread(access_overview)

    @router.post("/settings/access/unblock", responses=forbidden_response)
    async def unblock_user(body: _AccessSubject, user: SessionUser):
        _require_sysadmin(deps, user, "Only system administrators can unblock users")
        if not await asyncio.to_thread(access_token_store.unblock, body.username, by=user):
            raise HTTPException(404, f"{body.username} is not blocked")
        logger.info("%s unblocked %s", user, body.username)
        return await asyncio.to_thread(access_overview)

    @router.get("/settings/access/audit", responses=forbidden_response)
    async def access_audit(
        user: SessionUser,
        subject: Annotated[str | None, Query(max_length=256)] = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ):
        _require_sysadmin(deps, user, "Only system administrators can view the access record")
        return {"entries": await asyncio.to_thread(access_token_store.list_access_audit, subject=subject, limit=limit)}

    @router.get("/settings/sso-users", responses=forbidden_response)
    async def get_sso_users(user: Annotated[str, Depends(auth.get_session_user)]):
        _require_sysadmin(deps, user, "Only system administrators can view sign-in identities")
        users = await asyncio.to_thread(access_token_store.signed_in_users)
        return {"users": users, "connected_users": deps.connected_users(), "bootstrap_sysadmin": os.getenv("MOSA_BOOTSTRAP_SYSADMIN") or None}

    @router.get("/known-users")
    async def get_known_users(user: CurrentUser):
        roles = deps.load_user_roles()
        if roles is None:
            return []
        # People only: an automation user is not someone to name in an assessment.
        return sorted(name for name in roles if not is_automation_user(name, roles))


def _register_rescore_rule_routes(
    router: APIRouter,
    deps: SettingsRouteDeps,
    forbidden_response: dict[int | str, dict[str, Any]],
    current_user_dependency: Callable[..., Any],
) -> None:
    CurrentUser = Annotated[str, Depends(current_user_dependency)]

    edit_lock = asyncio.Lock()

    def load_rules() -> dict[str, Any]:
        rules = deps.load_rescore_rules()
        return {"transitions": []} if rules is None else rules

    @router.get("/settings/rescore-rules/catalog")
    async def get_rescore_editor_catalog(user: CurrentUser):
        return rescore_editor_catalog()

    @router.get("/settings/rescore-rules")
    async def get_rescore_rules(user: CurrentUser, response: Response):
        _require_readable("rescore_rules", deps.get_rescore_rules_path())
        rules = load_rules()
        response.headers["ETag"] = _revision(rules)
        return rules

    @router.post("/settings/rescore-rules", responses=forbidden_response)
    async def upload_rescore_rules(
        file: Annotated[UploadFile, File(...)],
        *,
        user: CurrentUser,
    ):
        _require_sysadmin(deps, user, "Only system administrators can modify rescore rules")
        target_path = deps.get_rescore_rules_path()
        content = await _read_settings_upload(file)
        return await _write(
            deps,
            "rescore_rules",
            target_path,
            f"Rescore rules updated at {target_path}",
            content=content,
            replace_unreadable=True,
        )

    @router.put("/settings/rescore-rules", responses=forbidden_response)
    async def update_rescore_rules(
        rules: dict[str, Any],
        if_match: Annotated[str | None, Header()] = None,
        *,
        user: CurrentUser,
    ):
        _require_sysadmin(deps, user, "Only system administrators can modify rescore rules")
        target_path = deps.get_rescore_rules_path()
        async with edit_lock:
            _require_readable("rescore_rules", target_path)
            _require_revision(if_match, load_rules(), "The rescore rules")
            return await _write(
                deps,
                "rescore_rules",
                target_path,
                f"Rescore rules updated at {target_path}",
                payload=rules,
            )


def create_settings_router(
    deps: SettingsRouteDeps,
    *,
    forbidden_response: dict[int | str, dict[str, Any]],
    current_user_dependency: Callable[..., Any],
) -> APIRouter:
    router = APIRouter()
    router.include_router(backup_router(deps.is_sysadmin))
    router.include_router(system_router(deps.is_sysadmin))

    _register_mapping_routes(router, deps, forbidden_response, current_user_dependency)
    _register_team_group_routes(
        router,
        deps,
        forbidden_response,
        current_user_dependency,
    )
    _register_role_routes(router, deps, forbidden_response, current_user_dependency)
    _register_rescore_rule_routes(
        router,
        deps,
        forbidden_response,
        current_user_dependency,
    )

    SessionUser = Annotated[str, Depends(auth.get_session_user)]

    @router.get("/settings/workspace-cleanup")
    async def workspace_files(user: SessionUser):
        _require_sysadmin(deps, user, "Workspace cleanup requires a system administrator")
        try:
            return {"files": await asyncio.to_thread(workspace_cleanup.list_artifacts)}
        except OSError as exc:
            raise HTTPException(503, "Unable to inspect the workspace data directory") from exc

    @router.delete("/settings/workspace-cleanup/{artifact_id}", status_code=204)
    async def remove_workspace_file(artifact_id: str, revision: str, user: SessionUser):
        _require_sysadmin(deps, user, "Workspace cleanup requires a system administrator")
        try:
            await asyncio.to_thread(workspace_cleanup.remove_artifact, artifact_id, revision)
        except KeyError as exc:
            raise HTTPException(404, "Unknown workspace artifact") from exc
        except workspace_cleanup.CleanupConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        except OSError as exc:
            raise HTTPException(503, "Unable to remove the workspace file. Check filesystem permissions.") from exc
        logging.getLogger(__name__).info("System administrator %s removed workspace artifact %s", user, artifact_id)
        return Response(status_code=204)

    return router
