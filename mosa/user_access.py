"""Who may use mosa (ADR 0042).

Signing in proves who someone is; it no longer grants access. A user may
use mosa when the user directory (``user_roles.json``) has an entry for
them, when a group they had at their last sign-in is granted a role (step 2,
only while ``MOSA_OIDC_GROUPS_CLAIM`` names the claim), or when they are the
bootstrap sysadmin. A block overrides every grant. ``MOSA_ACCESS_MODE=open``
restores the earlier rule that everyone the identity provider admits is an
analyst.

Access is computed on every request from the current directory and the
blocks, so a change takes effect at once. Changes that take access away
also end the user's sessions.
"""

import json
import logging
import os
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from . import logic
from .access_token_services import GROUP_ROLE_ORDER, AccessTokenStore

logger = logging.getLogger(__name__)

ACCESS_MODE_ENV = "MOSA_ACCESS_MODE"
ASSIGNED = "assigned"
OPEN = "open"
ACCESS_MODES = (ASSIGNED, OPEN)

GRANTED = "granted"
PENDING = "pending"
BLOCKED = "blocked"

# Audit actions besides the directory changes.
UPGRADE_ACTION = "upgrade_grant"
MODE_ACTION = "access_mode"
ENVIRONMENT_ACTOR = "environment"

MAX_REASON_LENGTH = 500

GROUPS_CLAIM_ENV = "MOSA_OIDC_GROUPS_CLAIM"
# Bounds for what one sign-in stores; a longer group name is left out.
MAX_GROUPS = 1000
MAX_GROUP_LENGTH = 256

# Looks the group role up in the identity store.
_LOOKUP: Any = object()


def access_mode() -> str:
    """The configured access mode. Raises ValueError for an unknown value."""
    value = (os.getenv(ACCESS_MODE_ENV) or ASSIGNED).strip().lower()
    if value not in ACCESS_MODES:
        raise ValueError(f"{ACCESS_MODE_ENV} must be one of {', '.join(ACCESS_MODES)}, not {value!r}")
    return value


def bootstrap_sysadmin() -> str | None:
    return os.getenv("MOSA_BOOTSTRAP_SYSADMIN") or None


def groups_claim() -> str | None:
    """The claim that lists a user's groups, or None when groups grant nothing."""
    return (os.getenv(GROUPS_CLAIM_ENV) or "").strip() or None


def groups_from_claims(claims: Mapping[str, Any], claim: str) -> list[str] | None:
    """The groups ``claim`` lists, or None when the claims do not carry it.

    A group is matched as the provider sends it: a name, an ID or a path.
    A single string is one group."""
    if claim not in claims:
        return None
    value = claims[claim]
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        logger.warning("The %s claim is not a list of groups; the user has no groups", claim)
        return []
    groups = sorted({item.strip() for item in value
                     if isinstance(item, str) and item.strip() and len(item.strip()) <= MAX_GROUP_LENGTH})
    if len(groups) > MAX_GROUPS:
        logger.warning("The %s claim lists %s groups; mosa keeps the first %s", claim, len(groups), MAX_GROUPS)
        groups = groups[:MAX_GROUPS]
    return groups


def role_from_groups(username: str, store: AccessTokenStore | None = None) -> str | None:
    """The highest role a granted group gives the user, or None. Groups grant
    nothing while no groups claim is configured."""
    if not groups_claim():
        return None
    if store is None:
        from .access_token_services import access_token_store as store
    return store.group_role(username)


def higher_role(*roles: str | None) -> str | None:
    known = [GROUP_ROLE_ORDER.index(role) for role in roles if role in GROUP_ROLE_ORDER]
    return GROUP_ROLE_ORDER[max(known)] if known else None


def is_granted(username: str, roles_map: Mapping[str, Any] | None) -> bool:
    """Whether the user directory has an entry for ``username``."""
    return isinstance(roles_map, Mapping) and isinstance(roles_map.get(username), (str, dict))


def access_state(username: str, *, blocked: bool, roles_map: Mapping[str, Any] | None = None,
                 mode: str | None = None, group_role: str | None = _LOOKUP) -> str:
    """``granted``, ``pending`` or ``blocked``. ``group_role`` is the role the
    user's groups give; left out, it is looked up."""
    if username == bootstrap_sysadmin():
        # The operator's way back in: never blocked, never pending.
        return GRANTED
    if blocked:
        return BLOCKED
    if roles_map is None:
        roles_map = logic.load_user_roles()
    if is_granted(username, roles_map):
        return GRANTED
    if (mode or access_mode()) == OPEN:
        return GRANTED
    if group_role is _LOOKUP:
        group_role = role_from_groups(username)
    return GRANTED if group_role else PENDING


def has_access(store: AccessTokenStore, username: str) -> bool:
    """Whether ``username`` may use mosa now; for access tokens."""
    return access_state(username, blocked=store.is_blocked(username),
                        group_role=role_from_groups(username, store)) == GRANTED


def _summary(entry: Any) -> dict[str, Any]:
    if isinstance(entry, str):
        entry = {"role": entry}
    entry = entry if isinstance(entry, dict) else {}
    summary: dict[str, Any] = {
        "role": "REVIEWER" if str(entry.get("role")).upper() == "REVIEWER" else "ANALYST",
        "sysadmin": entry.get("sysadmin") is True,
        "teams": sorted(team for team in entry.get("teams") or [] if isinstance(team, str)),
    }
    if entry.get("automation") is True:
        summary["automation"] = True
    return summary


def directory_changes(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None,
                      *, mode: str | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """The audit entries for a directory write, and the users whose sessions
    end because the write took their access away. A removed user whom a
    group still admits keeps their sessions."""
    before = before if isinstance(before, Mapping) else {}
    after = after if isinstance(after, Mapping) else {}
    mode = mode or access_mode()
    changes: list[dict[str, Any]] = []
    revoke: list[str] = []
    for name in sorted(set(before) | set(after)):
        if not isinstance(name, str):
            continue
        had, has = is_granted(name, before), is_granted(name, after)
        if had and not has:
            changes.append({"action": "removed", "subject": name, "before": _summary(before[name])})
            lost = access_state(name, blocked=False, roles_map=after, mode=mode) != GRANTED
            if lost:
                revoke.append(name)
        elif has and not had:
            changes.append({"action": "granted", "subject": name, "after": _summary(after[name])})
        elif has and _summary(before[name]) != _summary(after[name]):
            changes.append({"action": "changed", "subject": name,
                            "before": _summary(before[name]), "after": _summary(after[name])})
    return changes, revoke


def removes_own_access(user: str, before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> bool:
    """Whether a directory write would end the access of the sysadmin making it."""
    if user == bootstrap_sysadmin():
        return False
    return is_granted(user, before) and not is_granted(user, after)


def _later(first: str, second: str) -> bool:
    try:
        return datetime.fromisoformat(first) > datetime.fromisoformat(second)
    except ValueError:
        return True


def pending_users(store: AccessTokenStore, roles_map: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """Signed-in users without access, newest sign-in first. A dismissed
    user returns after their next sign-in."""
    if roles_map is None:
        roles_map = logic.load_user_roles()
    mode = access_mode()
    blocks = store.blocks()
    dismissed = store.pending_dismissals()
    claim = groups_claim()
    by_group = store.group_roles() if claim else {}
    groups = store.user_groups() if claim else {}
    pending = []
    for identity in store.signed_in_users():
        name = identity["username"]
        role = by_group.get(name, {}).get("role")
        if access_state(name, blocked=name in blocks, roles_map=roles_map, mode=mode, group_role=role) != PENDING:
            continue
        if name in dismissed and not _later(identity["last_login_at"], dismissed[name]):
            continue
        if claim:
            # The groups help a sysadmin decide which one to grant.
            identity = {**identity, "groups": groups.get(name, [])}
        pending.append(identity)
    return sorted(pending, key=lambda identity: identity["last_login_at"], reverse=True)


def group_overview(store: AccessTokenStore) -> dict[str, Any]:
    """The group grants with their members, every group seen at sign-in, and
    the users the grants admit, which is nobody while no claim is configured."""
    claim = groups_claim()
    grants = store.group_grants()
    members: dict[str, list[str]] = {}
    for username, user_groups in store.user_groups().items():
        for group in user_groups:
            members.setdefault(group, []).append(username)
    return {
        "claim": claim,
        "grants": [{"group": group, **grant, "members": members.get(group, [])} for group, grant in grants.items()],
        "seen": [{"group": group, "members": len(names)} for group, names in sorted(members.items())],
        "by_user": store.group_roles() if claim else {},
    }


def change_group_grant(store: AccessTokenStore, group: str, role: str | None, *, by: str,
                       roles_map: Mapping[str, Any] | None = None) -> str | None:
    """Grant, change or remove a group's role (ADR 0042 decisions 3 and 6).

    Removing a grant ends the sessions of the members it alone admitted.
    Returns the role the group had before."""
    revoke: list[str] = []
    if role is None and groups_claim() and access_mode() != OPEN:
        if roles_map is None:
            roles_map = logic.load_user_roles()
        blocks = store.blocks()
        by_group = store.group_roles()
        for member in store.group_members(group):
            others = [name for name in by_group.get(member, {}).get("groups", []) if name != group]
            if member == bootstrap_sysadmin() or member in blocks or others or is_granted(member, roles_map):
                continue
            revoke.append(member)
    return store.set_group_grant(group, role, by=by, revoke=revoke)


def read_directory(path: str) -> dict[str, Any] | None:
    """The user directory at path ({} when missing), or None when it cannot be read as one."""
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as handle:
            directory = json.load(handle)
    except (OSError, ValueError):
        return None
    return directory if isinstance(directory, dict) else None


def grant_existing_users(store: AccessTokenStore) -> list[str] | None:
    """The one-time upgrade grant (ADR 0042 decision 9).

    Grants the analyst role to every identity that signed in before access
    had to be assigned and has no directory entry yet. The audit entry it
    writes is the marker: a restored dump of an older release carries no
    such entry, so its users are granted again after the restore. Returns the
    users granted, or None when the grant already ran or cannot run now.
    """
    from .settings_files import (
        SettingsValidationError,
        UnreadableSettingsError,
        write_settings_file,
    )

    if store.has_access_audit(UPGRADE_ACTION):
        return None
    path = logic.get_user_roles_path()
    directory = read_directory(path)
    if directory is None:
        logger.error(
            "Could not grant existing users access: %s is not a JSON object. "
            "Users without an entry stay pending until it is fixed and mosa restarts.", path,
        )
        return None
    missing = [identity["username"] for identity in store.signed_in_users()
               if identity["username"] not in directory]
    if missing:
        updated = {**directory, **{name: {"role": "ANALYST"} for name in missing}}
        try:
            write_settings_file("user_roles", payload=updated, path=path)
        except (OSError, SettingsValidationError, UnreadableSettingsError) as exc:
            logger.error("Could not grant existing users access: %s. They stay pending until mosa restarts.", exc)
            return None
    store.record_access_changes(ENVIRONMENT_ACTOR, [{"action": UPGRADE_ACTION, "subject": "", "granted": missing}])
    if missing:
        logger.info("Granted the analyst role to %s existing users (ADR 0042)", len(missing))
    return missing


def record_mode(store: AccessTokenStore) -> str:
    """Record the access mode when it differs from the last one recorded."""
    mode = access_mode()
    last = store.last_access_audit(MODE_ACTION)
    previous = last["detail"].get("mode") if last else None
    if previous != mode:
        store.record_access_changes(
            ENVIRONMENT_ACTOR, [{"action": MODE_ACTION, "subject": "", "mode": mode, "previous": previous}]
        )
    if mode == OPEN:
        logger.warning("%s=open: everyone the identity provider admits can read all data", ACCESS_MODE_ENV)
    return mode


def prepare(store: AccessTokenStore) -> None:
    """Run at startup, before requests are served."""
    record_mode(store)
    grant_existing_users(store)
