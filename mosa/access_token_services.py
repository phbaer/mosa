"""Personal access tokens for machine clients (REST bearer auth and MCP).

A token belongs to one user, carries scopes, expires, and can be revoked.
Only a SHA-256 digest is stored: the secret part is 256 bits of randomness,
so a fast digest is sufficient and keeps per-request verification cheap.
The plain token is returned exactly once, when it is created.

The store also holds each user's browser session version. A session cookie
carries the version it was issued with; ``revoke_sessions`` raises it, which
ends every session of that user (see mosa/session_services.py and
docs/adr/0004).
"""

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import uuid
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import batched
from pathlib import Path
from typing import Any

from .local_store import get_default_database_path
from .project_names import NAME_RULE, is_valid_name
from .sqlite_migration_services import run_sqlite_migrations

ACCESS_TOKEN_MIGRATION_NAMESPACE = "access_tokens"
TOKEN_PREFIX = "mosa_pat_"
SCOPE_READ = "read"
SCOPE_WRITE = "write"
VALID_SCOPES = (SCOPE_READ, SCOPE_WRITE)
# Upload-only grants. A project-only scope is retained for listing old tokens.
SCOPE_SBOM_UPLOAD_PREFIX = "sbom:upload:"
# '/' cannot occur in a legacy project name.
# A grant for one root key: one root at one version of the root.
_SBOM_ROOT_SCOPE_PREFIX = SCOPE_SBOM_UPLOAD_PREFIX + "root/"
# A grant for one root at every version of it (ADR 0034). It has its own prefix,
# so a stored grant for one root key never starts to cover more.
_SBOM_ANY_VERSION_SCOPE_PREFIX = SCOPE_SBOM_UPLOAD_PREFIX + "root-any-version/"
DEFAULT_EXPIRY_DAYS = 90
MAX_EXPIRY_DAYS = 365
MAX_NAME_LENGTH = 100
MAX_ACTIVE_TOKENS_PER_USER = 20
LAST_USED_WRITE_INTERVAL = timedelta(minutes=1)
AUDIT_DETAIL_LIMIT = 2000
ENABLED_VALUES = {"1", "true", "yes", "on", "enabled"}
# Roles a group from the identity provider can grant, lowest first (ADR 0042).
GROUP_ROLE_ORDER = ("ANALYST", "REVIEWER")
# The access record names a group as its subject with this prefix.
GROUP_SUBJECT_PREFIX = "group:"


class AccessTokenError(ValueError):
    """A token request violates a validation rule or limit."""


@dataclass(frozen=True)
class SbomGrant:
    """The upload of SBOMs with one root to one direct project."""

    project: str
    # The identity of the root when ``any_version``, else its exact root key.
    root: str
    any_version: bool

    def public(self) -> dict[str, str]:
        return {"project": self.project, "root" if self.any_version else "root_key": self.root}


@dataclass(frozen=True)
class AccessToken:
    token_id: str
    username: str
    name: str
    scopes: tuple[str, ...]
    created_at: str
    expires_at: str
    last_used_at: str | None
    revoked_at: str | None

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def sbom_grants(self) -> tuple[SbomGrant, ...]:
        return tuple(grant for scope in self.scopes if (grant := _sbom_grant(scope)) is not None)

    def sbom_roots(self, project_name: str) -> frozenset[str]:
        """The root keys (root and version) the token may upload to a project."""
        return frozenset(g.root for g in self.sbom_grants() if g.project == project_name and not g.any_version)

    def sbom_root_identities(self, project_name: str) -> frozenset[str]:
        """The roots the token may upload to a project at every version of the root."""
        return frozenset(g.root for g in self.sbom_grants() if g.project == project_name and g.any_version)

    def public(self) -> dict[str, Any]:
        grants = self.sbom_grants()
        return {
            "id": self.token_id,
            "name": self.name,
            "scopes": list(self.scopes),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "last_used_at": self.last_used_at,
            "revoked_at": self.revoked_at,
            **({"sbom_grants": [grant.public() for grant in grants]} if grants else {}),
        }


def access_tokens_enabled() -> bool:
    return (
        os.getenv("MOSA_ACCESS_TOKENS_ENABLED", "false").strip().lower()
        in ENABLED_VALUES
    )


def get_access_tokens_path() -> str:
    configured_path = os.getenv("MOSA_ACCESS_TOKENS_PATH", "").strip()
    if configured_path:
        return configured_path
    # Tokens and their audit log live in the one local database.
    return get_default_database_path()


def get_access_token_migrations_path() -> Path:
    return Path(__file__).resolve().parent / "migrations" / "access_tokens"


def looks_like_access_token(value: str) -> bool:
    return value.startswith(TOKEN_PREFIX)


def forwardable_bearer(authorization: str | None) -> str | None:
    """The bearer value of a request that may be passed on to Dependency-Track.

    A mosa access token authenticates the caller to mosa only and is never
    forwarded, however the header is spaced.
    """
    scheme, _, value = str(authorization or "").partition(" ")
    value = value.strip()
    if scheme != "Bearer" or not value or looks_like_access_token(value):
        return None
    return value


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def sbom_upload_scope(project: str, root: str, *, any_version: bool = False) -> str:
    """The scope for one root of a project: ``root`` is the identity of the
    root (``sbom_assembly.root_identity``) with ``any_version``, else its exact
    root key."""
    if not is_valid_name(project) or not root or len(root) > 200 or any(ord(char) < 32 for char in root):
        raise AccessTokenError("An SBOM upload scope needs a valid project and an SBOM root")
    prefix = _SBOM_ANY_VERSION_SCOPE_PREFIX if any_version else _SBOM_ROOT_SCOPE_PREFIX
    return prefix + json.dumps([project, root], ensure_ascii=False, separators=(",", ":"))


def _sbom_grant(scope: str) -> SbomGrant | None:
    any_version = scope.startswith(_SBOM_ANY_VERSION_SCOPE_PREFIX)
    prefix = _SBOM_ANY_VERSION_SCOPE_PREFIX if any_version else _SBOM_ROOT_SCOPE_PREFIX
    if not scope.startswith(prefix):
        return None
    try:
        value = json.loads(scope[len(prefix):])
    except ValueError:
        return None
    if isinstance(value, list) and len(value) == 2 and all(isinstance(item, str) for item in value):
        return SbomGrant(value[0], value[1], any_version)
    return None


def _normalize_scopes(scopes: Any) -> tuple[str, ...]:
    if not isinstance(scopes, (list, tuple, set, frozenset)) or not scopes:
        raise AccessTokenError("At least one scope is required")
    requested: set[str] = set()
    for scope in scopes:
        text = str(scope).strip()
        if text.lower().startswith(SCOPE_SBOM_UPLOAD_PREFIX):
            grant = _sbom_grant(text)
            if grant is not None:
                requested.add(sbom_upload_scope(grant.project, grant.root, any_version=grant.any_version))
                continue
            project = text[len(SCOPE_SBOM_UPLOAD_PREFIX):].strip()
            if not is_valid_name(project):
                raise AccessTokenError(
                    f"sbom:upload needs one project name: sbom:upload:<project>. A project name is {NAME_RULE}"
                )
            requested.add(SCOPE_SBOM_UPLOAD_PREFIX + project)
        else:
            requested.add(text.lower())
    unknown = sorted(s for s in requested if s not in VALID_SCOPES and not s.startswith(SCOPE_SBOM_UPLOAD_PREFIX))
    if unknown:
        raise AccessTokenError(f"Unknown scope: {', '.join(unknown)}")
    # Writing without reading is not a meaningful grant. An upload-only
    # token gets no read: it cannot call the REST API at all.
    if SCOPE_WRITE in requested:
        requested.add(SCOPE_READ)
    ordered = [scope for scope in VALID_SCOPES if scope in requested]
    return tuple(ordered + sorted(s for s in requested if s.startswith(SCOPE_SBOM_UPLOAD_PREFIX)))


def encode_scopes(scopes: Iterable[str]) -> str:
    """The scopes as the ``scopes`` column stores them: a JSON array.

    Not a text joined by spaces: an upload scope names a project, and a
    project name may contain spaces.
    """
    return json.dumps(list(scopes), ensure_ascii=False)


def decode_scopes(text: str) -> tuple[str, ...]:
    """The scopes of a stored ``scopes`` column."""
    return tuple(str(scope) for scope in json.loads(text))


class AccessTokenStore:
    def __init__(self, path: str | None = None, logger: Any = None) -> None:
        self._configured_path = path
        self.logger = logger
        self._lock = threading.RLock()
        self._initialized_path: str | None = None

    @property
    def path(self) -> str:
        return self._configured_path or get_access_tokens_path()

    def reset(self, path: str | None = None) -> None:
        with self._lock:
            self._configured_path = path
            self._initialized_path = None

    def _connect(self) -> sqlite3.Connection:
        path = self.path
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        connection = sqlite3.connect(path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        if self._initialized_path != path:
            run_sqlite_migrations(
                connection,
                namespace=ACCESS_TOKEN_MIGRATION_NAMESPACE,
                migrations_path=get_access_token_migrations_path(),
                logger=self.logger,
            )
            self._initialized_path = path
        return connection

    @staticmethod
    def _record(row: sqlite3.Row) -> AccessToken:
        return AccessToken(
            token_id=row["token_id"],
            username=row["username"],
            name=row["name"],
            scopes=decode_scopes(row["scopes"]),
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            last_used_at=row["last_used_at"],
            revoked_at=row["revoked_at"],
        )

    def create(
        self,
        *,
        username: str,
        name: str,
        scopes: Any,
        expires_in_days: int = DEFAULT_EXPIRY_DAYS,
        now: datetime | None = None,
    ) -> tuple[AccessToken, str]:
        """Create a token and return its record with the one-time plain value."""
        username = str(username or "").strip()
        if not username:
            raise AccessTokenError("A token needs an owner")
        name = " ".join(str(name or "").split())
        if not name:
            raise AccessTokenError("A token name is required")
        if len(name) > MAX_NAME_LENGTH:
            raise AccessTokenError(
                f"Token names are limited to {MAX_NAME_LENGTH} characters"
            )
        normalized_scopes = _normalize_scopes(scopes)
        if (
            isinstance(expires_in_days, bool)
            or not isinstance(expires_in_days, int)
            or not 1 <= expires_in_days <= MAX_EXPIRY_DAYS
        ):
            raise AccessTokenError(
                f"Expiry must be between 1 and {MAX_EXPIRY_DAYS} days"
            )

        current = now or datetime.now(UTC)
        token_id = uuid.uuid4().hex[:16]
        plain = f"{TOKEN_PREFIX}{token_id}_{secrets.token_urlsafe(32)}"
        record = AccessToken(
            token_id=token_id,
            username=username,
            name=name,
            scopes=normalized_scopes,
            created_at=_iso(current),
            expires_at=_iso(current + timedelta(days=expires_in_days)),
            last_used_at=None,
            revoked_at=None,
        )
        with self._lock, closing(self._connect()) as connection, connection:
            active = connection.execute(
                """
                SELECT COUNT(*) FROM access_tokens
                WHERE username = ? AND revoked_at IS NULL AND expires_at > ?
                """,
                (username, record.created_at),
            ).fetchone()[0]
            if active >= MAX_ACTIVE_TOKENS_PER_USER:
                raise AccessTokenError(
                    f"At most {MAX_ACTIVE_TOKENS_PER_USER} active tokens per user; "
                    "revoke one first"
                )
            connection.execute(
                """
                INSERT INTO access_tokens (
                    token_id, username, name, token_hash, scopes,
                    created_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.token_id,
                    record.username,
                    record.name,
                    _hash_token(plain),
                    encode_scopes(record.scopes),
                    record.created_at,
                    record.expires_at,
                ),
            )
        return record, plain

    def list_for_user(self, username: str) -> list[AccessToken]:
        with self._lock, closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT * FROM access_tokens
                WHERE username = ?
                ORDER BY created_at DESC, token_id
                """,
                (username,),
            ).fetchall()
        return [self._record(row) for row in rows]

    def revoke(
        self,
        *,
        username: str,
        token_id: str,
        now: datetime | None = None,
    ) -> bool:
        """Revoke one of the user's tokens. Returns False when it is not theirs."""
        with self._lock, closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                """
                UPDATE access_tokens
                SET revoked_at = COALESCE(revoked_at, ?)
                WHERE token_id = ? AND username = ?
                """,
                (_iso(now or datetime.now(UTC)), token_id, username),
            )
            return cursor.rowcount > 0

    def verify(self, token: str, *, now: datetime | None = None) -> AccessToken | None:
        """Return the token record when the plain value is valid and usable."""
        if not isinstance(token, str) or not looks_like_access_token(token):
            return None
        digest = _hash_token(token)
        current = now or datetime.now(UTC)
        with self._lock:
            connection = self._connect()
        # Checked outside the lock: one slow check does not hold up the others.
        with closing(connection):
            row = connection.execute(
                "SELECT * FROM access_tokens WHERE token_hash = ?",
                (digest,),
            ).fetchone()
            if row is None or not hmac.compare_digest(row["token_hash"], digest):
                return None
            if row["revoked_at"] is not None:
                return None
            if datetime.fromisoformat(row["expires_at"]) <= current:
                return None
            last_used = row["last_used_at"]
            if (
                last_used is None
                or current - datetime.fromisoformat(last_used)
                >= LAST_USED_WRITE_INTERVAL
            ):
                self._note_use(connection, row["token_id"], _iso(current))
            return self._record(row)

    def _note_use(self, connection: sqlite3.Connection, token_id: str, at: str) -> None:
        """Best effort: a valid token works also while the database is locked."""
        try:
            connection.execute("PRAGMA busy_timeout = 250")
            with connection:
                connection.execute(
                    "UPDATE access_tokens SET last_used_at = ? WHERE token_id = ?", (at, token_id)
                )
        except sqlite3.OperationalError:
            if self.logger:
                self.logger.info("Could not note the use of an access token")

    def record_sign_in(self, username: str, email: str | None, groups: Iterable[str] | None = None) -> int:
        """Record a validated interactive login and read its revocation version.

        ``groups`` replaces the user's stored groups (ADR 0042 step 2); None
        keeps them, for a sign-in that read no groups claim."""
        with self._lock, closing(self._connect()) as connection, connection:
            now = _iso(datetime.now(UTC))
            connection.execute(
                """
                INSERT INTO sso_users (username, email, first_login_at, last_login_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    email = COALESCE(excluded.email, sso_users.email),
                    last_login_at = excluded.last_login_at
                """,
                (username, email, now, now),
            )
            if groups is not None:
                connection.execute("DELETE FROM sso_user_groups WHERE username = ?", (username,))
                connection.executemany(
                    "INSERT OR IGNORE INTO sso_user_groups (username, group_name) VALUES (?, ?)",
                    [(username, group) for group in groups],
                )
            return self._session_version(connection, username)

    def personal_profile(self, username: str) -> dict:
        with self._lock, closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT backlog_teams_json, picture_png FROM account_profiles WHERE username = ?", (username,)
            ).fetchone()
            identity = connection.execute("SELECT email FROM sso_users WHERE username = ?", (username,)).fetchone()
        return {
            "email": identity["email"] if identity else None,
            "backlog_teams": json.loads(row["backlog_teams_json"]) if row and row["backlog_teams_json"] else None,
            "picture_png": row["picture_png"] if row else None,
        }

    def set_backlog_teams(self, username: str, teams: list[str] | None) -> None:
        with self._lock, closing(self._connect()) as connection, connection:
            connection.execute(
                "INSERT INTO account_profiles (username, backlog_teams_json) VALUES (?, ?) "
                "ON CONFLICT(username) DO UPDATE SET backlog_teams_json = excluded.backlog_teams_json",
                (username, json.dumps(teams) if teams is not None else None),
            )

    def set_profile_picture(self, username: str, picture: str | None) -> None:
        with self._lock, closing(self._connect()) as connection, connection:
            connection.execute(
                "INSERT INTO account_profiles (username, picture_png) VALUES (?, ?) "
                "ON CONFLICT(username) DO UPDATE SET picture_png = excluded.picture_png",
                (username, picture),
            )

    def emails_for_users(self, usernames: list[str]) -> dict[str, str]:
        emails = {}
        with self._lock, closing(self._connect()) as connection:
            for names in batched(dict.fromkeys(usernames), 100, strict=False):
                placeholders = ", ".join("?" for _ in names)
                rows = connection.execute(
                    f"SELECT username, email FROM sso_users WHERE username IN ({placeholders}) AND email IS NOT NULL",
                    names,
                )
                emails.update((row["username"], row["email"]) for row in rows if row["email"])
        return emails

    def signed_in_users(self) -> list[dict]:
        with self._lock, closing(self._connect()) as connection:
            return [dict(row) for row in connection.execute(
                "SELECT username, email, first_login_at, last_login_at FROM sso_users ORDER BY username"
            )]

    @staticmethod
    def _session_version(connection: sqlite3.Connection, username: str) -> int:
        row = connection.execute(
            "SELECT version FROM session_versions WHERE username = ?", (username,)
        ).fetchone()
        return int(row["version"]) if row else 0

    def session_version(self, username: str) -> int:
        """The user's current browser session version; 0 until first revoked."""
        with self._lock, closing(self._connect()) as connection:
            return self._session_version(connection, username)

    def revoke_sessions(self, username: str, *, now: datetime | None = None) -> int:
        """End every browser session of the user and return the new version."""
        with self._lock, closing(self._connect()) as connection, connection:
            rows = connection.execute(
                """
                INSERT INTO session_versions (username, version, revoked_at)
                VALUES (?, 1, ?)
                ON CONFLICT(username) DO UPDATE
                SET version = version + 1, revoked_at = excluded.revoked_at
                RETURNING version
                """,
                (username, _iso(now or datetime.now(UTC))),
            ).fetchall()
        return int(rows[0]["version"])

    # -- assigned access (ADR 0042) -------------------------------------------

    def session_access(self, username: str) -> tuple[int, bool]:
        """The user's session version and whether they are blocked, read together."""
        with self._lock, closing(self._connect()) as connection:
            blocked = connection.execute(
                "SELECT 1 FROM access_blocks WHERE username = ?", (username,)
            ).fetchone()
            return self._session_version(connection, username), blocked is not None

    def is_blocked(self, username: str) -> bool:
        with self._lock, closing(self._connect()) as connection:
            return connection.execute(
                "SELECT 1 FROM access_blocks WHERE username = ?", (username,)
            ).fetchone() is not None

    def blocks(self) -> dict[str, dict[str, str]]:
        with self._lock, closing(self._connect()) as connection:
            return {
                row["username"]: {"blocked_by": row["blocked_by"], "blocked_at": row["blocked_at"], "reason": row["reason"]}
                for row in connection.execute("SELECT * FROM access_blocks ORDER BY username")
            }

    @staticmethod
    def _access_audit(connection: sqlite3.Connection, actor: str, action: str, subject: str,
                      detail: dict[str, Any], now: str) -> None:
        connection.execute(
            "INSERT INTO access_audit (occurred_at, actor, action, subject, detail_json) VALUES (?, ?, ?, ?, ?)",
            (now, actor, action, subject, json.dumps(detail, sort_keys=True)),
        )

    def block(self, username: str, *, by: str, reason: str, now: datetime | None = None) -> bool:
        """Block a user, end their sessions and record it. False if already blocked."""
        stamp = _iso(now or datetime.now(UTC))
        with self._lock, closing(self._connect()) as connection, connection:
            inserted = connection.execute(
                "INSERT INTO access_blocks (username, blocked_by, blocked_at, reason) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(username) DO NOTHING",
                (username, by, stamp, reason),
            ).rowcount
            if not inserted:
                return False
            connection.execute(
                """
                INSERT INTO session_versions (username, version, revoked_at) VALUES (?, 1, ?)
                ON CONFLICT(username) DO UPDATE SET version = version + 1, revoked_at = excluded.revoked_at
                """,
                (username, stamp),
            )
            self._access_audit(connection, by, "blocked", username, {"reason": reason}, stamp)
            return True

    def unblock(self, username: str, *, by: str, now: datetime | None = None) -> bool:
        stamp = _iso(now or datetime.now(UTC))
        with self._lock, closing(self._connect()) as connection, connection:
            removed = connection.execute("DELETE FROM access_blocks WHERE username = ?", (username,)).rowcount
            if removed:
                self._access_audit(connection, by, "unblocked", username, {}, stamp)
            return bool(removed)

    def record_access_changes(self, actor: str, changes: Iterable[dict[str, Any]], *,
                              revoke: Iterable[str] = (), now: datetime | None = None) -> None:
        """Record access changes and end the sessions of ``revoke`` in one transaction."""
        stamp = _iso(now or datetime.now(UTC))
        with self._lock, closing(self._connect()) as connection, connection:
            for username in dict.fromkeys(revoke):
                connection.execute(
                    """
                    INSERT INTO session_versions (username, version, revoked_at) VALUES (?, 1, ?)
                    ON CONFLICT(username) DO UPDATE SET version = version + 1, revoked_at = excluded.revoked_at
                    """,
                    (username, stamp),
                )
            for change in changes:
                detail = {key: value for key, value in change.items() if key not in ("action", "subject")}
                self._access_audit(connection, actor, change["action"], change.get("subject", ""), detail, stamp)

    def has_access_audit(self, action: str) -> bool:
        with self._lock, closing(self._connect()) as connection:
            return connection.execute(
                "SELECT 1 FROM access_audit WHERE action = ? LIMIT 1", (action,)
            ).fetchone() is not None

    def last_access_audit(self, action: str) -> dict[str, Any] | None:
        with self._lock, closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT * FROM access_audit WHERE action = ? ORDER BY audit_id DESC LIMIT 1", (action,)
            ).fetchone()
        return self._access_audit_entry(row) if row else None

    @staticmethod
    def _access_audit_entry(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["audit_id"],
            "occurred_at": row["occurred_at"],
            "actor": row["actor"],
            "action": row["action"],
            "subject": row["subject"],
            "detail": json.loads(row["detail_json"]),
        }

    def list_access_audit(self, *, subject: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        query, params = "SELECT * FROM access_audit", []
        if subject is not None:
            query += " WHERE subject = ?"
            params.append(subject)
        query += " ORDER BY audit_id DESC LIMIT ?"
        params.append(limit)
        with self._lock, closing(self._connect()) as connection:
            return [self._access_audit_entry(row) for row in connection.execute(query, params)]

    # -- groups from the identity provider (ADR 0042 step 2) -------------------

    def user_groups(self) -> dict[str, list[str]]:
        """Every user's groups at their last sign-in."""
        groups: dict[str, list[str]] = {}
        with self._lock, closing(self._connect()) as connection:
            for row in connection.execute("SELECT username, group_name FROM sso_user_groups ORDER BY username, group_name"):
                groups.setdefault(row["username"], []).append(row["group_name"])
        return groups

    def group_grants(self) -> dict[str, dict[str, str]]:
        with self._lock, closing(self._connect()) as connection:
            return {
                row["group_name"]: {"role": row["role"], "granted_by": row["granted_by"], "granted_at": row["granted_at"]}
                for row in connection.execute("SELECT * FROM access_group_grants ORDER BY group_name")
            }

    def group_role(self, username: str) -> str | None:
        """The highest role the user's granted groups give, or None."""
        with self._lock, closing(self._connect()) as connection:
            roles = {row["role"] for row in connection.execute(
                "SELECT g.role FROM sso_user_groups m JOIN access_group_grants g ON g.group_name = m.group_name "
                "WHERE m.username = ?", (username,),
            )}
        return GROUP_ROLE_ORDER[max(GROUP_ROLE_ORDER.index(role) for role in roles)] if roles else None

    def group_roles(self) -> dict[str, dict[str, Any]]:
        """For every user a granted group admits: the highest role and the granting groups."""
        found: dict[str, dict[str, Any]] = {}
        with self._lock, closing(self._connect()) as connection:
            for row in connection.execute(
                "SELECT m.username, m.group_name, g.role FROM sso_user_groups m "
                "JOIN access_group_grants g ON g.group_name = m.group_name ORDER BY m.username, m.group_name"
            ):
                entry = found.setdefault(row["username"], {"role": row["role"], "groups": []})
                entry["groups"].append(row["group_name"])
                if GROUP_ROLE_ORDER.index(row["role"]) > GROUP_ROLE_ORDER.index(entry["role"]):
                    entry["role"] = row["role"]
        return found

    def group_members(self, group: str) -> list[str]:
        with self._lock, closing(self._connect()) as connection:
            return [row["username"] for row in connection.execute(
                "SELECT username FROM sso_user_groups WHERE group_name = ? ORDER BY username", (group,)
            )]

    def set_group_grant(self, group: str, role: str | None, *, by: str, revoke: Iterable[str] = (),
                        now: datetime | None = None) -> str | None:
        """Grant ``group`` a role, change it, or remove the grant (``role`` None).

        Records the change and ends the sessions of ``revoke`` in one
        transaction. Returns the role the group had before; nothing changes
        when it already has ``role``."""
        if role is not None and role not in GROUP_ROLE_ORDER:
            raise ValueError(f"A group grants {' or '.join(GROUP_ROLE_ORDER)}, not {role!r}")
        stamp = _iso(now or datetime.now(UTC))
        with self._lock, closing(self._connect()) as connection, connection:
            row = connection.execute("SELECT role FROM access_group_grants WHERE group_name = ?", (group,)).fetchone()
            before = row["role"] if row else None
            if before == role:
                return before
            if role is None:
                connection.execute("DELETE FROM access_group_grants WHERE group_name = ?", (group,))
                action, detail = "group_removed", {"group": group, "before": before}
            else:
                connection.execute(
                    "INSERT INTO access_group_grants (group_name, role, granted_by, granted_at) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(group_name) DO UPDATE SET role = excluded.role, "
                    "granted_by = excluded.granted_by, granted_at = excluded.granted_at",
                    (group, role, by, stamp),
                )
                action = "group_granted" if before is None else "group_changed"
                detail = {"group": group, "after": role, **({"before": before} if before else {})}
            for username in dict.fromkeys(revoke):
                connection.execute(
                    """
                    INSERT INTO session_versions (username, version, revoked_at) VALUES (?, 1, ?)
                    ON CONFLICT(username) DO UPDATE SET version = version + 1, revoked_at = excluded.revoked_at
                    """,
                    (username, stamp),
                )
            if revoke:
                detail["ended_sessions"] = sorted(set(revoke))
            self._access_audit(connection, by, action, GROUP_SUBJECT_PREFIX + group, detail, stamp)
            return before

    def dismiss_pending(self, username: str, *, now: datetime | None = None) -> None:
        with self._lock, closing(self._connect()) as connection, connection:
            connection.execute(
                "INSERT INTO pending_dismissals (username, dismissed_at) VALUES (?, ?) "
                "ON CONFLICT(username) DO UPDATE SET dismissed_at = excluded.dismissed_at",
                (username, _iso(now or datetime.now(UTC))),
            )

    def pending_dismissals(self) -> dict[str, str]:
        with self._lock, closing(self._connect()) as connection:
            return {row["username"]: row["dismissed_at"] for row in connection.execute("SELECT * FROM pending_dismissals")}

    def record_audit(
        self,
        *,
        token: AccessToken,
        agent: str,
        action: str,
        outcome: str,
        target: Any = None,
        detail: str = "",
        now: datetime | None = None,
    ) -> None:
        with self._lock, closing(self._connect()) as connection, connection:
            connection.execute(
                """
                INSERT INTO access_token_audit (
                    occurred_at, username, token_id, agent, action,
                    outcome, target_json, detail
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _iso(now or datetime.now(UTC)),
                    token.username,
                    token.token_id,
                    str(agent or "")[:MAX_NAME_LENGTH],
                    action,
                    outcome,
                    json.dumps(target if target is not None else {}, sort_keys=True),
                    str(detail or "")[:AUDIT_DETAIL_LIMIT],
                ),
            )

    def list_audit(
        self,
        *,
        username: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        query = "SELECT * FROM access_token_audit"
        params: list[Any] = []
        if username is not None:
            query += " WHERE username = ?"
            params.append(username)
        query += " ORDER BY audit_id DESC LIMIT ?"
        params.append(limit)
        with self._lock, closing(self._connect()) as connection:
            rows = connection.execute(query, params).fetchall()
        return [
            {
                "id": row["audit_id"],
                "occurred_at": row["occurred_at"],
                "username": row["username"],
                "token_id": row["token_id"],
                "agent": row["agent"],
                "action": row["action"],
                "outcome": row["outcome"],
                "target": json.loads(row["target_json"]),
                "detail": row["detail"],
            }
            for row in rows
        ]


access_token_store = AccessTokenStore()
