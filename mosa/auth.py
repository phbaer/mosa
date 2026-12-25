import asyncio
import base64
import errno
import logging
import os
import re
import socket
import sqlite3
import ssl
import struct
import time
import zlib
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import replace
from functools import lru_cache
from typing import Annotated
from urllib.parse import urlparse
from urllib.request import getproxies
from uuid import uuid4

import httpx2
from authlib.integrations.base_client.errors import MismatchingStateError, OAuthError
from authlib.integrations.starlette_client import OAuth
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from httpx2._utils import URLPattern, get_environment_proxies
from joserfc.errors import JoseError
from pydantic import BaseModel, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from . import assessment_emails as email_policy
from . import outbound_tls, production_security, user_access
from .access_token_services import (
    SCOPE_READ,
    SCOPE_SBOM_UPLOAD_PREFIX,
    AccessToken,
    access_token_store,
    access_tokens_enabled,
    looks_like_access_token,
)
from .logic import get_user_profile, is_automation_user, load_team_mapping_document
from .session_services import (
    SESSION_COOKIE,
    decode_session_token,
    issue_session_token,
    load_session_config,
    needs_refresh,
)
from .team_config import team_config_from_document

# POST routes that only read. Everything else a token may call is GET/HEAD.
# POST /api/assessments/details is deliberately absent: it rewrites the
# shared task snapshots from caller-supplied finding identities.
ACCESS_TOKEN_READ_ONLY_POST_ROUTES = ("/api/tasks/group-vulns",)

logger = logging.getLogger(__name__)


class AuthSettings(BaseSettings):
    OIDC_CLIENT_ID: str | None = Field(alias="MOSA_OIDC_CLIENT_ID", default=None)
    OIDC_CLIENT_SECRET: str | None = Field(
        alias="MOSA_OIDC_CLIENT_SECRET", default=None
    )
    OIDC_AUTHORITY: str | None = Field(alias="MOSA_OIDC_AUTHORITY", default=None)
    OIDC_REDIRECT_URI: str | None = Field(
        alias="MOSA_OIDC_REDIRECT_URI", default=None
    )
    FRONTEND_URL: str = Field(
        alias="MOSA_FRONTEND_URL", default="http://localhost:8000"
    )
    CONTEXT_PATH: str = Field(alias="MOSA_CONTEXT_PATH", default="/")

    # Support aliases from the deployment compose file too
    ISSUER_URL: str | None = Field(default=None)
    CLIENT_ID: str | None = Field(default=None)
    # Development settings
    DEV_DISABLE_AUTH: bool = Field(alias="MOSA_DEV_DISABLE_AUTH", default=False)

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    @property
    def authority(self) -> str:
        # Priority: MOSA_OIDC_AUTHORITY > ISSUER_URL > default None
        return self.OIDC_AUTHORITY or self.ISSUER_URL or ""

    @property
    def client_id(self) -> str:
        # Priority: MOSA_OIDC_CLIENT_ID > CLIENT_ID > default None
        return self.OIDC_CLIENT_ID or self.CLIENT_ID or ""

    @property
    def client_secret(self) -> str:
        # Priority: MOSA_OIDC_CLIENT_SECRET > OIDC_CLIENT_SECRET (alias) > default None
        return self.OIDC_CLIENT_SECRET or ""

    @property
    def redirect_uri(self) -> str:
        if self.OIDC_REDIRECT_URI:
            return self.OIDC_REDIRECT_URI

        base = self.FRONTEND_URL.rstrip("/")
        path = self.CONTEXT_PATH
        if path and not path.startswith("/"):
            path = "/" + path
        path = path.rstrip("/")

        return f"{base}{path}/auth/callback"

    @property
    def oidc_cookie_path(self) -> str:
        path = self.CONTEXT_PATH.strip("/")
        return f"/{path}/auth" if path else "/auth"

    @property
    def application_cookie_path(self) -> str:
        path = self.CONTEXT_PATH.strip("/")
        return f"/{path}" if path else "/"

    @property
    def secure_cookies(self) -> bool:
        return urlparse(self.redirect_uri).scheme.lower() == "https"


auth_settings = AuthSettings()
if production_security.PACKAGED:
    from pathlib import Path

    from .dt_client import DTSettings

    dt_settings = DTSettings()
    production_security.validate_production(
        auth_settings, dt_settings.api_url, Path("data"), dt_allow_http=dt_settings.MOSA_DT_ALLOW_HTTP
    )
# Refuses a missing, placeholder, or short signing key. mosa.boot checks it
# before loading the app too; this covers serving mosa.main:app directly.
session_config = load_session_config()
# Refuses an unknown MOSA_ACCESS_MODE before anything is served (ADR 0042).
user_access.access_mode()
router = APIRouter(prefix="/auth", tags=["auth"])


@lru_cache(maxsize=1)
def _create_oidc_client(authority: str, client_id: str, client_secret: str):
    oauth = OAuth()
    client_kwargs = {
        "scope": "openid profile email",
        "code_challenge_method": "S256",
        "token_endpoint_auth_method": (
            "client_secret_post" if client_secret else "none"
        ),
    }
    # A bundle of certificate authorities the operator named applies to the
    # identity provider as to every other outbound request. Without one the
    # client keeps its own default, the certificate store of the system.
    if outbound_tls.trust_source().configured:
        client_kwargs["verify"] = outbound_tls.ssl_context()
    return oauth.register(
        name="oidc",
        client_id=client_id,
        client_secret=client_secret or None,
        server_metadata_url=(
            f"{authority.rstrip('/')}/.well-known/openid-configuration"
        ),
        client_kwargs=client_kwargs,
    )


def get_oidc_client():
    authority = auth_settings.authority
    if not authority:
        raise HTTPException(status_code=500, detail="OIDC Authority not configured")
    if not auth_settings.client_id:
        raise HTTPException(status_code=500, detail="OIDC Client ID not configured")
    return _create_oidc_client(
        authority,
        auth_settings.client_id,
        auth_settings.client_secret,
    )


def _connection_causes(error: Exception) -> str:
    """Transport wrappers can contain one OS failure per resolved address."""
    pending = [error]
    seen = set()
    causes = set()
    while pending:
        exc = pending.pop()
        if id(exc) in seen:
            continue
        seen.add(id(exc))
        if isinstance(exc, socket.gaierror):
            causes.add("dns")
        elif isinstance(exc, ssl.SSLCertVerificationError):
            causes.add("tls_certificate")
        elif isinstance(exc, ssl.SSLError):
            causes.add("tls")
        elif isinstance(exc, OSError) and exc.errno in errno.errorcode:
            causes.add(errno.errorcode[exc.errno])
        if isinstance(exc, BaseExceptionGroup):
            pending.extend(exc.exceptions)
        cause = exc.__cause__ or exc.__context__
        if cause is not None:
            pending.append(cause)
    return ",".join(sorted(causes)) or "unknown"


def _oidc_proxy_context(url: httpx2.URL | None) -> str:
    """Describe the configured route using the same mount matcher as Authlib's HTTPX2 client."""
    if url is None:
        return "env_route=unknown"
    try:
        # Keep the HTTP client's precedence for scheme, host, port and CIDR.
        # Its empty mount map also represents the special NO_PROXY=* bypass.
        mounts = get_environment_proxies()
        exclusions = [item.strip() for item in getproxies().get("no", "").split(",") if item.strip()]
        if "*" in exclusions:
            return "env_route=direct no_proxy=matched bypass_rule=*"
        for pattern in sorted(URLPattern(key) for key in mounts):
            if not pattern.matches(url):
                continue
            value = mounts[pattern.pattern]
            if value is None:
                rule = str(pattern.network or pattern.host or "*")
                if pattern.port:
                    rule += f":{pattern.port}"
                return f"env_route=direct no_proxy=matched bypass_rule={rule}"
            proxy = httpx2.Proxy(value)
            target = proxy.url
            port = target.port or {"http": 80, "https": 443, "socks5": 1080, "socks5h": 1080}[target.scheme]
            source = (pattern.scheme or "all").upper() + "_PROXY"
            if source.lower() in os.environ:
                source = source.lower()
            bypass = "unmatched" if exclusions else "unset"
            return (
                f"env_route=proxy proxy_source={source} proxy_scheme={target.scheme} "
                f"proxy_host={target.raw_host.decode('ascii')} proxy_port={port} "
                f"proxy_auth_configured={str(proxy.auth is not None).lower()} no_proxy={bypass}"
            )
        return "env_route=direct proxy_source=none no_proxy=" + ("unmatched" if exclusions else "unset")
    except (ValueError, httpx2.InvalidURL, OSError):
        # A diagnostic must never mask the request failure or echo a malformed proxy URL.
        return "env_route=unknown proxy_config=invalid"


@contextmanager
def _oidc_request(stage, client):
    started = time.monotonic()
    try:
        yield
    except httpx2.HTTPError as exc:
        try:
            method = exc.request.method
            url = exc.request.url
        except RuntimeError:  # A transport may fail before attaching its request.
            method = "unknown"
            url = None
        host, port = "unknown", "unknown"
        if url is not None:
            host = url.raw_host.decode("ascii")
            port = url.port or {"https": 443, "http": 80}.get(url.scheme, "unknown")
            if stage == "callback":
                for field in ("token_endpoint", "jwks_uri"):
                    if str(url) == client.server_metadata.get(field):
                        stage = field
                        break
        ref = uuid4().hex[:12]
        upstream = exc.response.status_code if isinstance(exc, httpx2.HTTPStatusError) else None
        # HTTPX2 exposes a rejected CONNECT as ProxyError("407 <reason>").
        # The reason phrase is supplied by the proxy and can contain sensitive text.
        proxy_status = None
        if isinstance(exc, httpx2.ProxyError):
            match = re.match(r"^([1-5][0-9]{2})(?: |$)", str(exc))
            if match:
                proxy_status = match[1]
        logger.warning(
            "OIDC request failed ref=%s stage=%s host=%s port=%s error=%s "
            "cause=%s upstream_status=%s elapsed_ms=%d method=%s scheme=%s %s proxy_status=%s",
            ref, stage, host, port, type(exc).__name__, _connection_causes(exc),
            upstream or "-", round((time.monotonic() - started) * 1000),
            method, url.scheme if url else "unknown", _oidc_proxy_context(url), proxy_status or "-",
        )
        raise HTTPException(
            status_code=502 if upstream else 503,
            detail=f"Sign-in provider unavailable. Start a new sign-in. Reference {ref}.",
        ) from None


async def _login_client():
    client = get_oidc_client()
    if production_security.PACKAGED:
        with _oidc_request("discovery", client):
            metadata = await client.load_server_metadata()
        for field in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"):
            if field in metadata:
                production_security.require_https(f"OIDC {field}", metadata[field])
    return client


@router.get("/login")
async def login(request: Request):
    client = await _login_client()
    with _oidc_request("login", client):
        return await client.authorize_redirect(request, auth_settings.redirect_uri)


async def _sign_in_details(client, token: dict, claims: dict) -> tuple[str | None, list[str] | None]:
    """The user's email and, while ``MOSA_OIDC_GROUPS_CLAIM`` names a claim,
    their groups (ADR 0042 step 2). Either is read from the identity token,
    else from UserInfo. Groups are None when no claim is configured, and
    empty when the provider sends none: losing every group ends group access."""
    email = claims.get("email")
    claim = user_access.groups_claim()
    groups = user_access.groups_from_claims(claims, claim) if claim else None
    subject = claims.get("sub")
    wanted = not email or (claim and groups is None)
    if wanted and subject and token.get("access_token") and client.server_metadata.get("userinfo_endpoint"):
        try:
            with _oidc_request("userinfo_endpoint", client):
                info = await client.userinfo(token=token)
        except Exception:
            # Both are optional. Do not log provider responses or tokens.
            logger.info("OIDC UserInfo unavailable at sign-in")
        else:
            if info.get("sub") == subject:
                email = email or info.get("email")
                if claim and groups is None:
                    groups = user_access.groups_from_claims(info, claim)
    if claim and groups is None:
        logger.info("The identity provider sent no %s claim; the user has no groups", claim)
        groups = []
    email = (email.strip() or None) if isinstance(email, str) else None
    return email, groups


@router.get("/callback")
async def callback(request: Request):
    try:
        client = await _login_client()
        with _oidc_request("callback", client):
            token = await client.authorize_access_token(request)
    except MismatchingStateError as exc:
        logger.info("OIDC callback rejected due to invalid state")
        raise HTTPException(status_code=400, detail="Invalid OIDC login state") from exc
    except OAuthError as exc:
        code = exc.error if exc.error in ("invalid_grant", "invalid_client", "access_denied", "invalid_request",
                                          "server_error", "temporarily_unavailable") else "other"
        logger.info("OIDC provider rejected the callback error=%s", code)
        raise HTTPException(
            status_code=400, detail="Failed to authenticate with OIDC provider"
        ) from exc
    except JoseError as exc:
        logger.info("OIDC identity token validation failed error=%s", type(exc).__name__)
        raise HTTPException(
            status_code=400, detail="Invalid OIDC identity token"
        ) from exc

    claims = token.get("userinfo")
    if not claims:
        raise HTTPException(status_code=400, detail="OIDC identity token missing")

    username = (
        claims.get("sub")
        or claims.get("preferred_username")
        or claims.get("email")
    )
    if not isinstance(username, str) or not username:
        raise HTTPException(
            status_code=400, detail="OIDC identity token has no user identifier"
        )

    if is_automation_user(username):
        # An automation user is an account for a machine (ADR 0025). A person
        # who signed in as one could list and revoke its tokens.
        logger.warning("Refused the sign-in of an automation user")
        raise HTTPException(status_code=403, detail="This identity is an automation user and cannot sign in")

    try:
        email, groups = await _sign_in_details(client, token, claims)
        version = await asyncio.to_thread(access_token_store.record_sign_in, username, email, groups)
    except sqlite3.Error as exc:
        logger.exception("Identity or session store unavailable at sign-in")
        raise HTTPException(
            status_code=503, detail="Sign-in unavailable: the identity and session store is unavailable"
        ) from exc
    session_token = issue_session_token(session_config, username, version)

    base = auth_settings.FRONTEND_URL.rstrip("/")
    path = auth_settings.CONTEXT_PATH
    if not path.startswith("/"):
        path = "/" + path
    target = f"{base}{path}"

    response = RedirectResponse(url=target)
    _set_session_cookie(response, session_token)
    return response


def _set_session_cookie(response, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=session_config.ttl_seconds,
        path=auth_settings.application_cookie_path,
        secure=auth_settings.secure_cookies,
        httponly=True,
        samesite="lax",
    )


def _clear_session_cookie(response) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE,
        path=auth_settings.application_cookie_path,
        secure=auth_settings.secure_cookies,
        httponly=True,
        samesite="lax",
    )


@router.get("/logout")
async def logout(request: Request):
    """End every session of the signed-in user and return to the login page.

    Stays a GET because the SPA navigates here. A cross-site link can at most
    sign a user out.
    """
    if not auth_settings.DEV_DISABLE_AUTH:
        claims = decode_session_token(
            session_config, request.cookies.get(SESSION_COOKIE, "")
        )
        if claims is not None:
            try:
                current = await asyncio.to_thread(
                    access_token_store.session_version, claims.username
                )
                # A session that is already revoked must not end the
                # user's newer sessions.
                if claims.version == current:
                    await asyncio.to_thread(
                        access_token_store.revoke_sessions, claims.username
                    )
            except sqlite3.Error as exc:
                # Clearing only this cookie would look like a sign-out while
                # every copy of the session stays valid. Say so instead; the
                # user can try again.
                logger.exception("Could not revoke sessions on logout")
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "Sign-out failed: your sessions could not be ended. "
                        "Try again in a moment."
                    ),
                ) from exc

    base = auth_settings.FRONTEND_URL.rstrip("/")
    path = auth_settings.CONTEXT_PATH.rstrip("/")
    if path and not path.startswith("/"):
        path = "/" + path

    # Ensure exactly one slash between base/path and login
    redirect_path = "/login"
    target = f"{base}{path}{redirect_path}"

    response = RedirectResponse(url=target)
    _clear_session_cookie(response)
    return response


def _no_access(state: str) -> HTTPException:
    # The header lets the browser show the pending page instead of an error.
    if state == user_access.BLOCKED:
        return HTTPException(status_code=403, detail="Your access to mosa is blocked",
                             headers={"X-Mosa-Access": state})
    return HTTPException(status_code=403, detail="Your access to mosa is pending: ask a system administrator",
                         headers={"X-Mosa-Access": state})


async def _session_user(request: Request, *, without_access: bool = False) -> str:
    """The user of a valid session who may use mosa (ADR 0042).

    ``without_access`` also admits a signed-in user who has no access, pending
    or blocked, for the route the pending page reads; ``request.state.access``
    then says which.
    """
    if auth_settings.DEV_DISABLE_AUTH:
        return "devuser"

    claims = decode_session_token(
        session_config, request.cookies.get(SESSION_COOKIE) or ""
    )
    if claims is None:
        if request.cookies.get(SESSION_COOKIE):
            logger.debug("Rejected an invalid, expired, or legacy session cookie")
        raise HTTPException(status_code=401, detail="Not authenticated")

    try:
        current, blocked = await asyncio.to_thread(
            access_token_store.session_access, claims.username
        )
    except sqlite3.Error as exc:
        logger.exception("Session version lookup failed")
        # Fail closed, but not with 401: that would send the SPA to sign-in
        # in a loop while the database is unavailable.
        raise HTTPException(
            status_code=503, detail="Session check unavailable"
        ) from exc
    if claims.version != current:
        raise HTTPException(status_code=401, detail="Not authenticated")
    if is_automation_user(claims.username):
        # Marked as an automation user after this session began (ADR 0025).
        raise HTTPException(status_code=403, detail="This identity is an automation user and cannot use a session")
    state = user_access.access_state(claims.username, blocked=blocked)
    if state != user_access.GRANTED:
        if not without_access:
            raise _no_access(state)
        request.state.access = state

    if needs_refresh(claims, config=session_config):
        request.state.refreshed_session_token = issue_session_token(
            session_config,
            claims.username,
            claims.version,
            authenticated_at=claims.authenticated_at,
        )
    return claims.username


def apply_session_refresh(request: Request, response) -> None:
    """Send the renewed session cookie that authentication prepared, if any."""
    state = getattr(request, "state", None)
    token = getattr(state, "refreshed_session_token", None) if state else None
    if token:
        _set_session_cookie(response, token)


def has_session_cookie(request: Request) -> bool:
    """Whether the request carries a session mosa signed, without asking the
    database whether it still counts. Not a sign-in check."""
    return auth_settings.DEV_DISABLE_AUTH or decode_session_token(
        session_config, request.cookies.get(SESSION_COOKIE) or ""
    ) is not None


def bearer_access_token(request: Request) -> str | None:
    """The access token a machine client sent, if any.

    Accepted as ``Authorization: Bearer <token>`` or, for clients built for
    API keys, as ``X-Api-Key: <token>``. Both carry the same token and the
    same limits.
    """
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    value = value.strip()
    if scheme.lower() == "bearer" and looks_like_access_token(value):
        return value
    api_key = request.headers.get("x-api-key", "").strip()
    if looks_like_access_token(api_key):
        return api_key
    return None


def _access_token_may_call(request: Request) -> bool:
    """Access tokens may read through the REST API; they cannot change data.

    Writes by machine clients go through the MCP tools, which apply the
    review and provenance rules. See docs/adr/0001.
    """
    if request.method in {"GET", "HEAD"}:
        return True
    # Neither route has path parameters, so the request path identifies it;
    # the suffix match tolerates a deployment context path.
    path = str(request.scope.get("path") or "").rstrip("/")
    return request.method == "POST" and path.endswith(
        ACCESS_TOKEN_READ_ONLY_POST_ROUTES
    )


def usable_token(record: AccessToken) -> AccessToken:
    """The token with the scopes its owner may still use: an automation user
    may only upload SBOMs (ADR 0025), also with a token made before the
    account became one."""
    if not is_automation_user(record.username):
        return record
    return replace(record, scopes=tuple(
        scope for scope in record.scopes if scope.startswith(SCOPE_SBOM_UPLOAD_PREFIX)
    ))


async def authenticate_access_token(plain: str) -> AccessToken:
    """Resolve a plain access token or raise 401."""
    record = (
        await asyncio.to_thread(access_token_store.verify, plain)
        if access_tokens_enabled()
        else None
    )
    if record is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid, expired, or revoked access token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    # A token works only while its owner may use mosa (ADR 0042).
    if not await asyncio.to_thread(user_access.has_access, access_token_store, record.username):
        raise HTTPException(status_code=403, detail="The owner of this access token has no access to mosa")
    return usable_token(record)


async def get_session_user(request: Request):
    """Authenticate an interactive browser session only.

    Used where a machine client must never act, such as managing tokens.
    """
    if bearer_access_token(request) is not None:
        raise HTTPException(
            status_code=403,
            detail="This operation requires an interactive session",
        )
    return await _session_user(request)


# Told of every authenticated request (the sync's activity, ADR 0004).
_request_listeners: list[Callable[[str], None]] = []


def add_request_listener(listener: Callable[[str], None]) -> None:
    _request_listeners.append(listener)


def _note_request(user: str) -> str:
    for listener in _request_listeners:
        try:
            listener(user)
        except Exception:  # never fails the request
            pass
    return user


async def get_current_user(request: Request):
    plain = bearer_access_token(request)
    if plain is None:
        return _note_request(await _session_user(request))

    record = await authenticate_access_token(plain)
    if not record.has_scope(SCOPE_READ) or not _access_token_may_call(request):
        raise HTTPException(
            status_code=403,
            detail=(
                "Access tokens can only read through this API; "
                "use the MCP tools to change assessments"
            ),
        )
    request.state.access_token = record
    return _note_request(record.username)


class AssessmentParticipants(BaseModel):
    usernames: list[Annotated[str, Field(min_length=1, max_length=512)]] = Field(min_length=1, max_length=100)


@router.post("/assessment-emails")
def assessment_emails(body: AssessmentParticipants, user: str = Depends(get_session_user)):
    if not email_policy.settings()["display"]:
        raise HTTPException(403, "Assessment email display is disabled")
    return email_policy.participant_emails(body.usernames)


async def get_user_without_access(request: Request):
    """As get_current_user, but also admits a signed-in user without access."""
    if bearer_access_token(request) is not None:
        return await get_current_user(request)
    user = await _session_user(request, without_access=True)
    # Only users with access count as activity.
    return user if getattr(request.state, "access", None) else _note_request(user)


@router.get("/me")
async def get_user_info(request: Request, user: str = Depends(get_user_without_access)):
    state = getattr(request.state, "access", None)
    if state is not None:
        # Nothing but who they are: the pending page shows it with sign-out.
        return {"username": user, "access": state}
    info = {"username": user, "access": user_access.GRANTED, **get_user_profile(user)}
    if not getattr(request.state, "access_token", None):
        if (await asyncio.to_thread(email_policy.settings))["display"]:
            info["show_assessment_emails"] = True
        preferences = await asyncio.to_thread(access_token_store.personal_profile, user)
        for key in ("backlog_teams", "picture_png"):
            if preferences[key] is not None:
                info[key] = preferences[key]
    return info


def _profile_team_names() -> list[str]:
    return sorted(team.name for team in team_config_from_document(load_team_mapping_document()).teams)


@router.get("/profile")
def read_profile(user: str = Depends(get_session_user)):
    return {"username": user, **get_user_profile(user), **access_token_store.personal_profile(user),
            "available_teams": _profile_team_names()}


class BacklogTeamPreferences(BaseModel, extra="forbid"):
    teams: list[str] | None = Field(max_length=1024)


@router.put("/profile/teams")
def save_profile_teams(body: BacklogTeamPreferences, user: str = Depends(get_session_user)):
    teams = body.teams
    if teams is not None:
        if set(teams).difference(_profile_team_names()):
            raise HTTPException(422, "Select existing teams")
        teams = list(dict.fromkeys(teams))
    access_token_store.set_backlog_teams(user, teams)
    return {"backlog_teams": teams}


@router.put("/profile/picture")
async def save_profile_picture(request: Request, user: str = Depends(get_session_user)):
    # The browser crops and resamples the upload. Encode the bounded pixel grid
    # here so source files, metadata and active image formats never enter storage.
    side = 96
    expected = side * side * 4
    pixels = bytearray()
    async for chunk in request.stream():
        if len(pixels) + len(chunk) > expected:
            raise HTTPException(413, "Picture exceeds 96 × 96 pixels")
        pixels.extend(chunk)
    if len(pixels) != expected:
        raise HTTPException(422, "Expected a 96 × 96 RGBA picture")

    def png_chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    scanlines = b"".join(b"\0" + pixels[i:i + side * 4] for i in range(0, expected, side * 4))
    header = struct.pack(">IIBBBBB", side, side, 8, 6, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", header) + png_chunk(b"IDAT", zlib.compress(scanlines)) + png_chunk(b"IEND", b"")
    picture = base64.b64encode(png).decode("ascii")
    await asyncio.to_thread(access_token_store.set_profile_picture, user, picture)
    return {"picture_png": picture}


@router.delete("/profile/picture")
def remove_profile_picture(user: str = Depends(get_session_user)):
    access_token_store.set_profile_picture(user, None)
    return {"picture_png": None}


class SessionRevokeRequest(BaseModel):
    username: str = Field(min_length=1, max_length=256)

    @field_validator("username", mode="before")
    @classmethod
    def _strip(cls, value):
        return value.strip() if isinstance(value, str) else value


@router.post("/sessions/revoke")
async def revoke_sessions(
    body: SessionRevokeRequest,
    request: Request,
    user: str = Depends(get_session_user),
):
    """End every browser session of a user.

    Anyone may end their own sessions; system administrators may end anyone's. The
    username is the identity mosa stores (the OIDC ``sub``, else
    ``preferred_username`` or ``email``), as in user_roles.json. Unknown
    names are accepted so a session can be revoked before it is used.
    """
    target = body.username
    if target != user and not get_user_profile(user)["sysadmin"]:
        raise HTTPException(
            status_code=403,
            detail="Only system administrators can revoke another user's sessions",
        )
    try:
        await asyncio.to_thread(access_token_store.revoke_sessions, target)
    except sqlite3.Error as exc:
        logger.exception("Could not revoke the sessions of %s", target)
        raise HTTPException(
            status_code=503,
            detail="The sessions could not be ended: the session store cannot be written",
        ) from exc
    logger.info("Sessions of %s revoked by %s", target, user)

    payload = {"status": "revoked", "username": target}
    if target != user:
        return payload
    # The caller's own session just ended: do not renew it, clear it.
    if hasattr(request.state, "refreshed_session_token"):
        del request.state.refreshed_session_token
    response = JSONResponse(payload)
    _clear_session_cookie(response)
    return response
