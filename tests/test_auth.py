from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import parse_qs, urlparse

import httpx2
import jwt
import pytest
from authlib.integrations.base_client.errors import MismatchingStateError, OAuthError
from authlib.integrations.starlette_client import OAuth
from fastapi import HTTPException
from fastapi.responses import RedirectResponse
from joserfc.errors import JoseError

from mosa import auth
from mosa.auth import auth_settings, get_oidc_client
from mosa.main import app, get_current_user
from mosa.session_services import issue_session_token
from test_setup import mock_dt
from tests.helpers import grant_access


@pytest.fixture(autouse=True)
def _granted_users(user_directory):
    # The users these tests sign in as may use mosa (ADR 0042).
    grant_access("testuser", "reader", "alice", "ann", "rita", "other-account", "policy-admin", "personal-profile-test")


def build_mock_oidc_client():
    oauth = OAuth()
    return oauth.register(
        name="oidc",
        client_id="mock_id",
        client_secret="mock_secret",
        server_metadata_url=(
            "https://mock-oidc/.well-known/openid-configuration"
        ),
        client_kwargs={
            "scope": "openid profile email",
            "code_challenge_method": "S256",
            "token_endpoint_auth_method": "client_secret_post",
            "transport": httpx2.ASGITransport(app=mock_dt.app),
        },
    )


def fake_oidc_client(*, token=None, error=None):
    client = MagicMock()
    client.authorize_redirect = AsyncMock(
        return_value=RedirectResponse("https://auth.example.com/login")
    )
    client.authorize_access_token = AsyncMock(
        return_value=(
            token if token is not None else {"userinfo": {"sub": "testuser"}}
        ),
        side_effect=error,
    )
    return client


@pytest.fixture(autouse=True)
def use_real_auth():
    auth._create_oidc_client.cache_clear()
    mock_dt.oidc_authorization_codes.clear()
    if get_current_user in app.dependency_overrides:
        del app.dependency_overrides[get_current_user]
    with patch("mosa.auth.auth_settings.DEV_DISABLE_AUTH", False):
        yield
    auth._create_oidc_client.cache_clear()
    mock_dt.oidc_authorization_codes.clear()


def test_oidc_client_uses_discovery_pkce_and_configured_auth_method():
    confidential = auth._create_oidc_client(
        "https://auth.example.com", "client-id", "client-secret"
    )

    assert confidential._server_metadata_url == (
        "https://auth.example.com/.well-known/openid-configuration"
    )
    assert confidential.client_kwargs["scope"] == "openid profile email"
    assert confidential.client_kwargs["code_challenge_method"] == "S256"
    assert (
        confidential.client_kwargs["token_endpoint_auth_method"]
        == "client_secret_post"
    )

    public = auth._create_oidc_client(
        "https://auth.example.com", "client-id", ""
    )
    assert public.client_secret is None
    assert public.client_kwargs["token_endpoint_auth_method"] == "none"


def test_get_oidc_client_requires_authority_and_client_id():
    with patch("mosa.auth.auth_settings") as settings:
        settings.authority = ""
        with pytest.raises(HTTPException) as exc:
            get_oidc_client()
        assert exc.value.detail == "OIDC Authority not configured"

        settings.authority = "https://auth.example.com"
        settings.client_id = ""
        with pytest.raises(HTTPException) as exc:
            get_oidc_client()
        assert exc.value.detail == "OIDC Client ID not configured"


def test_login_delegates_to_authlib(client):
    oidc_client = fake_oidc_client()
    with patch("mosa.auth.get_oidc_client", return_value=oidc_client):
        response = client.get("/auth/login", follow_redirects=False)

    assert response.status_code == 307
    assert response.headers["location"] == "https://auth.example.com/login"
    oidc_client.authorize_redirect.assert_awaited_once()
    _, redirect_uri = oidc_client.authorize_redirect.await_args.args
    assert redirect_uri == auth_settings.redirect_uri


def test_authlib_oidc_login_round_trip_uses_pkce_and_validates_id_token(client):
    oidc_client = build_mock_oidc_client()
    redirect_uri = "https://testserver/auth/callback"
    with (
        patch.object(auth_settings, "OIDC_REDIRECT_URI", redirect_uri),
        patch.object(auth_settings, "FRONTEND_URL", "https://testserver"),
        patch.object(auth.production_security, "PACKAGED", True),
        patch("mosa.auth.get_oidc_client", return_value=oidc_client),
    ):
        login_response = client.get("/auth/login", follow_redirects=False)
        authorization_url = urlparse(login_response.headers["location"])
        authorization_params = parse_qs(authorization_url.query)

        assert login_response.status_code == 302
        assert authorization_params["response_type"] == ["code"]
        assert authorization_params["code_challenge_method"] == ["S256"]
        assert len(authorization_params["code_challenge"][0]) == 43
        assert authorization_params["nonce"][0]
        assert authorization_params["state"][0]

        provider = client.__class__(mock_dt.app, base_url="https://mock-oidc")
        provider_response = provider.post(
            "/auth/authorize",
            data={
                "username": "reviewer",
                "redirect_uri": authorization_params["redirect_uri"][0],
                "client_id": authorization_params["client_id"][0],
                "state": authorization_params["state"][0],
                "nonce": authorization_params["nonce"][0],
                "code_challenge": authorization_params["code_challenge"][0],
                "code_challenge_method": authorization_params[
                    "code_challenge_method"
                ][0],
            },
            follow_redirects=False,
        )
        callback_url = urlparse(provider_response.headers["location"])
        callback_response = client.get(
            f"{callback_url.path}?{callback_url.query}", follow_redirects=False
        )

    assert callback_response.status_code == 307
    assert "Secure" in _session_cookie_headers(callback_response)[0]
    session_cookie = callback_response.cookies.get("session_token")
    assert session_cookie is not None
    session = jwt.decode(
        session_cookie,
        auth.session_config.secret_key,
        algorithms=["HS256"],
    )
    assert session["sub"] == "reviewer"
    assert session["typ"] == "mosa-session"
    assert session["ver"] == 0
    assert client.cookies.get("oidc_state") is None


def test_callback_uses_validated_authlib_claims(client):
    oidc_client = fake_oidc_client(
        token={
            "userinfo": {
                "sub": "sub_user",
                "preferred_username": "preferred_user",
                "email": "email@example.com",
            }
        }
    )
    with patch("mosa.auth.get_oidc_client", return_value=oidc_client):
        response = client.get(
            "/auth/callback?code=code&state=state", follow_redirects=False
        )

    session = jwt.decode(
        response.cookies["session_token"],
        auth.session_config.secret_key,
        algorithms=["HS256"],
    )
    assert response.status_code == 307
    assert session["sub"] == "sub_user"


@pytest.mark.parametrize(
    ("error", "detail"),
    [
        (MismatchingStateError(), "Invalid OIDC login state"),
        (
            OAuthError(error="invalid_grant", description="bad code"),
            "Failed to authenticate with OIDC provider",
        ),
        (JoseError("bad signature"), "Invalid OIDC identity token"),
    ],
)
def test_callback_rejects_authlib_validation_errors(client, error, detail):
    oidc_client = fake_oidc_client(error=error)
    with patch("mosa.auth.get_oidc_client", return_value=oidc_client):
        response = client.get(
            "/auth/callback?code=code&state=state", follow_redirects=False
        )

    assert response.status_code == 400
    assert response.json()["detail"] == detail


def test_token_connection_failure_logs_safe_diagnostics(client, caplog):
    import errno
    import socket

    endpoint = "https://idp.example:8443/private-token-path?key=private-query"
    request = httpx2.Request("POST", endpoint, headers={"Authorization": "Bearer private-token"})
    error = httpx2.ConnectError("private-error-description", request=request)
    error.__cause__ = ExceptionGroup("private-network-message", [
        ConnectionRefusedError(errno.ECONNREFUSED, "private-address"),
        socket.gaierror(socket.EAI_NONAME, "private-dns-message"),
    ])
    oidc = fake_oidc_client(error=error)
    oidc.server_metadata = {"token_endpoint": endpoint}
    with patch("mosa.auth.get_oidc_client", return_value=oidc):
        response = client.get("/auth/callback?code=private-code&state=private-state")
    assert response.status_code == 503
    ref = response.json()["detail"].split()[-1].rstrip(".")
    [record] = [r for r in caplog.records if r.name == "mosa.auth" and "OIDC request failed" in r.message]
    assert f"ref={ref} stage=token_endpoint host=idp.example port=8443 error=ConnectError" in record.message
    assert "cause=ECONNREFUSED,dns upstream_status=-" in record.message
    assert "private-" not in record.message + response.text
    assert record.exc_info is None
    oidc.authorize_access_token.assert_awaited_once()


@pytest.mark.parametrize(("bypass", "expected"), [
    ("", "env_route=proxy proxy_source=https_proxy"),
    ("other.example", "no_proxy=unmatched"),
    (".example", "env_route=direct no_proxy=matched bypass_rule=*.example"),
    ("*", "env_route=direct no_proxy=matched bypass_rule=*"),
])
def test_oidc_failure_reports_effective_proxy_route(client, monkeypatch, caplog, bypass, expected):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://unused.example:8080")
    monkeypatch.setenv("https_proxy", "http://private-user:private-password@proxy.example:3128/private-path?q=private-query")
    monkeypatch.setenv("NO_PROXY", bypass)
    request = httpx2.Request("POST", "https://idp.example/token")
    proxied = bypass in ("", "other.example")
    error = (httpx2.ProxyError("407 private-reason", request=request) if proxied else
             httpx2.ConnectTimeout("private-error", request=request))
    oidc = fake_oidc_client(error=error)
    oidc.server_metadata = {"token_endpoint": str(request.url)}
    with patch("mosa.auth.get_oidc_client", return_value=oidc):
        response = client.get("/auth/callback")
    assert response.status_code == 503
    [message] = [r.message for r in caplog.records if "OIDC request failed" in r.message]
    assert expected in message and "method=POST scheme=https" in message
    if proxied:
        assert "proxy_scheme=http proxy_host=proxy.example proxy_port=3128 proxy_auth_configured=true" in message
        assert "proxy_status=407" in message
    else:
        assert "proxy_host=" not in message
    assert "private-" not in message + response.text
    assert "proxy.example" not in response.text


def test_oidc_proxy_context_uses_all_proxy_fallback(monkeypatch):
    for name in ("https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ALL_PROXY", "http://fallback.example")
    context = auth._oidc_proxy_context(httpx2.URL("https://idp.example/token"))
    assert "proxy_source=ALL_PROXY" in context
    assert "proxy_host=fallback.example proxy_port=80" in context


def test_discovery_failure_records_http_status(client, monkeypatch, caplog):
    request = httpx2.Request("GET", "https://discovery.example/config")
    error = httpx2.HTTPStatusError("sensitive provider response", request=request,
                                   response=httpx2.Response(504))
    oidc = fake_oidc_client()
    oidc.load_server_metadata = AsyncMock(side_effect=error)
    monkeypatch.setattr(auth.production_security, "PACKAGED", True)
    with patch("mosa.auth.get_oidc_client", return_value=oidc):
        response = client.get("/auth/login")
    assert response.status_code == 502
    assert "stage=discovery host=discovery.example port=443" in caplog.text
    assert "upstream_status=504" in caplog.text
    assert "sensitive provider response" not in caplog.text + response.text


@pytest.mark.parametrize(
    ("token", "detail"),
    [
        ({"access_token": "token"}, "OIDC identity token missing"),
        (
            {"userinfo": {"name": "No Identifier"}},
            "OIDC identity token has no user identifier",
        ),
    ],
)
def test_callback_rejects_missing_identity_claims(client, token, detail):
    oidc_client = fake_oidc_client(token=token)
    with patch("mosa.auth.get_oidc_client", return_value=oidc_client):
        response = client.get(
            "/auth/callback?code=code&state=state", follow_redirects=False
        )

    assert response.status_code == 400
    assert response.json()["detail"] == detail


def test_me_endpoint(client):
    token = issue_session_token(auth.session_config, "testuser", 0)
    client.cookies.set("session_token", token)
    response = client.get("/auth/me")
    assert response.status_code == 200
    assert response.json()["username"] == "testuser"

    client.cookies.clear()
    response = client.get("/auth/me")
    assert response.status_code == 401

    client.cookies.set("session_token", "invalid.token.here")
    response = client.get("/auth/me")
    assert response.status_code == 401


def test_redirect_uri_and_cookie_settings():
    from mosa.auth import AuthSettings

    settings = AuthSettings(
        MOSA_OIDC_REDIRECT_URI=None,
        MOSA_FRONTEND_URL="https://base.url",
        MOSA_CONTEXT_PATH="ctx",
    )
    assert settings.redirect_uri == "https://base.url/ctx/auth/callback"
    assert settings.oidc_cookie_path == "/ctx/auth"
    assert settings.application_cookie_path == "/ctx"
    assert settings.secure_cookies is True

    settings = AuthSettings(MOSA_OIDC_REDIRECT_URI="http://custom/callback")
    assert settings.redirect_uri == "http://custom/callback"
    assert settings.secure_cookies is False


def test_callback_context_path_slashes(client):
    oidc_client = fake_oidc_client(token={"userinfo": {"sub": "me"}})
    with (
        patch("mosa.auth.get_oidc_client", return_value=oidc_client),
        patch.object(auth_settings, "CONTEXT_PATH", "mycontext"),
    ):
        response = client.get(
            "/auth/callback?code=code&state=state", follow_redirects=False
        )

    assert response.status_code == 307
    assert "/mycontext" in response.headers["location"]


def test_logout_redirects_to_login(client):
    response = client.get("/auth/logout", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"].endswith("/login")


@pytest.mark.asyncio
async def test_get_current_user_dev_disable_auth():
    from mosa.auth import get_current_user

    class DummyRequest:
        cookies = {}
        headers = {}

    with patch("mosa.auth.auth_settings.DEV_DISABLE_AUTH", new=True):
        user = await get_current_user(DummyRequest())
        assert user == "devuser"


@pytest.mark.asyncio
async def test_get_current_user_rejects_request_without_mosa_session():
    from mosa.auth import get_current_user

    class DummyRequest:
        cookies = {}
        headers = {}

    with patch("mosa.auth.auth_settings.DEV_DISABLE_AUTH", new=False):
        with pytest.raises(HTTPException) as exc:
            await get_current_user(DummyRequest())

    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_get_current_user_ignores_dependency_track_identity_material():
    from mosa.auth import get_current_user

    class DummyRequest:
        cookies = {
            "corporate_sso": "cookie-value",
            "dt_session": "legacy-dt-cookie",
            "session_token": "",
        }
        headers = {"Authorization": "Bearer dependency-track-token"}

    with patch("mosa.auth.auth_settings.DEV_DISABLE_AUTH", new=False):
        with pytest.raises(HTTPException) as exc:
            await get_current_user(DummyRequest())

    assert exc.value.status_code == 401


# --- expiring, versioned session tokens -----------------------------------


def _claims(token):
    return jwt.decode(token, auth.session_config.secret_key, algorithms=["HS256"])


def _session_cookie_headers(response):
    return [
        value
        for value in response.headers.get_list("set-cookie")
        if value.startswith("session_token=")
    ]


def _login(client, username="testuser"):
    oidc_client = fake_oidc_client(token={"userinfo": {"sub": username}})
    with patch("mosa.auth.get_oidc_client", return_value=oidc_client):
        response = client.get(
            "/auth/callback?code=code&state=state", follow_redirects=False
        )
    assert response.status_code == 307
    return response


def _me(client, token):
    client.cookies.clear()
    client.cookies.set("session_token", token)
    return client.get("/auth/me")


def test_callback_issues_a_typed_expiring_versioned_cookie(client):
    response = _login(client)

    claims = _claims(response.cookies["session_token"])
    assert claims["typ"] == "mosa-session"
    assert claims["sub"] == "testuser"
    assert claims["ver"] == 0
    assert claims["exp"] - claims["iat"] == 12 * 3600
    [header] = _session_cookie_headers(response)
    assert "Max-Age=43200" in header
    assert "HttpOnly" in header


def test_an_automation_user_cannot_sign_in_or_keep_a_session(client, monkeypatch, tmp_path):
    """An automation user is an account for a machine (ADR 0025). A person
    signed in as one could list and revoke its tokens."""
    import json

    roles = tmp_path / "roles.json"
    roles.write_text(json.dumps({"ci-shop": {"automation": True}}))
    monkeypatch.setenv("USER_ROLES_PATH", str(roles))
    oidc_client = fake_oidc_client(token={"userinfo": {"sub": "ci-shop"}})
    with patch("mosa.auth.get_oidc_client", return_value=oidc_client):
        refused = client.get("/auth/callback?code=code&state=state", follow_redirects=False)
    assert refused.status_code == 403
    assert _session_cookie_headers(refused) == []

    # A session that began before the user was marked ends with the marking.
    token = _login(client, "testuser").cookies["session_token"]
    assert _me(client, token).status_code == 200
    roles.write_text(json.dumps({"testuser": {"automation": True}}))
    assert _me(client, token).status_code == 403


def test_legacy_cookie_without_expiry_is_rejected(client):
    legacy = jwt.encode(
        {"sub": "testuser"}, auth.session_config.secret_key, algorithm="HS256"
    )
    assert _me(client, legacy).status_code == 401


def test_expired_cookie_is_rejected(client):
    import time

    token = issue_session_token(
        auth.session_config, "testuser", 0, now=time.time() - 13 * 3600
    )
    assert _me(client, token).status_code == 401


def test_ssvc_evidence_token_is_not_a_session(client):
    from mosa.ssvc_enrichment_services import sign_evidence

    evidence = sign_evidence({"value": "N", "source": "kev"})
    assert _me(client, evidence).status_code == 401


def test_logout_ends_every_session_of_the_user(client):
    first = _login(client).cookies["session_token"]
    second = _login(client).cookies["session_token"]
    assert _me(client, first).status_code == 200
    assert _me(client, second).status_code == 200

    client.cookies.clear()
    client.cookies.set("session_token", first)
    response = client.get("/auth/logout", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"].endswith("/login")
    [cleared] = _session_cookie_headers(response)
    assert "Max-Age=0" in cleared or 'session_token=""' in cleared

    assert _me(client, first).status_code == 401
    assert _me(client, second).status_code == 401

    fresh = _login(client).cookies["session_token"]
    assert _claims(fresh)["ver"] == 1
    assert _me(client, fresh).status_code == 200


def test_logout_with_a_revoked_cookie_does_not_end_newer_sessions(client):
    old = _login(client).cookies["session_token"]
    client.cookies.set("session_token", old)
    client.get("/auth/logout", follow_redirects=False)
    newer = _login(client).cookies["session_token"]

    client.cookies.clear()
    client.cookies.set("session_token", old)
    assert client.get("/auth/logout", follow_redirects=False).status_code == 307

    assert _me(client, newer).status_code == 200


def test_logout_without_cookie_still_redirects(client):
    client.cookies.clear()
    response = client.get("/auth/logout", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"].endswith("/login")


@pytest.mark.parametrize("failing", ["session_version", "revoke_sessions"])
def test_logout_says_so_when_the_sessions_cannot_be_ended(client, failing):
    import sqlite3

    token = _login(client).cookies["session_token"]
    client.cookies.set("session_token", token)
    with patch.object(
        auth.access_token_store,
        failing,
        side_effect=sqlite3.OperationalError("locked"),
    ):
        response = client.get("/auth/logout", follow_redirects=False)
    # Not a silent sign-out: the session would stay valid everywhere.
    assert response.status_code == 503
    assert "could not be ended" in response.json()["detail"]
    assert not _session_cookie_headers(response)
    assert _me(client, token).status_code == 200


def test_callback_reports_an_unreadable_session_store_as_unavailable(client):
    import sqlite3

    oidc_client = fake_oidc_client(token={"userinfo": {"sub": "alice"}})
    with patch("mosa.auth.get_oidc_client", return_value=oidc_client), patch.object(
        auth.access_token_store,
        "record_sign_in",
        side_effect=sqlite3.OperationalError("locked"),
    ):
        response = client.get("/auth/callback?code=code&state=state", follow_redirects=False)
    assert response.status_code == 503
    assert not _session_cookie_headers(response)


def test_revoking_reports_an_unwritable_session_store_as_unavailable(client):
    import sqlite3

    reviewer = _login(client, "rita").cookies["session_token"]
    with patch("mosa.auth.get_user_profile", return_value={"sysadmin": True}), patch.object(
        auth.access_token_store,
        "revoke_sessions",
        side_effect=sqlite3.OperationalError("locked"),
    ):
        response = _revoke(client, reviewer, "alice")
    assert response.status_code == 503


def _revoke(client, token, username, **kwargs):
    client.cookies.clear()
    client.cookies.set("session_token", token)
    return client.post(
        "/auth/sessions/revoke", json={"username": username}, **kwargs
    )


def test_sysadmin_revokes_another_users_sessions(client):
    alice = _login(client, "alice").cookies["session_token"]
    reviewer = _login(client, "rita").cookies["session_token"]

    with patch("mosa.auth.get_user_profile", return_value={"sysadmin": True}):
        response = _revoke(client, reviewer, "  alice ")

    assert response.status_code == 200
    assert response.json() == {"status": "revoked", "username": "alice"}
    assert not _session_cookie_headers(response)
    assert _me(client, alice).status_code == 401
    assert _me(client, reviewer).status_code == 200


def test_analyst_cannot_revoke_another_users_sessions(client):
    bob = _login(client, "bob").cookies["session_token"]
    analyst = _login(client, "ann").cookies["session_token"]

    with patch("mosa.auth.get_user_profile", return_value={"sysadmin": False}):
        response = _revoke(client, analyst, "bob")

    assert response.status_code == 403
    assert response.json()["detail"] == (
        "Only system administrators can revoke another user's sessions"
    )
    assert _me(client, bob).status_code == 200


def test_analyst_revokes_own_sessions_and_the_cookie_is_cleared(client):
    import time

    # Past half its lifetime, so authentication would renew it.
    analyst = issue_session_token(
        auth.session_config, "ann", 0, now=time.time() - 7 * 3600
    )

    with patch("mosa.auth.get_user_profile", return_value={"sysadmin": False}):
        response = _revoke(client, analyst, "ann")

    assert response.status_code == 200
    [cleared] = _session_cookie_headers(response)
    assert "Max-Age=0" in cleared or 'session_token=""' in cleared
    assert _me(client, analyst).status_code == 401


def test_access_token_cannot_revoke_sessions(client, monkeypatch):
    monkeypatch.setenv("MOSA_ACCESS_TOKENS_ENABLED", "true")
    _record, plain = auth.access_token_store.create(
        username="alice", name="agent", scopes=["read", "write"]
    )
    client.cookies.clear()
    response = client.post(
        "/auth/sessions/revoke",
        json={"username": "alice"},
        headers={"Authorization": f"Bearer {plain}"},
    )
    assert response.status_code == 403


@pytest.mark.parametrize("username", ["", "   ", "x" * 257])
def test_revoke_requires_a_username(client, username):
    token = _login(client).cookies["session_token"]
    assert _revoke(client, token, username).status_code == 422


def test_unauthenticated_revoke_is_rejected(client):
    client.cookies.clear()
    response = client.post("/auth/sessions/revoke", json={"username": "alice"})
    assert response.status_code == 401


def _refreshed(response):
    headers = _session_cookie_headers(response)
    assert len(headers) == 1
    return headers[0].split(";", 1)[0].split("=", 1)[1]


def test_session_past_half_its_lifetime_is_renewed(client):
    import time

    now = time.time()
    old = issue_session_token(auth.session_config, "testuser", 0, now=now - 7 * 3600)

    response = _me(client, old)

    assert response.status_code == 200
    claims = _claims(_refreshed(response))
    assert claims["ver"] == 0
    assert claims["sub"] == "testuser"
    assert abs(claims["iat"] - now) < 60
    assert claims["exp"] - claims["iat"] == 12 * 3600


def test_session_is_renewed_on_api_routes_too(client):
    import time

    old = issue_session_token(
        auth.session_config, "testuser", 0, now=time.time() - 7 * 3600
    )
    client.cookies.clear()
    client.cookies.set("session_token", old)

    response = client.get("/api/settings/tokens")

    assert response.status_code == 200
    assert _claims(_refreshed(response))["exp"] > _claims(old)["exp"]


def test_fresh_session_is_not_renewed(client):
    import time

    token = issue_session_token(
        auth.session_config, "testuser", 0, now=time.time() - 3600
    )
    response = _me(client, token)
    assert response.status_code == 200
    assert not _session_cookie_headers(response)


def test_session_version_lookup_failure_is_503_not_401(client):
    import sqlite3

    token = issue_session_token(auth.session_config, "testuser", 0)
    with patch.object(
        auth.access_token_store,
        "session_access",
        side_effect=sqlite3.OperationalError("disk I/O error"),
    ):
        response = _me(client, token)
    assert response.status_code == 503
    assert response.json()["detail"] == "Session check unavailable"


def test_sso_directory_tracks_email_by_subject(client, monkeypatch):
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "directory-admin")
    def login(subject, email=None):
        claims = {"sub": subject}
        if email:
            claims["email"] = email
        with patch("mosa.auth.get_oidc_client", return_value=fake_oidc_client(token={"userinfo": claims})):
            assert client.get("/auth/callback", follow_redirects=False).status_code == 307

    login("alice", "old@example.test")
    assert client.get("/api/settings/sso-users").status_code == 403
    login("alice", "new@example.test")
    login("alice")
    login("directory-admin")
    response = client.get("/api/settings/sso-users")
    assert response.status_code == 200
    assert response.json()["connected_users"] == []
    users = response.json()["users"]
    assert [row["username"] for row in users] == ["alice", "directory-admin"]
    assert users[0]["email"] == "new@example.test"
    assert users[0]["first_login_at"] < users[0]["last_login_at"]
    assert users[1]["email"] is None


@pytest.mark.parametrize("subject,expected", [("alice", "alice@example.test"), ("other", None)])
def test_email_from_userinfo_requires_the_same_subject(client, subject, expected):
    oidc = fake_oidc_client(token={"userinfo": {"sub": "alice"}, "access_token": "mock"})
    oidc.server_metadata = {"userinfo_endpoint": "https://idp.example.test/userinfo"}
    oidc.userinfo = AsyncMock(return_value={"sub": subject, "email": "alice@example.test"})
    with patch("mosa.auth.get_oidc_client", return_value=oidc):
        assert client.get("/auth/callback", follow_redirects=False).status_code == 307
    assert auth.access_token_store.signed_in_users()[0]["email"] == expected


def test_personal_profile_is_session_scoped_and_roles_stay_admin_managed(client, monkeypatch):
    subject = "personal-profile-test"
    client.cookies.set("session_token", issue_session_token(auth.session_config, subject, 0))
    monkeypatch.setattr(auth, "_profile_team_names", lambda: ["Core", "Inventory"])
    monkeypatch.setattr(auth, "get_user_profile", lambda user: {"role": "ANALYST", "sysadmin": False, "teams": ["Inventory"]})
    auth.access_token_store.record_sign_in(subject, "profile@example.test")
    assert client.get("/auth/profile").json()["email"] == "profile@example.test"
    assert client.put("/auth/profile/teams", json={"teams": ["Core"], "sysadmin": True}).status_code == 422
    assert client.put("/auth/profile/teams", json={"teams": ["Unknown"]}).status_code == 422
    assert client.put("/auth/profile/teams", json={"teams": ["Core"]}).status_code == 200
    assert client.get("/auth/me").json()["teams"] == ["Inventory"]
    assert client.get("/auth/me").json()["backlog_teams"] == ["Core"]
    assert client.put("/auth/profile/picture", content=b"bad").status_code == 422
    picture = client.put("/auth/profile/picture", content=b"\xff" * (96 * 96 * 4)).json()["picture_png"]
    assert picture.startswith("iVBOR")
    client.cookies.set("session_token", issue_session_token(auth.session_config, "other-account", 0))
    assert client.get("/auth/profile").json()["picture_png"] is None
    client.cookies.set("session_token", issue_session_token(auth.session_config, subject, 0))
    assert client.put("/auth/profile/teams", json={"teams": []}).status_code == 200
    assert client.get("/auth/me").json()["backlog_teams"] == []
    assert client.put("/auth/profile/teams", json={"teams": None}).status_code == 200
    assert client.get("/auth/profile").json()["backlog_teams"] is None
    assert client.get("/auth/profile").json()["picture_png"] == picture
    assert client.delete("/auth/profile/picture").status_code == 200
    assert client.get("/auth/profile").json()["picture_png"] is None


def test_assessment_emails_are_opt_in_and_session_only(client, monkeypatch, tmp_path):
    from mosa.access_token_services import TOKEN_PREFIX

    monkeypatch.setenv("USER_ROLES_PATH", str(tmp_path / "roles.json"))
    grant_access("reader")
    url = "/auth/assessment-emails"
    payload = {"usernames": ["reader", "reader (via triage)", "no-address", "missing-user"]}
    monkeypatch.delenv("MOSA_SHOW_ASSESSMENT_EMAILS", raising=False)
    auth.access_token_store.record_sign_in("reader", "reader@example.test")
    auth.access_token_store.record_sign_in("no-address", None)
    client.cookies.set("session_token", issue_session_token(auth.session_config, "reader", 0))
    assert client.post(url, json=payload).status_code == 403
    assert "show_assessment_emails" not in client.get("/auth/me").json()
    monkeypatch.setenv("MOSA_SHOW_ASSESSMENT_EMAILS", "true")
    assert client.get("/auth/me").json()["show_assessment_emails"] is True
    assert client.post(url, json=payload).json() == {
        "reader": "reader@example.test", "reader (via triage)": "reader@example.test",
    }
    assert client.post(url, json=payload, headers={"Authorization": f"Bearer {TOKEN_PREFIX}test"}).status_code == 403
    client.cookies.clear()
    assert client.post(url, json=payload).status_code == 401


def test_sysadmin_can_set_display_and_export_independently(client, monkeypatch, tmp_path):
    monkeypatch.setenv("USER_ROLES_PATH", str(tmp_path / "roles.json"))
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "policy-admin")
    url = "/api/settings/assessment-emails"
    payload = {"display": False, "export": True, "export_agent_label": False}
    client.cookies.set("session_token", issue_session_token(auth.session_config, "reader", 0))
    assert client.put(url, json=payload).status_code == 403
    client.cookies.set("session_token", issue_session_token(auth.session_config, "policy-admin", 0))
    assert client.put(url, json={"export": "true"}).status_code == 422
    assert client.put(url, json=payload).json() == payload
    loaded = client.get(url)
    assert loaded.json() == payload
    assert client.put(url, json=payload, headers={"If-Match": '"stale"'}).status_code == 412
    assert "show_assessment_emails" not in client.get("/auth/me").json()
    assert client.put(url, json={"display": True, "export": False}).status_code == 200
    assert client.get("/auth/me").json()["show_assessment_emails"] is True
