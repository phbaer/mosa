"""Access to mosa for assigned users only (ADR 0042)."""

import json
import re
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.responses import RedirectResponse
from fastapi.routing import APIRoute, iter_route_contexts

from mosa import auth, user_access
from mosa.access_token_services import access_token_store
from mosa.main import app, get_current_user
from mosa.session_services import issue_session_token
from test_setup import mock_dt
from tests.helpers import grant_access
from tests.test_auth import build_mock_oidc_client

ADMIN = "root-admin"


@pytest.fixture(autouse=True)
def real_auth(monkeypatch, user_directory):
    auth._create_oidc_client.cache_clear()
    app.dependency_overrides.pop(get_current_user, None)
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", ADMIN)
    monkeypatch.setenv("MOSA_ACCESS_TOKENS_ENABLED", "true")
    monkeypatch.delenv(user_access.ACCESS_MODE_ENV, raising=False)
    with patch("mosa.auth.auth_settings.DEV_DISABLE_AUTH", False):
        yield
    auth._create_oidc_client.cache_clear()


def _sign_in(client, subject: str) -> str:
    oidc = MagicMock()
    oidc.authorize_redirect = AsyncMock(return_value=RedirectResponse("https://idp.example.test"))
    oidc.authorize_access_token = AsyncMock(return_value={"userinfo": {"sub": subject, "email": f"{subject}@example.test"}})
    oidc.server_metadata = {}
    with patch("mosa.auth.get_oidc_client", return_value=oidc):
        response = client.get("/auth/callback?code=code&state=state", follow_redirects=False)
    assert response.status_code == 307
    client.cookies.clear()
    return response.cookies["session_token"]


def _as(client, token: str):
    client.cookies.clear()
    client.cookies.set("session_token", token)
    return client


def _admin(client):
    return _as(client, issue_session_token(auth.session_config, ADMIN, access_token_store.session_version(ADMIN)))


def _directory(path):
    return json.loads(path.read_text()) if path.exists() else {}


# --- the access check --------------------------------------------------------


def test_a_user_without_a_grant_signs_in_and_waits(client):
    token = _sign_in(client, "newcomer")
    me = _as(client, token).get("/auth/me")
    assert me.json() == {"username": "newcomer", "access": "pending"}
    refused = client.get("/api/projects")
    assert refused.status_code == 403
    assert refused.headers["x-mosa-access"] == "pending"
    # The sign-in is recorded, so a sysadmin can see who asked.
    assert [user["username"] for user in access_token_store.signed_in_users()] == ["newcomer"]


def _concrete(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "x", path)


def test_a_pending_user_gets_403_from_every_route_that_needs_a_user(client):
    """Every registered route answers a pending user as it answers someone
    signed out, or refuses with 403: only /auth/me tells them more.
    tests/test_route_authentication.py checks the same from the routes'
    dependencies."""
    pending = _sign_in(client, "newcomer")
    # The sign-in flow itself talks to the identity provider.
    skipped = {"/auth/login", "/auth/callback", "/auth/logout"}
    checked = 0
    for context in iter_route_contexts(app.routes):
        if not isinstance(context.original_route, APIRoute) or context.path in skipped:
            continue
        for method in sorted((context.methods or set()) - {"HEAD", "OPTIONS"}):
            path = _concrete(context.path)
            client.cookies.clear()
            anonymous = client.request(method, path, follow_redirects=False).status_code
            waiting = _as(client, pending).request(method, path, follow_redirects=False).status_code
            if context.path == "/auth/me":
                assert waiting == 200
                continue
            assert waiting in (anonymous, 403), (method, context.path, anonymous, waiting)
            if anonymous == 401:
                assert waiting == 403, (method, context.path)
                checked += 1
    assert checked > 100


def test_access_is_computed_on_every_request_from_the_directory(client, user_directory):
    token = _sign_in(client, "ann")
    assert _as(client, token).get("/api/projects").status_code == 403
    grant_access("ann", role="REVIEWER")
    me = client.get("/auth/me").json()
    assert (me["access"], me["role"]) == ("granted", "REVIEWER")
    assert client.get("/api/projects").status_code != 403


def test_the_bootstrap_sysadmin_always_has_access(client):
    token = _sign_in(client, ADMIN)
    me = _as(client, token).get("/auth/me").json()
    assert (me["access"], me["sysadmin"]) == ("granted", True)


def test_open_mode_restores_that_every_signed_in_user_is_an_analyst(client, monkeypatch):
    monkeypatch.setenv(user_access.ACCESS_MODE_ENV, "open")
    token = _sign_in(client, "anyone")
    me = _as(client, token).get("/auth/me").json()
    assert (me["access"], me["role"]) == ("granted", "ANALYST")
    assert _admin(client).get("/api/settings/system").json()["access_mode"] == "open"


def test_an_unknown_access_mode_is_refused(monkeypatch):
    monkeypatch.setenv(user_access.ACCESS_MODE_ENV, "everyone")
    with pytest.raises(ValueError, match="MOSA_ACCESS_MODE"):
        user_access.access_mode()


# --- grants and removals -----------------------------------------------------


def test_a_sysadmin_grants_a_pending_user_and_it_is_recorded(client, user_directory):
    token = _sign_in(client, "newcomer")
    overview = _admin(client).get("/api/settings/access").json()
    assert overview["mode"] == "assigned"
    assert [user["username"] for user in overview["pending"]] == ["newcomer"]
    assert overview["pending"][0]["email"] == "newcomer@example.test"

    granted = client.post("/api/settings/access/grant", json={"username": "newcomer", "role": "REVIEWER"})
    assert granted.status_code == 200
    assert granted.json()["pending"] == []
    assert _directory(user_directory)["newcomer"] == {"role": "REVIEWER"}
    assert client.post("/api/settings/access/grant", json={"username": "newcomer"}).status_code == 409
    [entry] = client.get("/api/settings/access/audit", params={"subject": "newcomer"}).json()["entries"]
    assert (entry["actor"], entry["action"], entry["detail"]["after"]["role"]) == (ADMIN, "granted", "REVIEWER")
    assert _as(client, token).get("/auth/me").json()["role"] == "REVIEWER"


def test_a_user_can_be_granted_before_the_first_sign_in(client, user_directory):
    grant_access("future")
    token = _sign_in(client, "future")
    assert _as(client, token).get("/auth/me").json()["access"] == "granted"


def test_removing_a_grant_ends_the_users_sessions_at_once(client, user_directory):
    grant_access("ann", "bob")
    ann = _sign_in(client, "ann")
    response = _admin(client).put("/api/settings/roles", json={"bob": {"role": "ANALYST"}})
    assert response.json()["status"] == "success"
    assert _as(client, ann).get("/auth/me").status_code == 401
    # Signing in again leads to the pending page.
    again = _sign_in(client, "ann")
    assert _as(client, again).get("/auth/me").json()["access"] == "pending"
    actions = [(entry["action"], entry["subject"]) for entry in
               _admin(client).get("/api/settings/access/audit").json()["entries"]]
    assert ("removed", "ann") in actions


def test_a_role_change_is_recorded_without_ending_sessions(client, user_directory):
    grant_access("ann")
    ann = _sign_in(client, "ann")
    _admin(client).put("/api/settings/roles", json={"ann": {"role": "REVIEWER"}})
    assert _as(client, ann).get("/auth/me").json()["role"] == "REVIEWER"
    [entry] = _admin(client).get("/api/settings/access/audit", params={"subject": "ann"}).json()["entries"]
    assert entry["action"] == "changed"
    assert (entry["detail"]["before"]["role"], entry["detail"]["after"]["role"]) == ("ANALYST", "REVIEWER")


def test_a_sysadmin_cannot_remove_their_own_access(client, user_directory):
    grant_access("second-admin")
    user_directory.write_text(json.dumps({"second-admin": {"sysadmin": True}, "ann": "ANALYST"}))
    token = issue_session_token(auth.session_config, "second-admin", 0)
    response = _as(client, token).put("/api/settings/roles", json={"ann": "ANALYST"})
    assert response.status_code == 422
    assert "second-admin" in _directory(user_directory)


def test_an_uploaded_directory_is_recorded_too(client, user_directory):
    grant_access("ann")
    ann = _sign_in(client, "ann")
    files = {"file": ("user_roles.json", json.dumps({"bob": "REVIEWER"}), "application/json")}
    assert _admin(client).post("/api/settings/roles", files=files).json()["status"] == "success"
    assert _as(client, ann).get("/auth/me").status_code == 401
    actions = {(entry["action"], entry["subject"]) for entry in
               _admin(client).get("/api/settings/access/audit").json()["entries"]}
    assert {("removed", "ann"), ("granted", "bob")} <= actions


# --- blocking ----------------------------------------------------------------


def test_a_block_overrides_the_grant_and_ends_sessions(client, user_directory):
    grant_access("mallory")
    session = _sign_in(client, "mallory")
    _record, plain = access_token_store.create(username="mallory", name="agent", scopes=["read"])
    blocked = _admin(client).post("/api/settings/access/block", json={"username": "mallory", "reason": "  Left   the team "})
    assert blocked.status_code == 200
    assert blocked.json()["blocked"]["mallory"]["reason"] == "Left the team"
    assert _as(client, session).get("/auth/me").status_code == 401
    client.cookies.clear()
    assert client.get("/api/projects", headers={"Authorization": f"Bearer {plain}"}).status_code == 403

    # Signing in again shows that the access is blocked, and nothing else.
    again = _sign_in(client, "mallory")
    assert _as(client, again).get("/auth/me").json() == {"username": "mallory", "access": "blocked"}
    assert client.get("/api/projects").headers["x-mosa-access"] == "blocked"

    assert _admin(client).post("/api/settings/access/unblock", json={"username": "mallory"}).status_code == 200
    assert _as(client, again).get("/auth/me").json()["access"] == "granted"
    actions = [entry["action"] for entry in
               _admin(client).get("/api/settings/access/audit", params={"subject": "mallory"}).json()["entries"]]
    assert actions[:2] == ["unblocked", "blocked"]


def test_neither_the_bootstrap_sysadmin_nor_oneself_can_be_blocked(client, monkeypatch, user_directory):
    user_directory.write_text(json.dumps({"second-admin": {"sysadmin": True}}))
    token = issue_session_token(auth.session_config, "second-admin", 0)
    own = _as(client, token).post("/api/settings/access/block", json={"username": "second-admin", "reason": "test"})
    assert own.status_code == 422
    operator = client.post("/api/settings/access/block", json={"username": ADMIN, "reason": "test"})
    assert operator.status_code == 422
    assert access_token_store.blocks() == {}


def test_a_block_needs_a_reason_and_only_sysadmins_block(client):
    grant_access("ann")
    assert _admin(client).post("/api/settings/access/block", json={"username": "ann", "reason": " "}).status_code == 422
    token = _sign_in(client, "ann")
    assert _as(client, token).post("/api/settings/access/block", json={"username": "bob", "reason": "x"}).status_code == 403


# --- access tokens -----------------------------------------------------------


def test_access_tokens_follow_their_owner(client, user_directory):
    grant_access("alice")
    _record, plain = access_token_store.create(username="alice", name="agent", scopes=["read"])
    headers = {"Authorization": f"Bearer {plain}"}
    client.cookies.clear()
    assert client.get("/auth/me", headers=headers).status_code == 200
    user_directory.write_text("{}")
    refused = client.get("/auth/me", headers=headers)
    assert refused.status_code == 403
    assert refused.json()["detail"] == "The owner of this access token has no access to mosa"


def test_mcp_tokens_follow_their_owner(client, user_directory):
    grant_access("alice")
    _record, plain = access_token_store.create(username="alice", name="agent", scopes=["read"])
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    headers = {"Authorization": f"Bearer {plain}", "Accept": "application/json, text/event-stream"}
    client.cookies.clear()
    assert client.post("/mcp", json=body, headers=headers).status_code == 200
    user_directory.write_text("{}")
    assert client.post("/mcp", json=body, headers=headers).status_code == 403


# --- pending users -----------------------------------------------------------


def test_a_dismissed_user_returns_after_the_next_sign_in(client):
    _sign_in(client, "newcomer")
    _sign_in(client, "other")
    dismissed = _admin(client).post("/api/settings/access/dismiss", json={"username": "newcomer"}).json()
    assert [user["username"] for user in dismissed["pending"]] == ["other"]
    _sign_in(client, "newcomer")
    pending = _admin(client).get("/api/settings/access").json()["pending"]
    assert [user["username"] for user in pending] == ["newcomer", "other"]
    # Repeated sign-ins do not create repeated entries.
    assert len(access_token_store.signed_in_users()) == 2


def test_only_sysadmins_see_the_access_overview(client):
    grant_access("ann")
    token = _sign_in(client, "ann")
    assert _as(client, token).get("/api/settings/access").status_code == 403
    assert client.get("/api/settings/access/audit").status_code == 403


# --- the upgrade -------------------------------------------------------------


def test_the_upgrade_grants_every_user_who_signed_in_before(user_directory):
    user_directory.write_text(json.dumps({"rita": "REVIEWER", "ci": {"automation": True}}))
    for name in ("alice", "rita"):
        access_token_store.record_sign_in(name, None)

    assert user_access.grant_existing_users(access_token_store) == ["alice"]
    assert _directory(user_directory) == {"rita": "REVIEWER", "ci": {"automation": True}, "alice": {"role": "ANALYST"}}
    # Once: a user removed afterwards is not granted again at the next start.
    user_directory.write_text(json.dumps({"rita": "REVIEWER"}))
    assert user_access.grant_existing_users(access_token_store) is None
    assert "alice" not in _directory(user_directory)
    [entry] = access_token_store.list_access_audit()
    assert (entry["actor"], entry["action"], entry["detail"]) == ("environment", "upgrade_grant", {"granted": ["alice"]})


def test_the_upgrade_waits_for_a_directory_it_cannot_read(user_directory):
    user_directory.write_text("not json")
    access_token_store.record_sign_in("alice", None)
    assert user_access.grant_existing_users(access_token_store) is None
    assert not access_token_store.has_access_audit(user_access.UPGRADE_ACTION)
    user_directory.write_text("{}")
    assert user_access.grant_existing_users(access_token_store) == ["alice"]


def test_a_change_of_the_access_mode_is_recorded(monkeypatch):
    user_access.record_mode(access_token_store)
    user_access.record_mode(access_token_store)
    monkeypatch.setenv(user_access.ACCESS_MODE_ENV, "open")
    user_access.record_mode(access_token_store)
    entries = [entry["detail"] for entry in access_token_store.list_access_audit()]
    assert entries == [{"mode": "open", "previous": "assigned"}, {"mode": "assigned", "previous": None}]


def test_directory_changes_only_end_sessions_of_users_who_lose_access():
    before = {"ann": "ANALYST", "bob": "REVIEWER"}
    after = {"bob": "ANALYST", "cid": "ANALYST"}
    changes, revoke = user_access.directory_changes(before, after, mode="assigned")
    assert [(change["action"], change["subject"]) for change in changes] == [
        ("removed", "ann"), ("changed", "bob"), ("granted", "cid"),
    ]
    assert revoke == ["ann"]
    assert user_access.directory_changes(before, after, mode="open")[1] == []


def playground_sign_in(client, username: str) -> str:
    """Sign in as a mock user of the local stack, through the mock identity
    provider itself; returns the session token."""
    redirect_uri = "https://testserver/auth/callback"
    with (
        patch.object(auth.auth_settings, "OIDC_REDIRECT_URI", redirect_uri),
        patch.object(auth.auth_settings, "FRONTEND_URL", "https://testserver"),
        patch("mosa.auth.get_oidc_client", return_value=build_mock_oidc_client()),
    ):
        login = client.get("/auth/login", follow_redirects=False)
        params = {key: values[0] for key, values in parse_qs(urlparse(login.headers["location"]).query).items()}
        provider = client.__class__(mock_dt.app, base_url="https://mock-oidc")
        assert f'value="{username}"' in provider.get("/auth/authorize", params=params).text
        chosen = provider.post(
            "/auth/authorize",
            data={
                "username": username,
                **{key: params[key] for key in ("redirect_uri", "client_id", "state", "nonce", "code_challenge", "code_challenge_method")},
            },
            follow_redirects=False,
        )
        callback = urlparse(chosen.headers["location"])
        signed_in = client.get(f"{callback.path}?{callback.query}", follow_redirects=False)
    assert signed_in.status_code == 307
    return signed_in.cookies["session_token"]


def test_the_playground_new_user_waits_until_the_sysadmin_grants_them(client, user_directory):
    """The local stack's "Continue as a new user" (test_setup/README.md)."""
    token = playground_sign_in(client, "newcomer")

    assert _as(client, token).get("/auth/me").json() == {"username": "newcomer", "access": "pending"}
    assert client.get("/api/projects").headers["x-mosa-access"] == "pending"

    pending = _admin(client).get("/api/settings/access").json()["pending"]
    assert [(user["username"], user["email"]) for user in pending] == [("newcomer", "newcomer@example.test")]
    assert client.post("/api/settings/access/grant", json={"username": "newcomer", "role": "ANALYST"}).status_code == 200

    # The same session gets in: no second sign-in.
    me = _as(client, token).get("/auth/me").json()
    assert (me["access"], me["role"]) == ("granted", "ANALYST")
    assert _directory(user_directory) == {"newcomer": {"role": "ANALYST"}}
