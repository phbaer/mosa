"""Access from identity provider groups (ADR 0042 step 2)."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.responses import RedirectResponse

from mosa import logic, user_access
from mosa.access_token_services import access_token_store
from tests.helpers import grant_access
from tests.test_user_access import ADMIN, _admin, _as, playground_sign_in, real_auth  # noqa: F401

CLAIM = "groups"


@pytest.fixture(autouse=True)
def groups_claim(monkeypatch):
    monkeypatch.setenv(user_access.GROUPS_CLAIM_ENV, CLAIM)


def _sign_in(client, subject: str, groups=None, *, userinfo=None) -> str:
    """Sign in with these ID token claims; ``userinfo`` is what UserInfo answers."""
    claims = {"sub": subject, "email": f"{subject}@example.test"}
    if groups is not None:
        claims[CLAIM] = groups
    oidc = MagicMock()
    oidc.authorize_redirect = AsyncMock(return_value=RedirectResponse("https://idp.example.test"))
    oidc.authorize_access_token = AsyncMock(return_value={"userinfo": claims, "access_token": "at"})
    oidc.server_metadata = {"userinfo_endpoint": "https://idp.example.test/userinfo"} if userinfo else {}
    oidc.userinfo = AsyncMock(return_value=userinfo or {})
    with patch("mosa.auth.get_oidc_client", return_value=oidc):
        response = client.get("/auth/callback?code=code&state=state", follow_redirects=False)
    assert response.status_code == 307
    client.cookies.clear()
    return response.cookies["session_token"]


def _grant_group(client, group: str, role: str = "ANALYST"):
    response = _admin(client).post("/api/settings/access/groups/grant", json={"group": group, "role": role})
    assert response.status_code == 200, response.text
    return response.json()


# --- reading the claim -------------------------------------------------------


@pytest.mark.parametrize(("value", "groups"), [
    (["staff", "ops", "staff", " ops "], ["ops", "staff"]),
    ("staff", ["staff"]),
    (["/mosa/analysts", "8c3f-1a"], ["/mosa/analysts", "8c3f-1a"]),
    ([1, None, "", "x" * (user_access.MAX_GROUP_LENGTH + 1), "kept"], ["kept"]),
    ({"not": "a list"}, []),
])
def test_the_claim_is_read_as_the_provider_sends_it(value, groups):
    assert user_access.groups_from_claims({CLAIM: value}, CLAIM) == groups


def test_a_missing_claim_is_none_and_a_long_list_is_bounded(monkeypatch):
    assert user_access.groups_from_claims({}, CLAIM) is None
    many = [f"g{index:05d}" for index in range(user_access.MAX_GROUPS + 5)]
    assert len(user_access.groups_from_claims({CLAIM: many}, CLAIM)) == user_access.MAX_GROUPS


def test_sign_in_stores_the_groups_and_replaces_them_next_time(client):
    _sign_in(client, "gina", ["staff", "ops"])
    assert access_token_store.user_groups()["gina"] == ["ops", "staff"]
    _sign_in(client, "gina", ["ops"])
    assert access_token_store.user_groups()["gina"] == ["ops"]
    # A provider that sends no claim at all leaves the user without groups.
    _sign_in(client, "gina")
    assert "gina" not in access_token_store.user_groups()


def test_groups_come_from_userinfo_when_the_identity_token_lacks_them(client):
    _sign_in(client, "uma", userinfo={"sub": "uma", CLAIM: ["staff"]})
    assert access_token_store.user_groups()["uma"] == ["staff"]
    # UserInfo for someone else is ignored.
    _sign_in(client, "vic", userinfo={"sub": "other", CLAIM: ["staff"]})
    assert "vic" not in access_token_store.user_groups()


def test_without_a_configured_claim_groups_are_neither_read_nor_used(client, monkeypatch):
    _sign_in(client, "gina", ["staff"])
    _grant_group(client, "staff")
    monkeypatch.delenv(user_access.GROUPS_CLAIM_ENV)
    token = _sign_in(client, "gina", ["ops"])
    # The stored groups are kept but grant nothing.
    assert access_token_store.user_groups()["gina"] == ["staff"]
    assert _as(client, token).get("/auth/me").json() == {"username": "gina", "access": "pending"}
    groups = _admin(client).get("/api/settings/access").json()["groups"]
    assert (groups["claim"], groups["by_user"], [grant["group"] for grant in groups["grants"]]) == (None, {}, ["staff"])


# --- what a group grants -------------------------------------------------------


def test_a_granted_group_admits_its_members_with_its_role(client):
    token = _sign_in(client, "gina", ["staff"])
    assert _as(client, token).get("/auth/me").json()["access"] == "pending"
    overview = _grant_group(client, "staff", "REVIEWER")
    assert overview["groups"]["grants"][0] | {"granted_at": None} == {
        "group": "staff", "role": "REVIEWER", "granted_by": ADMIN, "granted_at": None, "members": ["gina"],
    }
    me = _as(client, token).get("/auth/me").json()
    assert (me["access"], me["role"], me["sysadmin"]) == ("granted", "REVIEWER", False)
    assert _as(client, token).get("/api/projects").status_code != 403
    [entry] = _admin(client).get("/api/settings/access/audit", params={"subject": "group:staff"}).json()["entries"]
    assert (entry["actor"], entry["action"], entry["detail"]) == (ADMIN, "group_granted", {"group": "staff", "after": "REVIEWER"})


def test_the_highest_grant_wins_and_groups_never_grant_sysadmin(client, user_directory):
    grant_access("ann")
    grant_access("rex", role="REVIEWER")
    _sign_in(client, "ann", ["reviewers"])
    _sign_in(client, "rex", ["analysts"])
    _grant_group(client, "reviewers", "REVIEWER")
    _grant_group(client, "analysts", "ANALYST")
    assert logic.get_user_profile("ann")["role"] == "REVIEWER"
    assert logic.get_user_profile("rex")["role"] == "REVIEWER"
    assert not logic.get_user_profile("ann")["sysadmin"]
    refused = _admin(client).post("/api/settings/access/groups/grant", json={"group": "admins", "role": "SYSADMIN"})
    assert refused.status_code == 422


def test_a_block_overrides_a_group_grant(client):
    token = _sign_in(client, "gina", ["staff"])
    _grant_group(client, "staff")
    assert _admin(client).post("/api/settings/access/block",
                               json={"username": "gina", "reason": "Left"}).status_code == 200
    assert _as(client, token).get("/auth/me").status_code == 401
    fresh = _sign_in(client, "gina", ["staff"])
    assert _as(client, fresh).get("/auth/me").json()["access"] == "blocked"


def test_leaving_the_group_ends_access_at_the_next_sign_in(client):
    first = _sign_in(client, "gina", ["staff"])
    _grant_group(client, "staff")
    assert _as(client, first).get("/auth/me").json()["access"] == "granted"
    _sign_in(client, "gina", ["ops"])
    # Access is computed per request: the older session is refused as well.
    assert _as(client, first).get("/auth/me").json()["access"] == "pending"


def test_access_tokens_follow_group_access(client):
    _sign_in(client, "gina", ["staff"])
    assert not user_access.has_access(access_token_store, "gina")
    _grant_group(client, "staff")
    assert user_access.has_access(access_token_store, "gina")


# --- changing and removing a group grant ----------------------------------------


def test_removing_a_group_ends_the_sessions_of_the_members_it_alone_admitted(client, user_directory):
    grant_access("ann")
    only = _sign_in(client, "gina", ["staff"])
    listed = _sign_in(client, "ann", ["staff"])
    both = _sign_in(client, "otto", ["staff", "ops"])
    _grant_group(client, "staff")
    _grant_group(client, "ops")

    overview = _admin(client).post("/api/settings/access/groups/remove", json={"group": "staff"}).json()
    assert [grant["group"] for grant in overview["groups"]["grants"]] == ["ops"]
    assert _as(client, only).get("/auth/me").status_code == 401
    assert _as(client, listed).get("/auth/me").json()["access"] == "granted"
    assert _as(client, both).get("/auth/me").json()["access"] == "granted"
    entry = _admin(client).get("/api/settings/access/audit", params={"subject": "group:staff"}).json()["entries"][0]
    assert (entry["action"], entry["detail"]) == (
        "group_removed", {"group": "staff", "before": "ANALYST", "ended_sessions": ["gina"]},
    )
    assert client.post("/api/settings/access/groups/remove", json={"group": "staff"}).status_code == 404


def test_changing_a_groups_role_is_recorded_and_granting_it_again_is_no_change(client):
    token = _sign_in(client, "gina", ["staff"])
    _grant_group(client, "staff", "REVIEWER")
    _grant_group(client, "staff", "ANALYST")
    _grant_group(client, "staff", "ANALYST")
    actions = [entry["action"] for entry in
               _admin(client).get("/api/settings/access/audit", params={"subject": "group:staff"}).json()["entries"]]
    assert actions == ["group_changed", "group_granted"]
    me = _as(client, token).get("/auth/me").json()
    assert (me["access"], me["role"]) == ("granted", "ANALYST")


def test_removing_a_directory_entry_keeps_the_sessions_of_a_user_a_group_admits(client, user_directory):
    grant_access("ann")
    token = _sign_in(client, "ann", ["staff"])
    _grant_group(client, "staff")
    assert _admin(client).put("/api/settings/roles", json={}).status_code == 200
    assert _as(client, token).get("/auth/me").json()["access"] == "granted"


def test_only_sysadmins_manage_groups(client, user_directory):
    grant_access("ann")
    token = _sign_in(client, "ann", ["staff"])
    for path, body in (("grant", {"group": "staff", "role": "ANALYST"}), ("remove", {"group": "staff"})):
        assert _as(client, token).post(f"/api/settings/access/groups/{path}", json=body).status_code == 403


# --- what a sysadmin sees ---------------------------------------------------------


def test_pending_users_show_their_groups_and_group_members_are_not_pending(client):
    _sign_in(client, "gina", ["staff"])
    _sign_in(client, "otto", ["ops"])
    overview = _admin(client).get("/api/settings/access").json()
    assert {user["username"]: user["groups"] for user in overview["pending"]} == {"gina": ["staff"], "otto": ["ops"]}
    assert overview["groups"]["claim"] == CLAIM
    assert overview["groups"]["seen"] == [{"group": "ops", "members": 1}, {"group": "staff", "members": 1}]

    overview = _grant_group(client, "staff")
    assert [user["username"] for user in overview["pending"]] == ["otto"]
    assert overview["groups"]["by_user"] == {"gina": {"role": "ANALYST", "groups": ["staff"]}}


def test_the_playground_new_user_gets_in_once_their_group_is_granted(client):
    """The local stack's mock sign-in sends groups (test_setup/README.md)."""
    token = playground_sign_in(client, "newcomer")
    assert _as(client, token).get("/auth/me").json()["access"] == "pending"
    overview = _admin(client).get("/api/settings/access").json()
    assert overview["pending"][0]["groups"] == ["mosa-newcomers"]
    _grant_group(client, "mosa-newcomers")
    me = _as(client, token).get("/auth/me").json()
    assert (me["access"], me["role"]) == ("granted", "ANALYST")
