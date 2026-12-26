import json
from unittest.mock import mock_open, patch

import pytest

from mosa import auth, main


def _as_user(name):
    # /auth/me also admits users without access, through its own dependency.
    main.app.dependency_overrides[main.get_current_user] = lambda: name
    main.app.dependency_overrides[auth.get_user_without_access] = lambda: name


# Override auth
@pytest.fixture(autouse=True)
def override_auth():
    _as_user("testuser")
    yield
    main.app.dependency_overrides = {}


def test_missing_directory_grants_no_privileges(client, monkeypatch, tmp_path):
    monkeypatch.setenv("USER_ROLES_PATH", str(tmp_path / "missing"))
    assert client.get("/api/settings/roles").status_code == 403
    assert client.get("/auth/me").json() == {
        "username": "testuser", "access": "granted", "role": "ANALYST", "teams": [], "sysadmin": False,
    }


def test_admin_can_assign_independent_permissions(client, monkeypatch, tmp_path):
    monkeypatch.setenv("USER_ROLES_PATH", str(tmp_path / "roles.json"))
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "testuser")
    directory = {
        "manager": {"sysadmin": True, "teams": ["Inventory"]},
        "reviewer": "REVIEWER",
    }
    assert client.put("/api/settings/roles", json=directory).json()["status"] == "success"
    _as_user("manager")
    assert client.get("/api/settings/roles").json() == directory
    assert client.get("/auth/me").json() == {
        "username": "manager", "access": "granted", "sysadmin": True, "role": "ANALYST", "teams": ["Inventory"],
    }
    _as_user("reviewer")
    assert client.get("/auth/me").json()["role"] == "REVIEWER"
    assert client.put("/api/settings/roles", json={}).status_code == 403


def test_roles_empty_file_defaults_analyst(client):
    # Mock os.path.exists to true, and open to return {}
    with patch("os.path.exists", return_value=True):
        with patch("builtins.open", mock_open(read_data="{}")):
            # If file empty, unmapped user (testuser) should be ANALYST
            resp = client.get("/auth/me")
            assert resp.status_code == 200
            assert resp.json()["role"] == "ANALYST"


def test_roles_corrupted_file_defaults_empty(client):
    # Mock os.path.exists to true, and open to raise Exception or return bad json
    with patch("os.path.exists", return_value=True):
        with patch("builtins.open", mock_open(read_data="{invalid_json")):
            with patch("json.load", side_effect=Exception("JSON Decode Error")):
                # load_user_roles returns {} on exception
                # get_user_role returns ANALYST
                resp = client.get("/auth/me")
                assert resp.json()["role"] == "ANALYST"


def test_stale_user_edits_are_rejected(client, monkeypatch, tmp_path):
    monkeypatch.setenv("USER_ROLES_PATH", str(tmp_path / "roles.json"))
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "testuser")
    endpoint = "/api/settings/roles"
    revision = client.get(endpoint).headers["etag"]
    assert client.put(endpoint, json={"alice": "REVIEWER"}, headers={"If-Match": revision}).json()["status"] == "success"
    assert client.put(endpoint, json={}, headers={"If-Match": revision}).status_code == 412
    assert client.get(endpoint).json() == {"alice": "REVIEWER"}


# --- automation users (ADR 0025) ---------------------------------------------


def test_an_automation_user_is_marked_in_the_directory_and_never_a_sysadmin(monkeypatch, tmp_path):
    from mosa.logic import automation_users, get_user_profile, is_automation_user

    directory = {
        "ci-shop": {"automation": True},
        "ci-off": {"automation": False},
        "truthy": {"automation": "yes"},
        "operator": {"automation": True},
        "both": {"automation": True, "sysadmin": True},
        "rita": "REVIEWER",
    }
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "operator")
    assert automation_users(directory) == ["ci-shop"]
    assert is_automation_user("unlisted", directory) is False
    # Marking the bootstrap administrator does not close the operator's way in.
    assert get_user_profile("operator", directory)["sysadmin"] is True
    # The profile of an automation user grants nothing.
    assert get_user_profile("ci-shop", directory) == {"role": "ANALYST", "sysadmin": False, "teams": []}
    # Without a directory given, the one on disk is read: here there is none.
    monkeypatch.setenv("USER_ROLES_PATH", str(tmp_path / "user_roles.json"))
    assert automation_users(None) == [] and automation_users({}) == []


def test_known_users_are_people(client, monkeypatch, tmp_path):
    import json

    path = tmp_path / "roles.json"
    path.write_text(json.dumps({"rita": "REVIEWER", "ci-shop": {"automation": True}}))
    monkeypatch.setenv("USER_ROLES_PATH", str(path))
    assert client.get("/api/known-users").json() == ["rita"]


@pytest.mark.parametrize("url,read,variable,first,second", [
    ("/api/settings/mapping", "/api/settings/mapping/teams", "TEAM_MAPPING_PATH", {"lib-a": "A"}, {"lib-b": "B"}),
    ("/api/settings/team-groups", None, "TEAM_GROUPS_PATH", {"core": {"teams": ["A"], "groups": []}}, {}),
    ("/api/settings/rescore-rules", None, "RESCORE_RULES_PATH", {"transitions": []}, None),
])
def test_a_settings_save_on_top_of_a_newer_one_is_refused(
    client, monkeypatch, tmp_path, url, read, variable, first, second,
):
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "testuser")
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(first))
    monkeypatch.setenv(variable, str(path))
    revision = client.get(read or url).headers["etag"]
    changed = first if second is None else second
    if second is None:  # Somebody else's save, made outside this process.
        path.write_text(json.dumps({"transitions": [], "metric_rules": {}}))
        assert client.get(read or url).headers["etag"] != revision
    else:
        # A proxy that compresses the answer marks the revision as weak.
        saved = client.put(url, json=changed, headers={"If-Match": f"W/{revision}"})
        assert saved.json()["status"] == "success", saved.text
    before = path.read_text()
    refused = client.put(url, json=first, headers={"If-Match": revision})
    assert refused.status_code == 412
    assert "Reload before saving" in refused.json()["detail"]
    assert path.read_text() == before


# --- files that cannot be read -----------------------------------------------

BROKEN = '{"alice": "REVIEWER", "bob": "ANALYST",}'


@pytest.mark.parametrize("url,read,variable,payload", [
    ("/api/settings/roles", None, "USER_ROLES_PATH", {"carol": "ANALYST"}),
    ("/api/settings/mapping", "/api/settings/mapping/teams", "TEAM_MAPPING_PATH", {"lib-a": "A"}),
    ("/api/settings/team-groups", None, "TEAM_GROUPS_PATH", {}),
    ("/api/settings/rescore-rules", None, "RESCORE_RULES_PATH", {"transitions": [], "metric_rules": {}}),
])
def test_an_unreadable_settings_file_is_reported_and_kept(client, monkeypatch, tmp_path, url, read, variable, payload):
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "testuser")
    path = tmp_path / "settings.json"
    path.write_text(BROKEN)
    monkeypatch.setenv(variable, str(path))
    for response in (client.get(read or url), client.put(url, json=payload)):
        assert response.status_code == 409, response.text
        assert "cannot be read" in response.json()["detail"]
        assert "line 1" in response.json()["detail"]
        assert str(tmp_path) not in response.json()["detail"]
    assert path.read_text() == BROKEN


def test_granting_access_keeps_an_unreadable_directory(client, monkeypatch, tmp_path):
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "testuser")
    main.app.dependency_overrides[auth.get_session_user] = lambda: "testuser"
    path = tmp_path / "roles.json"
    path.write_text(BROKEN)
    monkeypatch.setenv("USER_ROLES_PATH", str(path))
    response = client.post("/api/settings/access/grant", json={"username": "carol", "role": "ANALYST"})
    assert response.status_code == 409
    assert path.read_text() == BROKEN


def test_uploading_a_complete_directory_repairs_it(client, monkeypatch, tmp_path):
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "testuser")
    path = tmp_path / "roles.json"
    path.write_text(BROKEN)
    monkeypatch.setenv("USER_ROLES_PATH", str(path))
    fixed = b'{"alice": "REVIEWER", "bob": "ANALYST"}'
    response = client.post("/api/settings/roles", files={"file": ("roles.json", fixed, "application/json")})
    assert response.json()["status"] == "success", response.text
    assert client.get("/api/settings/roles").json() == {"alice": "REVIEWER", "bob": "ANALYST"}
