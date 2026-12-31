import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from mosa import main
from mosa.access_token_services import (
    MAX_ACTIVE_TOKENS_PER_USER,
    AccessTokenError,
    AccessTokenStore,
    access_token_store,
    forwardable_bearer,
    sbom_upload_scope,
)
from tests.helpers import grant_access


@pytest.fixture(autouse=True)
def _granted_users(user_directory):
    # The users these tests sign in as may use mosa (ADR 0042).
    grant_access("alice", "bob", "a", "b")


@pytest.fixture
def store(tmp_path):
    return AccessTokenStore(str(tmp_path / "tokens.sqlite"))


@pytest.fixture
def enabled(monkeypatch):
    monkeypatch.setenv("MOSA_ACCESS_TOKENS_ENABLED", "true")


@pytest.fixture
def session(client):
    main.app.dependency_overrides[main.get_session_user] = lambda: "alice"
    yield client


def _bearer(plain):
    return {"Authorization": f"Bearer {plain}"}


# --- store ---------------------------------------------------------------


def test_create_returns_plain_value_once_and_stores_only_a_digest(store):
    record, plain = store.create(username="alice", name="  my   agent ", scopes=["read"])

    assert plain.startswith("mosa_pat_")
    assert record.name == "my agent"
    assert record.scopes == ("read",)
    assert plain.encode() not in Path(store.path).read_bytes()
    assert store.verify(plain).token_id == record.token_id
    assert [t.token_id for t in store.list_for_user("alice")] == [record.token_id]
    assert store.list_for_user("bob") == []


def test_session_version_starts_at_zero_and_revocation_raises_it(store):
    assert store.session_version("alice") == 0

    assert store.revoke_sessions("alice") == 1
    assert store.revoke_sessions("alice") == 2
    assert store.session_version("alice") == 2
    assert store.session_version("bob") == 0


def test_session_version_persists_across_store_instances(tmp_path):
    path = str(tmp_path / "tokens.sqlite")
    AccessTokenStore(path).revoke_sessions("alice")

    assert AccessTokenStore(path).session_version("alice") == 1


def test_session_version_migration_applies_to_a_database_with_only_the_first(
    tmp_path,
):
    import sqlite3
    from contextlib import closing

    from mosa.access_token_services import get_access_token_migrations_path
    from mosa.sqlite_migration_services import run_sqlite_migrations

    path = tmp_path / "tokens.sqlite"
    only_first = tmp_path / "migrations"
    only_first.mkdir()
    (only_first / "0001_initial.sql").write_text(
        (get_access_token_migrations_path() / "0001_initial.sql").read_text()
    )
    with closing(sqlite3.connect(path)) as connection:
        run_sqlite_migrations(
            connection, namespace="access_tokens", migrations_path=only_first
        )
        connection.commit()
    legacy = AccessTokenStore(str(path))
    with closing(sqlite3.connect(path)) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert "session_versions" not in tables

    assert legacy.session_version("alice") == 0
    assert legacy.revoke_sessions("alice") == 1


def test_write_scope_implies_read(store):
    record, _plain = store.create(username="alice", name="a", scopes=["write"])
    assert record.scopes == ("read", "write")


def test_upload_scope_grants_no_read(store):
    scope = sbom_upload_scope("shop", "app@1")
    record, _plain = store.create(username="ci", name="ci", scopes=[scope])
    assert record.scopes == (scope,)
    assert record.has_scope("read") is False
    assert record.sbom_roots("shop") == {"app@1"}
    assert not record.sbom_roots("other")


def test_upload_scope_is_per_project_and_keeps_case(store):
    record, _plain = store.create(username="ci", name="ci", scopes=["read", sbom_upload_scope("Shop-API", "app@1")])
    assert record.sbom_roots("Shop-API") == {"app@1"}
    assert not record.sbom_roots("shop-api")


def test_a_grant_for_every_version_is_kept_apart_from_an_exact_one(store):
    scopes = [sbom_upload_scope("shop", "app", any_version=True), sbom_upload_scope("shop", "web@1")]
    _record, plain = store.create(username="ci", name="ci", scopes=scopes)
    record = store.verify(plain)
    assert record.sbom_root_identities("shop") == {"app"} and record.sbom_roots("shop") == {"web@1"}
    assert not record.sbom_root_identities("other")
    assert sorted(record.public()["sbom_grants"], key=str) == [
        {"project": "shop", "root": "app"}, {"project": "shop", "root_key": "web@1"},
    ]


def test_legacy_upload_scope_has_no_root_binding(store):
    record, _plain = store.create(username="ci", name="ci", scopes=['sbom:upload:["shop","app@1"]'])
    assert not record.sbom_roots("shop")


@pytest.mark.parametrize("scope", [
    "sbom:upload", "sbom:upload:", "sbom:upload:   ", "sbom:upload:a/b", "sbom:upload:..", "sbom:upload:a\tb",
    "sbom:upload:" + "x" * 201,
])
def test_upload_scope_needs_one_valid_project_name(store, scope):
    with pytest.raises(AccessTokenError):
        store.create(username="ci", name="ci", scopes=[scope])


@pytest.mark.parametrize("project", ["Shop API", "Prüfstand  2 \"beta\"", "back\\slash", "x" * 200])
def test_upload_scope_names_any_project_a_direct_project_can_have(store, project):
    scope = sbom_upload_scope(project, "app@1")
    record, plain = store.create(username="ci", name="ci", scopes=[scope, "read"])
    assert record.scopes == ("read", scope)
    # Read back from the database, not from the record that create() built.
    assert store.verify(plain).sbom_roots(project) == {"app@1"}
    assert store.list_for_user("ci")[0].scopes == record.scopes


def test_scopes_stored_before_the_json_format_are_migrated(tmp_path):
    import sqlite3
    from contextlib import closing

    from mosa.access_token_services import (
        ACCESS_TOKEN_MIGRATION_NAMESPACE,
        get_access_token_migrations_path,
    )
    from mosa.sqlite_migration_services import run_sqlite_migrations

    path = str(tmp_path / "tokens.sqlite3")
    earlier = tmp_path / "migrations"
    earlier.mkdir()
    for migration in sorted(get_access_token_migrations_path().glob("000[1-4]_*.sql")):
        (earlier / migration.name).write_text(migration.read_text())
    with closing(sqlite3.connect(path)) as connection:
        run_sqlite_migrations(connection, namespace=ACCESS_TOKEN_MIGRATION_NAMESPACE, migrations_path=earlier)
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.executemany(
            "INSERT INTO access_tokens (token_id, username, name, token_hash, scopes, created_at, expires_at) "
            "VALUES (?, 'ci', 'ci', ?, ?, '2026-01-01T00:00:00+00:00', '2099-01-01T00:00:00+00:00')",
            [("a", "ha", "read write"), ("b", "hb", "read"), ("c", "hc", 'read sbom:upload:a"b\\c')],
        )
    with closing(sqlite3.connect(path)) as connection:
        run_sqlite_migrations(connection, namespace=ACCESS_TOKEN_MIGRATION_NAMESPACE,
                              migrations_path=get_access_token_migrations_path())
    listed = {token.token_id: token.scopes for token in AccessTokenStore(path).list_for_user("ci")}
    assert listed == {"a": ("read", "write"), "b": ("read",), "c": ("read", 'sbom:upload:a"b\\c')}


@pytest.mark.parametrize(
    "kwargs",
    [
        {"name": "", "scopes": ["read"]},
        {"name": "x" * 101, "scopes": ["read"]},
        {"name": "a", "scopes": []},
        {"name": "a", "scopes": ["admin"]},
        {"name": "a", "scopes": ["read"], "expires_in_days": 0},
        {"name": "a", "scopes": ["read"], "expires_in_days": 366},
        {"name": "a", "scopes": ["read"], "expires_in_days": True},
    ],
)
def test_create_rejects_invalid_requests(store, kwargs):
    with pytest.raises(AccessTokenError):
        store.create(username="alice", **kwargs)


def test_verify_rejects_unknown_tampered_expired_and_revoked_tokens(store):
    now = datetime(2026, 1, 1, tzinfo=UTC)
    record, plain = store.create(
        username="alice", name="a", scopes=["read"], expires_in_days=1, now=now
    )

    assert store.verify("mosa_pat_unknown", now=now) is None
    assert store.verify(plain + "x", now=now) is None
    assert store.verify("not-a-token", now=now) is None
    assert store.verify(plain, now=now + timedelta(hours=23)) is not None
    assert store.verify(plain, now=now + timedelta(days=1)) is None

    assert store.revoke(username="bob", token_id=record.token_id) is False
    assert store.verify(plain, now=now) is not None
    assert store.revoke(username="alice", token_id=record.token_id) is True
    assert store.verify(plain, now=now) is None


def test_last_used_is_recorded(store):
    now = datetime(2026, 1, 1, tzinfo=UTC)
    _record, plain = store.create(username="alice", name="a", scopes=["read"], now=now)
    assert store.list_for_user("alice")[0].last_used_at is None
    store.verify(plain, now=now + timedelta(minutes=5))
    assert store.list_for_user("alice")[0].last_used_at == (
        now + timedelta(minutes=5)
    ).isoformat()


def test_active_token_limit_ignores_revoked_tokens(store):
    records = [
        store.create(username="alice", name=f"t{i}", scopes=["read"])[0]
        for i in range(MAX_ACTIVE_TOKENS_PER_USER)
    ]
    with pytest.raises(AccessTokenError):
        store.create(username="alice", name="extra", scopes=["read"])
    store.revoke(username="alice", token_id=records[0].token_id)
    store.create(username="alice", name="extra", scopes=["read"])


def test_audit_entries_are_listed_newest_first_and_scoped(store):
    alice, _ = store.create(username="alice", name="a", scopes=["write"])
    bob, _ = store.create(username="bob", name="b", scopes=["write"])
    store.record_audit(
        token=alice, agent="agent-1", action="save_assessment",
        outcome="success", target={"findings": ["f1"]}, detail="x" * 5000,
    )
    store.record_audit(token=bob, agent="agent-2", action="save_assessment", outcome="conflict")

    everything = store.list_audit()
    assert [e["username"] for e in everything] == ["bob", "alice"]
    own = store.list_audit(username="alice")
    assert own[0]["target"] == {"findings": ["f1"]}
    assert own[0]["agent"] == "agent-1"
    assert len(own[0]["detail"]) == 2000


# --- management routes ---------------------------------------------------


def test_tokens_are_disabled_by_default(session):
    listing = session.get("/api/settings/tokens").json()
    assert listing["enabled"] is False and listing["tokens"] == []
    assert session.post("/api/settings/tokens", json={"name": "a"}).status_code == 404


def test_create_list_and_revoke_through_the_api(session, enabled):
    created = session.post(
        "/api/settings/tokens",
        json={"name": "agent", "scopes": ["read", "write"], "expires_in_days": 30},
    )
    assert created.status_code == 201
    body = created.json()
    assert body["token"].startswith("mosa_pat_")

    listing = session.get("/api/settings/tokens").json()
    assert listing["enabled"] is True
    assert [t["id"] for t in listing["tokens"]] == [body["id"]]
    assert "token" not in listing["tokens"][0]

    assert session.post("/api/settings/tokens", json={"name": ""}).status_code == 422
    assert session.delete("/api/settings/tokens/unknown").status_code == 404
    assert session.delete(f"/api/settings/tokens/{body['id']}").status_code == 200
    assert session.get("/api/settings/tokens").json()["tokens"][0]["revoked_at"]


def test_nobody_creates_an_upload_token_for_themselves(session, enabled, monkeypatch, tmp_path):
    """Upload tokens belong to automation users (ADR 0025), also for a sysadmin."""
    monkeypatch.setenv("MOSA_BOOTSTRAP_SYSADMIN", "alice")
    refused = session.post("/api/settings/tokens", json={"name": "ci", "scopes": ["SBOM:Upload:shop"]})
    assert refused.status_code == 403
    assert session.get("/api/settings/tokens").json()["tokens"] == []
    # Other scopes stay available to every user.
    assert session.post("/api/settings/tokens", json={"name": "agent", "scopes": ["read"]}).status_code == 201


# --- tokens of automation users (ADR 0025) ----------------------------------


@pytest.fixture
def directory(monkeypatch, tmp_path):
    """A user directory with the sysadmin alice, the automation user ci-shop and the analyst bob."""
    path = tmp_path / "roles.json"
    path.write_text(json.dumps({"alice": {"sysadmin": True}, "ci-shop": {"automation": True}, "bob": "ANALYST"}))
    monkeypatch.setenv("USER_ROLES_PATH", str(path))
    return path


@pytest.fixture
def shop(monkeypatch, tmp_path):
    """The direct project "Shop API"."""
    from mosa.sbom_upload_services import SbomUploadStore

    uploads = SbomUploadStore(str(tmp_path / "uploads.sqlite"))
    uploads.create_direct_project("Shop API", created_by="alice")
    monkeypatch.setattr(main, "sbom_upload_store", uploads)
    return uploads


def test_a_sysadmin_creates_lists_and_revokes_the_tokens_of_an_automation_user(session, enabled, directory, shop):
    request = {"username": "ci-shop", "name": "pipeline", "projects": ["Shop API"], "root_key": "app@1", "expires_in_days": 30}
    created = session.post("/api/settings/automation-tokens", json=request)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["token"].startswith("mosa_pat_") and body["username"] == "ci-shop"
    assert body["scopes"] == [sbom_upload_scope("Shop API", "app@1")]
    assert access_token_store.verify(body["token"]).sbom_roots("Shop API") == {"app@1"}
    assert access_token_store.verify(body["token"]).username == "ci-shop"

    listing = session.get("/api/settings/automation-tokens").json()
    assert listing["enabled"] is True
    assert [(user["username"], [token["id"] for token in user["tokens"]]) for user in listing["users"]] \
        == [("ci-shop", [body["id"]])]
    assert "token" not in listing["users"][0]["tokens"][0]
    # The token is the automation user's, not the sysadmin's.
    assert session.get("/api/settings/tokens").json()["tokens"] == []

    assert session.delete(f"/api/settings/automation-tokens/{body['id']}").status_code == 200
    assert access_token_store.verify(body["token"]) is None
    assert session.delete("/api/settings/automation-tokens/unknown").status_code == 404


@pytest.mark.parametrize("change, status", [
    ({"username": "bob"}, 404),              # a person
    ({"username": "nobody"}, 404),
    ({"projects": ["shop api"]}, 422),       # not a direct project: names are exact
    ({"projects": []}, 422),
    ({"name": ""}, 422),
    ({"expires_in_days": 4000}, 422),
])
def test_an_automation_token_needs_an_automation_user_and_existing_projects(
    session, enabled, directory, shop, change, status,
):
    request = {"username": "ci-shop", "name": "pipeline", "projects": ["Shop API"], "root_key": "app@1", **change}
    assert session.post("/api/settings/automation-tokens", json=request).status_code == status
    assert access_token_store.list_for_user(request["username"]) == []


@pytest.mark.parametrize("root, granted", [
    ({"root": " Shop "}, "shop"),
    ({"root": "@scope/app"}, "@scope/app"),
    ({"root": "pkg:npm/shop@1.4.0"}, "pkg:npm/shop"),
    ({"root": "pkg:npm/%40scope/app"}, "pkg:npm/%40scope/app"),
    ({"root": "shop@1.4.0"}, None),            # a version, which a name could also contain
    ({"root": "sha256:" + "a" * 64}, None),   # an SBOM without a root
    ({"root": "  "}, None),
    ({}, None),
    ({"root": "shop", "root_key": "shop@1"}, None),
])
def test_an_automation_token_names_a_root_without_its_version(session, enabled, directory, shop, root, granted):
    request = {"username": "ci-shop", "name": "pipeline", "projects": ["Shop API"], **root}
    response = session.post("/api/settings/automation-tokens", json=request)
    if granted is None:
        assert response.status_code == 422
        assert access_token_store.list_for_user("ci-shop") == []
    else:
        assert response.status_code == 201, response.text
        assert response.json()["sbom_grants"] == [{"project": "Shop API", "root": granted}]


def test_only_a_sysadmin_in_a_session_manages_automation_tokens(client, session, enabled, directory, shop):
    request = {"username": "ci-shop", "name": "pipeline", "projects": ["Shop API"], "root_key": "app@1"}
    token_id = session.post("/api/settings/automation-tokens", json=request).json()["id"]

    main.app.dependency_overrides[main.get_session_user] = lambda: "bob"
    assert client.get("/api/settings/automation-tokens").status_code == 403
    assert client.post("/api/settings/automation-tokens", json=request).status_code == 403
    assert client.delete(f"/api/settings/automation-tokens/{token_id}").status_code == 403
    assert access_token_store.list_for_user("ci-shop")[0].revoked_at is None

    # A token, also a sysadmin's, is not a session.
    main.app.dependency_overrides.pop(main.get_session_user)
    _record, plain = access_token_store.create(username="alice", name="a", scopes=["read", "write"])
    assert client.get("/api/settings/automation-tokens", headers=_bearer(plain)).status_code == 403


def test_a_sysadmin_cannot_revoke_a_persons_token_through_the_automation_route(session, enabled, directory):
    record, plain = access_token_store.create(username="bob", name="mine", scopes=["read"])
    assert session.delete(f"/api/settings/automation-tokens/{record.token_id}").status_code == 404
    assert access_token_store.verify(plain) is not None


def test_automation_tokens_follow_the_access_token_switch(session, directory, shop):
    listing = session.get("/api/settings/automation-tokens").json()
    assert listing["enabled"] is False and listing["users"] == [{"username": "ci-shop", "tokens": []}]
    request = {"username": "ci-shop", "name": "pipeline", "projects": ["Shop API"], "root_key": "app@1"}
    assert session.post("/api/settings/automation-tokens", json=request).status_code == 404


def test_a_token_cannot_manage_tokens(client, enabled):
    _record, plain = access_token_store.create(
        username="alice", name="a", scopes=["read", "write"]
    )
    for response in (
        client.get("/api/settings/tokens", headers=_bearer(plain)),
        client.post("/api/settings/tokens", json={"name": "b"}, headers=_bearer(plain)),
    ):
        assert response.status_code == 403


def test_audit_is_limited_to_own_entries_for_analysts(session, enabled):
    alice, _ = access_token_store.create(username="alice", name="a", scopes=["write"])
    bob, _ = access_token_store.create(username="bob", name="b", scopes=["write"])
    for token in (alice, bob):
        access_token_store.record_audit(
            token=token, agent="x", action="save_assessment", outcome="success"
        )

    with patch("mosa.main.get_user_role", return_value="ANALYST"):
        own = session.get("/api/settings/tokens/audit").json()
    assert [e["username"] for e in own] == ["alice"]
    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        everything = session.get("/api/settings/tokens/audit").json()
    assert {e["username"] for e in everything} == {"alice", "bob"}


# --- bearer authentication on the REST API -------------------------------


def test_bearer_token_authenticates_reads(client, enabled):
    _record, plain = access_token_store.create(
        username="alice", name="a", scopes=["read"]
    )
    assert client.get("/api/projects").status_code == 401
    assert client.get("/api/projects", headers=_bearer(plain)).status_code == 200
    me = client.get("/auth/me", headers=_bearer(plain))
    assert me.json()["username"] == "alice"


def test_a_token_sent_as_api_key_has_the_same_access_and_limits(client, enabled):
    _record, plain = access_token_store.create(
        username="alice", name="generator", scopes=["read", "write"]
    )
    key = {"X-Api-Key": plain}

    assert client.get("/api/projects", headers=key).status_code == 200
    assert client.get("/auth/me", headers=key).json()["username"] == "alice"
    # Read-only through REST, and never an interactive session.
    assert client.post("/api/export", json={}, headers=key).status_code == 403
    assert client.get("/api/settings/tokens", headers=key).status_code == 403
    # Anything that is not a mosa token is not an API key.
    assert client.get("/api/projects", headers={"X-Api-Key": "odt_abc"}).status_code == 401
    assert client.get(
        "/api/projects", headers={"X-Api-Key": plain[:-2] + "xx"}
    ).status_code == 401


def test_bearer_token_is_rejected_when_invalid_or_disabled(client, monkeypatch):
    monkeypatch.setenv("MOSA_ACCESS_TOKENS_ENABLED", "true")
    record, plain = access_token_store.create(
        username="alice", name="a", scopes=["read"]
    )
    bad = client.get("/api/projects", headers=_bearer("mosa_pat_nope"))
    assert bad.status_code == 401
    assert bad.headers["www-authenticate"] == "Bearer"

    access_token_store.revoke(username="alice", token_id=record.token_id)
    assert client.get("/api/projects", headers=_bearer(plain)).status_code == 401

    _record, fresh = access_token_store.create(
        username="alice", name="b", scopes=["read"]
    )
    monkeypatch.setenv("MOSA_ACCESS_TOKENS_ENABLED", "false")
    assert client.get("/api/projects", headers=_bearer(fresh)).status_code == 401


def test_bearer_token_cannot_write_through_rest_even_with_write_scope(client, enabled):
    _record, plain = access_token_store.create(
        username="alice", name="a", scopes=["read", "write"]
    )
    payload = {
        "instances": [
            {
                "project_uuid": "p1",
                "component_uuid": "c1",
                "vulnerability_uuid": "v1",
                "finding_uuid": "f1",
            }
        ],
        "state": "NOT_AFFECTED",
        "details": "x",
    }
    assert client.post("/api/assessment", json=payload, headers=_bearer(plain)).status_code == 403
    assert client.put("/api/settings/roles", json={}, headers=_bearer(plain)).status_code == 403
    assert main.cache_manager.get_assessment_overlay("p1", "c1", "v1") is None

    # This route rewrites the shared task snapshots, so it is not a read.
    details = client.post(
        "/api/assessments/details", json={"instances": []}, headers=_bearer(plain)
    )
    assert details.status_code == 403


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (None, None),
        ("", None),
        ("Basic abc", None),
        ("Bearer ", None),
        ("Bearer dt-user-token", "dt-user-token"),
        ("Bearer mosa_pat_abc_def", None),
        ("Bearer  mosa_pat_abc_def", None),
        ("Bearer \tmosa_pat_abc_def ", None),
    ],
)
def test_access_tokens_are_never_forwarded_to_dependency_track(header, expected):
    assert forwardable_bearer(header) == expected


def test_group_task_route_does_not_forward_an_access_token(client, enabled, mock_dt_client):
    _record, plain = access_token_store.create(
        username="alice", name="a", scopes=["read"]
    )
    mock_dt_client.__aenter__.return_value = mock_dt_client
    mock_dt_client.__aexit__.return_value = None
    with patch("mosa.main.DTClient", return_value=mock_dt_client) as dt_client_cls:
        response = client.post(
            "/api/tasks/group-vulns?name=X",
            headers={"Authorization": f"Bearer  {plain}"},
        )
    assert response.status_code == 200
    assert dt_client_cls.call_args.kwargs["token"] == ""
