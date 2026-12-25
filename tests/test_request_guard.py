"""What is refused or added before and after every route."""

import asyncio
import sqlite3
from contextlib import closing
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from mosa import auth, dt_client, main
from mosa.access_token_services import access_token_store
from mosa.dt_client import DTClient, InvalidSourceId, job_client, source_error_text
from mosa.request_guard import MAX_ANONYMOUS_BODY_BYTES
from mosa.session_services import issue_session_token
from tests.helpers import grant_access

WRITE = "/api/sync/resume"


@pytest.fixture
def signed_in(client, monkeypatch):
    """A browser with a real session cookie."""
    monkeypatch.setattr(auth.auth_settings, "DEV_DISABLE_AUTH", False)
    main.app.dependency_overrides.pop(main.get_current_user, None)
    grant_access("alice")
    client.cookies.set("session_token", issue_session_token(auth.session_config, "alice", 0))
    return client


@pytest.mark.parametrize("headers", [
    {"Origin": "https://evil.example.org"},
    {"Origin": "https://evil.example.org", "Sec-Fetch-Site": "cross-site"},
    # Another host of the same domain: SameSite=Lax cookies are sent.
    {"Origin": "http://wiki.testserver", "Sec-Fetch-Site": "same-site"},
    {"Origin": "null"},
    {"Sec-Fetch-Site": "cross-site"},
])
def test_a_page_of_another_origin_cannot_write(signed_in, headers):
    response = signed_in.post(WRITE, headers=headers)
    assert response.status_code == 403
    assert response.json()["detail"] == "This request came from another site"
    # Reading is protected by the browser itself.
    assert signed_in.get("/api/sync/status", headers=headers).status_code == 200


@pytest.mark.parametrize("headers", [
    {},  # not a browser
    {"Origin": "http://testserver"},
    {"Origin": "http://testserver:8443"},  # behind a proxy that drops the port
    {"Origin": "https://mosa.example.org", "Sec-Fetch-Site": "same-origin"},
    {"Origin": "http://localhost:5173", "Sec-Fetch-Site": "same-site"},  # an allowed origin
])
def test_mosas_own_pages_and_other_clients_can_write(signed_in, headers):
    # Reaches the route, which wants a reviewer.
    response = signed_in.post(WRITE, headers=headers)
    assert response.json()["detail"] == "Reviewer role required"


def test_a_large_body_is_not_read_for_someone_who_is_not_signed_in(signed_in):
    body = b"x" * (MAX_ANONYMOUS_BODY_BYTES + 1)
    json_type = {"Content-Type": "application/json"}
    # Signed in, the route reads it and finds that it is not JSON.
    assert signed_in.post("/api/assessment", content=body, headers=json_type).status_code == 422
    signed_in.cookies.clear()
    for content in (body, iter([b"{}"])):  # the second does not say its size
        assert signed_in.post("/api/assessment", content=content, headers=json_type).status_code == 401


def test_every_answer_carries_the_security_headers(client):
    for path in ("/", "/api/version", "/api/none"):
        headers = client.get(path).headers
        assert headers["x-content-type-options"] == "nosniff"
        assert "frame-ancestors 'none'" in headers["content-security-policy"]


def test_the_api_description_is_not_public(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        response = client.get(path)
        assert "swagger" not in response.text.lower() and '"paths"' not in response.text


@pytest.mark.parametrize("project", ["x/../../../v1/team?z=", "real?n=1", "a#b", "%2e%2e"])
async def test_an_id_stays_one_part_of_the_path(project, respx_mock):
    asked = respx_mock.get(url__regex=r"^http://dt\.example\.com/").respond(404)
    client = DTClient("http://dt.example.com", "key")
    for call in (client.get_bom, client._project_findings, client._project_is_gone):
        try:
            await call(project)
        except httpx.HTTPStatusError:
            pass
    paths = [call.request.url.raw_path.decode() for call in asked.calls]
    # The last is the check that the API answers at all.
    assert len(paths) == 4 and paths.pop() == "/api/version"
    for path in paths:
        assert path.split("?")[0].rsplit("/", 1)[0].endswith("/project")
        assert "/team" not in path and "?n=" not in path


async def test_an_id_that_leaves_the_path_is_refused(client):
    source = DTClient("http://dt.example.com", "key")
    for project in ("..", ".", ""):
        with pytest.raises(InvalidSourceId):
            await source.get_bom(project)


def test_a_job_client_gets_no_cookies_and_the_http_setting():
    class Settings:
        api_url, api_key, MOSA_DT_ALLOW_HTTP = "http://dt.internal", "key", True

    client = job_client(DTClient, Settings(), None)
    assert not client.client.cookies and "cookie" not in client.client.headers
    with patch.object(dt_client.production_security, "PACKAGED", True):
        job_client(DTClient, Settings(), None)
        Settings.MOSA_DT_ALLOW_HTTP = False
        with pytest.raises(Exception, match="(?i)http"):
            job_client(DTClient, Settings(), None)


def test_an_error_of_the_source_does_not_show_its_address():
    request = httpx.Request("GET", "http://dt.internal:8080/api/v1/analysis?project=p")
    try:
        httpx.Response(500, request=request).raise_for_status()
    except httpx.HTTPStatusError as exc:
        text = source_error_text(exc)
    assert "500" in text and "http" not in text


def test_details_reads_each_finding_once_and_hides_the_source(client, mock_dt_client):
    main.app.dependency_overrides[main.get_current_user] = lambda: "alice"
    request = httpx.Request("GET", "http://dt.internal:8080/api")
    failure = httpx.HTTPStatusError(
        "Server error '500' for url 'http://dt.internal:8080/api'",
        request=request, response=httpx.Response(500, request=request),
    )
    finding = {"project_uuid": "p", "component_uuid": "c", "vulnerability_uuid": "v"}
    read = AsyncMock(side_effect=failure)
    with patch.object(main.cache_manager, "get_analysis", read):
        response = client.post(
            "/api/assessments/details", json={"instances": [finding] * 20}
        )
    assert response.status_code == 200
    assert read.await_count == 1
    assert len(response.json()) == 20
    assert "500" in response.json()[0]["error"] and "dt.internal" not in response.text
    assert client.post("/api/assessments/details", json={"instances": [{}]}).status_code == 422


def test_a_valid_token_works_while_the_database_is_locked(tmp_path):
    _record, plain = access_token_store.create(username="alice", name="bot", scopes=["read"])
    with closing(sqlite3.connect(access_token_store.path)) as other:
        other.execute("BEGIN IMMEDIATE")
        assert access_token_store.verify(plain) is not None
        other.rollback()
    assert access_token_store.verify(plain).username == "alice"
    [stored] = access_token_store.list_for_user("alice")
    assert stored.last_used_at is not None


def test_cancelling_a_running_sync_works_over_http(client):
    """The scheduler belongs to the event loop; the route used to run in a
    thread, where cancelling a running sync failed after it had begun."""
    main.app.dependency_overrides[main.get_current_user] = lambda: "rita"
    scheduler = main.source_sync

    async def start():
        scheduler._items["p1"] = {"task": asyncio.create_task(asyncio.sleep(30))}

    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        client.portal.call(start)
        try:
            response = client.post("/api/sync/cancel", json={"scope": ["running"]})
            assert response.status_code == 200
            assert response.json()["running"] == ["p1"]
        finally:
            scheduler._items.pop("p1", None)


def test_the_token_check_leaves_upload_scopes_to_an_automation_user(monkeypatch):
    record, _plain = access_token_store.create(
        username="ci", name="ci", scopes=["read", "sbom:upload:Shop"]
    )
    assert auth.usable_token(record) is record
    monkeypatch.setattr(auth, "is_automation_user", lambda user: True)
    assert auth.usable_token(record).scopes == ("sbom:upload:Shop",)


