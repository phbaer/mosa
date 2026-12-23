import base64
import hashlib
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from fastapi.testclient import TestClient

from test_setup import mock_dt


def pkce_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def test_local_mock_includes_published_dates_for_card_age_demo():
    versions = [mock_dt.PROJECT_UUID, mock_dt.PROJECT_V2_1_UUID]
    published = {
        item["vulnId"]: item.get("published")
        for project_uuid in versions
        for item in mock_dt.get_vulns(project_uuid)
    }

    assert published["CVE-2021-44228"] == "2021-12-10T00:00:00Z"
    assert published["CVE-2022-46476"] == "2023-01-19T00:00:00.000Z"


@pytest.fixture
def analysis_client(tmp_path, monkeypatch):
    monkeypatch.setattr(mock_dt, "_runtime_analysis_path", lambda: tmp_path / "analysis.json")
    monkeypatch.setattr(mock_dt, "mock_analysis", {})
    mock_dt._initialize_default_analysis()
    with TestClient(mock_dt.app) as client:
        yield client


def test_mock_dt_can_override_analysis_state(analysis_client):
    params = {
        "project": mock_dt.PROJECT_UUID,
        "component": mock_dt.COMPONENT_UUID,
        "vulnerability": mock_dt.VULN_UUID_1,
    }

    original = analysis_client.get("/api/v1/analysis", params=params)
    assert original.status_code == 200
    assert original.json()["analysisState"] != "NOT_AFFECTED"

    override_response = analysis_client.post(
        "/api/v1/mock/analysis",
        json={
            "project": mock_dt.PROJECT_UUID,
            "component": mock_dt.COMPONENT_UUID,
            "vulnerability": mock_dt.VULN_UUID_1,
            "analysisState": "NOT_AFFECTED",
            "analysisDetails": "Simulated conflict state",
        },
    )

    assert override_response.status_code == 200
    assert override_response.json()["analysisState"] == "NOT_AFFECTED"
    assert override_response.json()["analysisDetails"] == "Simulated conflict state"

    updated = analysis_client.get("/api/v1/analysis", params=params)
    assert updated.status_code == 200
    assert updated.json()["analysisState"] == "NOT_AFFECTED"
    assert updated.json()["analysisDetails"] == "Simulated conflict state"


def test_mock_dt_can_reset_analysis_state(analysis_client):
    params = {
        "project": mock_dt.PROJECT_UUID,
        "component": mock_dt.COMPONENT_UUID,
        "vulnerability": mock_dt.VULN_UUID_1,
    }

    analysis_client.post(
        "/api/v1/mock/analysis",
        json={
            "project": mock_dt.PROJECT_UUID,
            "component": mock_dt.COMPONENT_UUID,
            "vulnerability": mock_dt.VULN_UUID_1,
            "analysisState": "NOT_AFFECTED",
            "analysisDetails": "Temporary state",
        },
    )

    reset_response = analysis_client.post("/api/v1/mock/analysis/reset")
    assert reset_response.status_code == 200
    assert reset_response.json()["status"] == "reset"

    restored = analysis_client.get("/api/v1/analysis", params=params)
    assert restored.status_code == 200
    assert restored.json()["analysisState"] != "NOT_AFFECTED"
    assert restored.json()["analysisDetails"] != "Temporary state"


def test_mock_oidc_requires_matching_pkce_verifier():
    client = TestClient(mock_dt.app)
    code_verifier = "a" * 64
    challenge = pkce_challenge(code_verifier)
    authorize_response = client.get(
        "/auth/authorize",
        params={
            "client_id": "mock_id",
            "redirect_uri": "http://localhost/auth/callback",
            "state": "mock-state",
            "response_type": "code",
            "scope": "openid",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    assert authorize_response.status_code == 200

    authorize_post = client.post(
        "/auth/authorize",
        data={
            "username": "reviewer",
            "redirect_uri": "http://localhost/auth/callback",
            "client_id": "mock_id",
            "state": "mock-state",
            "nonce": "mock-nonce",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    callback_params = parse_qs(urlparse(authorize_post.headers["location"]).query)

    token_response = client.post(
        "/auth/token",
        data={
            "code": callback_params["code"][0],
            "grant_type": "authorization_code",
            "redirect_uri": "http://localhost/auth/callback",
            "client_id": "mock_id",
            "client_secret": "mock_secret",
            "code_verifier": code_verifier,
        },
    )

    assert callback_params["state"] == ["mock-state"]
    assert token_response.status_code == 200
    claims = jwt.decode(
        token_response.json()["id_token"],
        jwt.PyJWK.from_dict(mock_dt._OIDC_PUBLIC_JWK),
        algorithms=["RS256"],
        audience="mock_id",
        issuer="http://testserver",
    )
    assert claims["sub"] == "reviewer"
    assert claims["nonce"] == "mock-nonce"


def test_mock_oidc_rejects_wrong_pkce_verifier():
    client = TestClient(mock_dt.app)
    code_verifier = "b" * 64
    authorize_post = client.post(
        "/auth/authorize",
        data={
            "username": "analyst",
            "redirect_uri": "http://localhost/auth/callback",
            "client_id": "mock_id",
            "state": "mock-state",
            "nonce": "mock-nonce",
            "code_challenge": pkce_challenge(code_verifier),
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    code = parse_qs(urlparse(authorize_post.headers["location"]).query)["code"][0]

    token_response = client.post(
        "/auth/token",
        data={
            "code": code,
            "grant_type": "authorization_code",
            "redirect_uri": "http://localhost/auth/callback",
            "client_id": "mock_id",
            "code_verifier": "wrong-" + code_verifier,
        },
    )

    assert token_response.status_code == 400
    assert token_response.json()["detail"] == "Invalid PKCE code verifier"


def test_mock_findings_have_dependency_tracks_real_shape():
    """Dependency-Track findings carry no top-level uuid, only "matrix";
    the mock must not hide code that relies on a uuid (finding_keys.py)."""
    from fastapi.testclient import TestClient

    from test_setup import mock_dt

    client = TestClient(mock_dt.app, headers={"X-Api-Key": "test"})
    project_uuid = mock_dt.PROJECT_UUID
    response = client.get(f"/api/v1/finding/project/{project_uuid}")
    assert response.status_code == 200
    findings = response.json()
    assert findings
    for finding in findings:
        assert "uuid" not in finding
        assert finding["matrix"] == (
            f"{project_uuid}:{finding['component']['uuid']}:{finding['vulnerability']['uuid']}"
        )


@pytest.mark.parametrize("major, export_format", [("4", "1.4"), ("5", "1.5")])
def test_dependency_track_contract(analysis_client, monkeypatch, major, export_format):
    monkeypatch.setattr(mock_dt, "DT_MAJOR", major)
    client = analysis_client
    client.headers["X-Api-Key"] = "test"
    project = mock_dt.PROJECT_UUID
    path = f"/api/v1/finding/project/{project}"
    assert client.get("/api/version").json()["version"].startswith(major + ".")
    projects = client.get("/api/v1/project", params={"pageSize": 1, "pageNumber": 2})
    assert projects.json()[0]["uuid"] == mock_dt.mock_projects[1].uuid
    assert int(projects.headers["X-Total-Count"]) == len(mock_dt.mock_projects)
    page = client.get(path, params={"pageSize": 1, "pageNumber": 2})
    total = int(page.headers["X-Total-Count"])
    assert total > 1
    assert len(page.json()) == (total if major == "4" else 1)
    if major == "5":
        assert page.headers["X-Total-Count-Type"] == "EXACT"
    exported = client.get(path + "/export").json()
    assert exported["version"] == export_format
    assert len(exported["findings"]) == total
    token = client.post(path + "/analyze").json()["token"]
    expected = {"processing": False}
    if major == "5":
        expected["status"] = "COMPLETED"
    assert client.get(f"/api/v1/event/token/{token}").json() == expected
    assert client.get("/api/v1/finding/project/missing").status_code == 404


@pytest.mark.parametrize("major", ["4", "5"])
async def test_client_reads_all_mock_project_findings(monkeypatch, major):
    import httpx

    from mosa.dt_client import DTClient

    monkeypatch.setattr(mock_dt, "DT_MAJOR", major)
    project = mock_dt.PROJECT_UUID
    finding = mock_dt.get_findings(project)[0]
    rows = [{**finding, "component": {**finding["component"], "uuid": str(i)}} for i in range(105)]
    monkeypatch.setattr(mock_dt, "get_findings", lambda project_uuid: rows)
    async with DTClient("http://mock", api_key="test") as client:
        await client.client.aclose()
        client.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=mock_dt.app), headers=client.headers)
        assert len(await client.get_vulnerabilities(project, analysis_details=False)) == len(rows)
        assert await client.finding_exists(project, "104", finding["vulnerability"]["uuid"])
        portfolio = await client.portfolio_findings(page_size=100)
        assert len(portfolio[project]) == len(rows)


def test_demo_code_evidence_matches_the_inventory_finding_and_is_repeatable(tmp_path):
    from mosa.code_evidence_services import CodeEvidenceStore
    from test_setup.seed_code_evidence import DEMO_ID, seed

    store = CodeEvidenceStore(path_provider=lambda: str(tmp_path / "evidence.sqlite"))
    first, created = seed(store)
    assert created
    replay, created = seed(store)
    assert not created and replay["evidence_id"] == first["evidence_id"]
    [record] = store.list_for_vulnerability("Vulnerable Project", [DEMO_ID], ["log4j-core"])
    [target] = record["targets"]
    finding = next(item for item in mock_dt.get_findings(mock_dt.PROJECT_UUID)
                   if item["vulnerability"]["vulnId"] == DEMO_ID)
    assert target["finding_uuid"] == finding["matrix"]
    assert record["suggested_state"] == "NOT_AFFECTED"
    assert store.list_applications([record["evidence_id"]]) == []


def test_mock_sign_in_offers_a_user_nobody_has_granted():
    """The local stack needs someone who lands on the pending page (ADR 0042)."""
    client = TestClient(mock_dt.app)
    page = client.get(
        "/auth/authorize",
        params={
            "client_id": "mock_id",
            "redirect_uri": "http://localhost/auth/callback",
            "response_type": "code",
            "scope": "openid",
            "code_challenge": pkce_challenge("c" * 64),
            "code_challenge_method": "S256",
        },
    )

    assert page.status_code == 200
    assert 'name="username" value="newcomer"' in page.text
    assert "Continue as a new user" in page.text
