from unittest.mock import patch

import pytest

from mosa import main
from tests.helpers import grant_access


@pytest.fixture(autouse=True)
def signed_in(monkeypatch):
    monkeypatch.setitem(main.app.dependency_overrides, main.get_current_user, lambda: "testuser")


def _evidence(author="testuser", components=None, title="Parser not linked", project="ExampleApp"):
    from mosa.code_evidence_services import normalize_evidence_input

    targets = [
        {
            "component": name,
            "component_version": "1.0",
            "finding_uuid": f"finding-{name}",
            "project_version": "1.0",
            "vulnerability_uuid": "vuln-1",
        }
        for name in components or ["owned-api"]
    ]
    record, _created = main.code_evidence_store.add(
        project_name=project,
        vuln_id="CVE-2026-EVIDENCE",
        vuln_ids=["CVE-2026-EVIDENCE", "GHSA-evid-ence0-0000"],
        scope="components" if components else "vulnerability",
        targets=targets,
        author_username=author,
        token_id="tok_1",
        agent_label="triage-bot",
        **normalize_evidence_input(title=title, body_markdown="**Evidence**"),
    )
    return record


def test_openapi_exposes_code_evidence():
    paths = main.app.openapi()["paths"]
    assert "/api/projects/{project_name}/vulnerabilities/{vuln_id}/code-evidence" in paths


def test_code_evidence_list_route(client):
    whole = _evidence()
    worker = _evidence(components=["owned-worker"], title="Worker only")
    withdrawn = _evidence(title="Withdrawn")
    main.code_evidence_store.withdraw(withdrawn["evidence_id"], "rita", "wrong")
    main.code_evidence_store.record_application(
        evidence_id=whole["evidence_id"],
        finding_uuid="finding-owned-api",
        status="queued",
        applied_by="bob",
    )

    response = client.get(
        "/api/projects/ExampleApp/vulnerabilities/GHSA-EVID-ENCE0-0000/code-evidence"
    )
    assert response.status_code == 200
    body = response.json()
    assert body["withdrawn_count"] == 1
    assert [item["evidence_id"] for item in body["items"]] == [
        worker["evidence_id"],
        whole["evidence_id"],
    ]
    assert body["items"][1]["applications"][0]["applied_by"] == "bob"

    scoped = client.get(
        "/api/projects/ExampleApp/vulnerabilities/CVE-2026-EVIDENCE/code-evidence",
        params={"component_name": ["owned-api"], "include_withdrawn": "true"},
    ).json()
    assert {item["evidence_id"] for item in scoped["items"]} == {
        whole["evidence_id"],
        withdrawn["evidence_id"],
    }


def test_code_evidence_withdraw_by_reviewer_and_author(client):
    by_author = _evidence(author="testuser")
    response = client.post(
        f"/api/code-evidence/{by_author['evidence_id']}/withdraw",
        json={"reason": "Wrong component"},
    )
    assert response.status_code == 200
    assert response.json()["withdrawn"]["by"] == "testuser"
    again = client.post(
        f"/api/code-evidence/{by_author['evidence_id']}/withdraw",
        json={"reason": "again"},
    )
    assert again.status_code == 409

    foreign = _evidence(author="alice")
    refused = client.post(
        f"/api/code-evidence/{foreign['evidence_id']}/withdraw",
        json={"reason": "Not mine"},
    )
    assert refused.status_code == 403
    assert main.code_evidence_store.get(foreign["evidence_id"])["withdrawn"] is None

    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        accepted = client.post(
            f"/api/code-evidence/{foreign['evidence_id']}/withdraw",
            json={"reason": "Duplicate"},
        )
    assert accepted.status_code == 200
    assert accepted.json()["withdrawn"]["reason"] == "Duplicate"

    missing = client.post(
        "/api/code-evidence/ev_missing/withdraw", json={"reason": "x"}
    )
    assert missing.status_code == 404


def test_code_evidence_withdraw_refuses_access_tokens(client, monkeypatch):
    from mosa.access_token_services import access_token_store

    monkeypatch.setenv("MOSA_ACCESS_TOKENS_ENABLED", "true")
    record = _evidence(author="alice")
    grant_access("alice")
    _token, plain = access_token_store.create(
        username="alice", name="bot", scopes=["read", "write"]
    )
    main.app.dependency_overrides.pop(main.get_current_user, None)
    headers = {"Authorization": f"Bearer {plain}"}
    listed = client.get(
        "/api/projects/ExampleApp/vulnerabilities/CVE-2026-EVIDENCE/code-evidence",
        headers=headers,
    )
    assert listed.status_code == 200
    refused = client.post(
        f"/api/code-evidence/{record['evidence_id']}/withdraw",
        json={"reason": "by token"},
        headers=headers,
    )
    assert refused.status_code == 403
    assert main.code_evidence_store.get(record["evidence_id"])["withdrawn"] is None


def test_evidence_attachment_routes_authorization_and_downloads(client):
    import hashlib
    import io
    import zipfile
    record = _evidence(author='testuser')
    base = f"/api/code-evidence/{record['evidence_id']}"
    uploaded = client.post(base + '/attachments', params={'filename': 'report.md', 'description': 'Staging observation'}, content=b'# Observed result', headers={'Content-Type': 'application/octet-stream'})
    assert uploaded.status_code == 200
    attachment = uploaded.json()
    response = client.get(base + '/attachments/' + attachment['attachment_id'])
    assert response.status_code == 200
    assert response.content == b'# Observed result'
    assert response.headers['x-content-type-options'] == 'nosniff'
    assert response.headers['content-disposition'].startswith('attachment;')
    assert response.headers['x-content-sha256'] == hashlib.sha256(response.content).hexdigest()
    assert client.get('/api/code-evidence/missing/package').status_code == 404
    package = client.get(base + '/package')
    assert package.status_code == 200
    assert package.headers['cache-control'] == 'private, no-store'
    with zipfile.ZipFile(io.BytesIO(package.content)) as archive:
        assert 'report.md' in archive.namelist()
        assert 'manifest.json' in archive.namelist()
    assert client.get(base + '/attachments/missing').status_code == 404
    foreign = _evidence(author='alice')
    response = client.post(f"/api/code-evidence/{foreign['evidence_id']}/attachments", params={'filename':'report.txt'}, content=b'report')
    assert response.status_code == 403
    with patch('mosa.main.get_user_role', return_value='REVIEWER'):
        response = client.post(f"/api/code-evidence/{foreign['evidence_id']}/attachments", params={'filename':'report.txt'}, content=b'report')
    assert response.status_code == 200
    assert client.post(base + '/attachments', params={'filename':'../report'}, content=b'report').status_code == 400


def test_evidence_attachment_rest_writes_refuse_access_tokens(client, monkeypatch):
    from mosa.access_token_services import access_token_store
    monkeypatch.setenv('MOSA_ACCESS_TOKENS_ENABLED', 'true')
    record = _evidence(author='alice')
    _token, plain = access_token_store.create(username='alice', name='bot', scopes=['read','write'])
    main.app.dependency_overrides.pop(main.get_current_user, None)
    response = client.post(f"/api/code-evidence/{record['evidence_id']}/attachments", params={'filename':'report.txt'}, content=b'report', headers={'Authorization':f'Bearer {plain}'})
    assert response.status_code == 403


def test_code_evidence_is_listed_by_the_full_project_name(client):
    """A direct project and a Dependency-Track project of one local name
    keep their evidence apart, and ``dt:`` names the latter (ADR 0026)."""
    remote = _evidence()
    direct = _evidence(project="direct:ExampleApp", title="Direct project")

    def listed(project):
        response = client.get(f"/api/projects/{project}/vulnerabilities/CVE-2026-EVIDENCE/code-evidence")
        assert response.status_code == 200
        return [item["evidence_id"] for item in response.json()["items"]]

    assert listed("ExampleApp") == [remote["evidence_id"]]
    assert listed("dt:ExampleApp") == [remote["evidence_id"]]
    assert listed("direct:ExampleApp") == [direct["evidence_id"]]
