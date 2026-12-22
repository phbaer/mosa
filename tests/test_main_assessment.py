from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from mosa import main
from mosa.ssvc_services import SsvcInput, new_record, read_record, write_record


# Override dependencies
@pytest.fixture
def mock_client():
    client = AsyncMock()
    client.update_analysis = AsyncMock()
    return client


@pytest.fixture
def override_deps(mock_client):
    main.app.dependency_overrides[main.get_client] = lambda: mock_client
    main.app.dependency_overrides[main.get_current_user] = lambda: "testuser"
    async def _noop_sync():
        return None

    with patch.object(main.cache_manager, "background_sync_loop", _noop_sync):
        yield
    main.app.dependency_overrides = {}


def test_reviewer_save_records_assessor_without_claiming_approval(override_deps, mock_client):
    client = TestClient(main.app)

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
        "details": "Original details",
        "comment": "My comment",
        "justification": "CODE_NOT_REACHABLE",
        "suppressed": False,
    }

    # Mock get_user_role to return REVIEWER (so no extra pending flag)
    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        resp = client.post("/api/assessment", json=payload)
        assert resp.status_code == 200
        assert resp.json()[0]["status"] == "success"
        assert resp.json()[0]["queued"] is True

        mock_client.update_analysis.assert_not_called()
        queued_payload = main.cache_manager.assessment_outbox.list_pending()[0]["payload"]

        # Check details has username in the team block header
        assert "Original details" in queued_payload["details"]
        # Using containment check for parts of the header
        assert (
            "[Team: General] [State: NOT_AFFECTED] [Assessed By: testuser]"
            in queued_payload["details"]
        )
        # The reviewer is the author here; only approve=True records a review.
        assert "[Reviewed By:" not in queued_payload["details"]
        assert "[Reviewed At:" not in queued_payload["details"]
        # Ensure pending flag NOT added for Reviewer
        assert "[Status: Pending Review]" not in queued_payload["details"]


def test_ssvc_rules_and_reviewer_only_write_preservation(override_deps, mock_client):
    client = TestClient(main.app)
    models = client.get("/api/ssvc/models")
    assert models.status_code == 200
    assert len(models.json()["models"][0]["mapping"]) == 72
    selection = {"model": "ssvc:DT_DP", "version": "1.0.0", "answers": {}, "rationale": "To assess"}
    instance = {"project_uuid": "p1", "component_uuid": "c1", "vulnerability_uuid": "v1", "finding_uuid": "f1"}
    payload = {"instances": [instance], "state": "NOT_SET", "details": "Assessment", "ssvc": selection}
    with patch("mosa.main.get_user_role", return_value="ANALYST"):
        assert client.post("/api/assessment", json=payload).status_code == 403
    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        assert client.post("/api/assessment", json={**payload, "team": "Team A"}).status_code == 403
        assert client.post("/api/assessment", json={**payload, "ssvc": {**selection, "version": "unknown"}}).status_code == 422
        assert client.post("/api/assessment", json={**payload, "ssvc": {**selection, "exploitation_evidence": "forged"}}).status_code == 422
        saved = client.post("/api/assessment", json=payload)
        assert saved.status_code == 200
        record = read_record(saved.json()[0]["new_details"])
        assert record["assessor"] == "testuser"
        assert record["outcome"] is None
        assert record["priority"] == "Incomplete"
        assert "[SSVC: INCOMPLETE]" in saved.json()[0]["new_details"]
        assert '[SSVC Details]\n{\n' in saved.json()[0]["new_details"]
        assert "SSVC priority: Incomplete" in saved.json()[0]["new_details"]
    # Client metadata cannot forge or clear reviewer-owned SSVC, even in REPLACE mode.
    forged = write_record("", new_record(SsvcInput(**{**selection, "rationale": "Forged"}), "attacker"))
    with patch("mosa.main.get_user_role", return_value="ANALYST"):
        for details in ("Team update", forged):
            updated = client.post("/api/assessment", json={
                "instances": [{**instance, "analysis_details": forged}],
                "state": "IN_TRIAGE", "details": details, "team": "Team A", "comparison_mode": "REPLACE",
                "original_analysis": {"f1": {"analysisDetails": forged}},
            })
            assert updated.status_code == 200
            assert read_record(updated.json()[0]["new_details"]) == record
            assert updated.json()[0]["new_details"].count("SSVC priority: Incomplete") == 1
    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        cleared = client.post("/api/assessment", json={**payload, "ssvc": None})
        assert cleared.status_code == 200
        assert read_record(cleared.json()[0]["new_details"]) is None
        assert "SSVC priority:" not in cleared.json()[0]["new_details"]
        assert "[SSVC Details]" not in cleared.json()[0]["new_details"]
    mock_client.get_analysis.assert_not_called()


def test_ssvc_exploitation_route_validates_and_forwards_refresh(override_deps):
    client = TestClient(main.app)
    assert client.get("/api/ssvc/exploitation?cve=invalid").status_code == 422
    assert client.get("/api/ssvc/exploitation?cve=CVE-2024-25522").json()["enabled"] is False
    with patch("mosa.general_api_routes.get_ssvc_enrichment_service") as get_service:
        get_service.return_value.lookup = AsyncMock(return_value={"sources": [], "suggestion": None})
        response = client.get("/api/ssvc/exploitation?cve=CVE-2024-25522&cve=CVE-2024-4947&refresh=true")
        assert response.status_code == 200
        get_service.return_value.lookup.assert_awaited_once_with(["CVE-2024-25522", "CVE-2024-4947"], force=True)
    main.app.dependency_overrides.pop(main.get_current_user)
    assert client.get("/api/ssvc/exploitation?cve=CVE-2024-25522").status_code == 401


def test_update_assessment_analyst_pending_flag(override_deps, mock_client):
    client = TestClient(main.app)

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
        "details": "Analyst details",
    }

    # Mock get_user_role to return ANALYST
    with patch("mosa.main.get_user_role", return_value="ANALYST"):
        resp = client.post("/api/assessment", json=payload)
        assert resp.status_code == 200

        mock_client.update_analysis.assert_not_called()
        queued_payload = main.cache_manager.assessment_outbox.list_pending()[0]["payload"]

        # Check details has username AND Pending Review flag
        assert "Analyst details" in queued_payload["details"]
        assert (
            "[Team: General] [State: NOT_AFFECTED] [Assessed By: testuser]"
            in queued_payload["details"]
        )
        assert "[Status: Pending Review]" in queued_payload["details"]


def test_update_assessment_analyst_cannot_rescore(override_deps, mock_client):
    client = TestClient(main.app)

    # Analyst tries to inject rescoring tags in details
    payload = {
        "instances": [
            {
                "project_uuid": "p1",
                "component_uuid": "c1",
                "vulnerability_uuid": "v1",
                "finding_uuid": "f1",
            }
        ],
        "state": "EXPLOITABLE",
        "ticket": "SEC-42",
        "details": "Analyst details [Rescored: 9.9] [Rescored Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L]",
    }

    # Mock get_user_role to return ANALYST
    with patch("mosa.main.get_user_role", return_value="ANALYST"):
        resp = client.post("/api/assessment", json=payload)
        assert resp.status_code == 200

        mock_client.update_analysis.assert_not_called()
        queued_payload = main.cache_manager.assessment_outbox.list_pending()[0]["payload"]

        # Verify rescoring tags are STRIPPED or ignored by the backend
        assert "[Rescored: 9.9]" not in queued_payload["details"]
        assert "[Rescored Vector: CVSS:4.0" not in queued_payload["details"]
        # Ensure it's still marked as pending
        assert "[Status: Pending Review]" in queued_payload["details"]


def test_update_assessment_replaces_duplicate_pending_update(
    override_deps, mock_client
):
    client = TestClient(main.app)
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
        "details": "First update",
    }

    # The request durably queues without waiting for Dependency-Track.
    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        resp = client.post("/api/assessment", json=payload)
        assert resp.status_code == 200
        assert resp.json()[0]["status"] == "success"
        assert resp.json()[0]["queued"] is True

    # Second request for the same finding should replace the pending update.
    payload2 = {**payload, "details": "Second update"}
    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        resp2 = client.post("/api/assessment", json=payload2)
        assert resp2.status_code == 200
        assert resp2.json()[0]["status"] == "success"
        assert resp2.json()[0]["queued"] is True

    pending = main.cache_manager.assessment_outbox.list_pending()
    assert len(pending) == 1
    assert "Second update" in pending[0]["payload"]["details"]




def test_the_response_is_saved_validated_and_returned_as_a_field(override_deps, mock_client):
    client = TestClient(main.app)
    instance = {"project_uuid": "p1", "component_uuid": "c1", "vulnerability_uuid": "v1", "finding_uuid": "f1"}
    general = {"team": "General", "state": "EXPLOITABLE", "ticket": "SEC-42", "assessed_by": "testuser", "details": "Reachable."}
    payload = {"instances": [instance], "state": "EXPLOITABLE",
               "fields": {"response": "UPDATE", "teams": [general]}}
    query = {key: instance[key] for key in ("project_uuid", "component_uuid", "vulnerability_uuid")}

    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        # An unknown value is refused, in the fields and beside a text.
        for bad in (
            {**payload, "fields": {"response": "MAYBE_LATER", "teams": [general]}},
            {"instances": [instance], "state": "EXPLOITABLE", "details": "Reachable.",
             "response": "MAYBE_LATER"},
        ):
            assert client.post("/api/assessment", json=bad).status_code == 422
        assert main.cache_manager.assessment_outbox.list_pending() == []

        saved = client.post("/api/assessment", json=payload)
        assert saved.status_code == 200
        assert saved.json()[0]["new_details"].startswith("[Response: UPDATE]\n\n--- [Team: General]")
        assert client.get("/api/assessments/fields", params=query).json()["response"] == "UPDATE"

    with patch("mosa.main.get_user_role", return_value="ANALYST"):
        # A team save cannot change it, and cannot name one beside a text.
        team = {"team": "Team A", "state": "EXPLOITABLE", "ticket": "SEC-43", "details": "Confirmed."}
        kept = client.post("/api/assessment", json={
            **payload, "team": "Team A",
            "fields": {"response": None, "pending_review": True, "teams": [general, team]},
        })
        assert kept.status_code == 200
        assert client.get("/api/assessments/fields", params=query).json()["response"] == "UPDATE"
        assert client.post("/api/assessment", json={
            "instances": [instance], "state": "EXPLOITABLE", "details": "Confirmed.",
            "team": "Team A", "response": "ROLLBACK",
        }).status_code == 403

    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        cleared = client.post("/api/assessment", json={
            **payload, "fields": {"response": None, "teams": [general]},
        })
        assert cleared.status_code == 200
        assert "Response" not in cleared.json()[0]["new_details"]
        assert client.get("/api/assessments/fields", params=query).json()["response"] is None
    mock_client.update_analysis.assert_not_called()


def test_a_stale_save_of_a_dependency_track_shaped_finding_is_rejected(
    override_deps,
    mock_client,
):
    """Dependency-Track's findings have no UUID, only a matrix. The grouped
    finding the browser saves must still carry a key, or the original
    analysis the browser sends matches no finding and the stale-write check
    is silently skipped."""
    from mosa.logic import group_vulnerabilities

    [group] = group_vulnerabilities([{
        "version": {"name": "App", "version": "1.0", "uuid": "p1"},
        "vulnerabilities": [{
            "matrix": "p1:c1:v1",
            "component": {"name": "lib-a", "version": "1.0", "uuid": "c1"},
            "vulnerability": {"vulnId": "CVE-2026-1", "uuid": "v1", "severity": "HIGH"},
            "analysis": {"state": "NOT_SET"},
        }],
    }])
    [instance] = group["affected_versions"][0]["components"]
    assert instance["finding_uuid"] == "p1:c1:v1"

    client = TestClient(main.app)
    first = {
        "instances": [instance],
        "state": "IN_TRIAGE",
        "ticket": "SEC-42",
        "details": "First update",
        "original_analysis": {
            instance["finding_uuid"]: {
                "analysisState": "NOT_SET",
                "analysisDetails": "",
                "mosaRevision": 0,
            }
        },
    }
    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        first_response = client.post("/api/assessment", json=first)
        stale_response = client.post(
            "/api/assessment",
            json={**first, "state": "NOT_AFFECTED", "details": "Stale update"},
        )

    assert first_response.status_code == 200
    assert first_response.json()[0]["revision"] == 1
    assert stale_response.status_code == 409
    assert stale_response.json()["status"] == "conflict"
    conflict = stale_response.json()["conflicts"][0]
    assert conflict["finding_uuid"] == instance["finding_uuid"]
    assert conflict["current"]["mosaRevision"] == 1
    assert conflict["current"]["mosaSyncStatus"] == "pending"
    assert "First update" in conflict["current"]["analysisDetails"]
    assert mock_client.get_analysis.await_count == 0
    assert mock_client.update_analysis.await_count == 0
    stored = main.cache_manager.get_assessment_overlay("p1", "c1", "v1")
    assert stored["analysisDetails"] == conflict["current"]["analysisDetails"]
    assert stored["mosaRevision"] == 1


def test_an_assessment_for_a_finding_of_a_direct_project_is_saved_and_stays_in_mosa(
    override_deps, mock_client, monkeypatch, tmp_path,
):
    """A direct version is assessed like a Dependency-Track version. Its
    assessment is exported to the direct backend at once and never sent to
    Dependency-Track (ADR 0038, decision 7)."""
    from mosa.matcher.mirror import MirrorStore
    from mosa.project_backends import DirectProjectBackend, direct_project_uuid
    from mosa.sbom_upload_services import SbomUploadStore

    uploads = SbomUploadStore(str(tmp_path / "uploads.sqlite"))
    uploads.create_direct_project("shop", created_by="admin")
    bom = b'{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "lib", "version": "1"}]}'
    uploads.accept("shop", "1", "ci/app", bom, uploader="ci", token_id="t1")
    backend = DirectProjectBackend(
        uploads, MirrorStore(str(tmp_path / "index.sqlite3")), main.cache_manager.exported_assessment,
    )
    monkeypatch.setattr(main.cache_manager, "local_backends", (backend,))
    shop = direct_project_uuid("shop", "1")

    def payload(project_uuid):
        return {
            "instances": [{"project_uuid": project_uuid, "component_uuid": "c1",
                           "vulnerability_uuid": "v1", "finding_uuid": "f1"}],
            "state": "NOT_AFFECTED", "details": "Not reachable", "suppressed": False,
        }

    client = TestClient(main.app)
    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        saved = client.post("/api/assessment", json=payload(shop))
        assert saved.status_code == 200
        [result] = saved.json()
        # Nothing waits: the record is the only copy and holds it as exported.
        assert (result["status"], result["queued"], result["sync_status"]) == ("success", False, "synced")
        assert main.cache_manager.assessment_outbox.list_pending() == []
        assert main.cache_manager.exported_assessment(shop, "c1", "v1")[0] == "NOT_AFFECTED"
        # A Dependency-Track version is saved and queued as before.
        remote = client.post("/api/assessment", json=payload("p1"))
        assert remote.status_code == 200
        assert (remote.json()[0]["queued"], remote.json()[0]["sync_status"]) == (True, "pending")
    mock_client.update_analysis.assert_not_called()


def test_the_application_wires_the_direct_backend_as_a_local_backend():
    assert main.cache_manager.local_backends == (main.direct_project_backend,)
    assert main.direct_project_backend.local is True
    # The backend reports the assessments the cache manager's record exported.
    assert main.direct_project_backend._exported_assessment == main.cache_manager.exported_assessment
    # After an advisory sync the scheduler plans again and the managed feed findings are refreshed.
    assert main.advisory_mirror.on_finished == main.advisories_synced
