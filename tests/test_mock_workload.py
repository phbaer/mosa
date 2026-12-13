import importlib
import json

import pytest
from fastapi.testclient import TestClient

from test_setup import mock_dt, mock_workload

SMALL_BUNDLE = {
    "schema": 1,
    "name": "unit",
    "seed": 7,
    "vulnerabilities": {"count": 300, "cvss_v3_ratio": 0.5, "published_ratio": 0.9},
    "projects": [
        {
            "name": "Unit Project",
            "version": "1.0.0",
            "components": 80,
            "direct_dependencies": 5,
            "max_depth": 8,
            "branching": 3,
            "cycles": 4,
            "orphan_ratio": 0.1,
            "findings": 400,
            "suppressed_ratio": 0.2,
            "detail_ratio": 0.5,
            "comment_ratio": 0.3,
        },
        {"name": "Unit Empty", "version": "0.1.0"},
    ],
}


def write_bundle(directory, manifest=SMALL_BUNDLE):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / mock_workload.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    return directory


def expand(tmp_path, manifest=SMALL_BUNDLE):
    return mock_workload.load_workload(write_bundle(tmp_path / "bundle", manifest))


def test_expansion_is_deterministic(tmp_path):
    first = expand(tmp_path / "a")
    second = expand(tmp_path / "b")
    unit = first.projects[0]["uuid"]

    assert first.projects == second.projects
    assert first.findings(unit) == second.findings(unit)
    assert first.bom(unit) == second.bom(unit)


def test_expansion_matches_requested_sizes(tmp_path):
    workload = expand(tmp_path)
    unit, empty = (project["uuid"] for project in workload.projects)

    assert len(workload.findings(unit)) == 400
    assert workload.stats[unit].components == 80
    assert workload.stats[unit].max_depth == 8
    assert workload.stats[unit].cycles == 4
    assert workload.stats[unit].orphans > 0
    assert workload.stats[empty].components == 0
    assert workload.findings(empty) == []
    assert len(workload.bom(empty)["components"]) == 0


def test_findings_cover_states_and_variants(tmp_path):
    summary = mock_workload.summarize(expand(tmp_path))

    assert set(summary["findings"]["analysis_states"]) == set(mock_workload.ANALYSIS_STATES)
    assert set(summary["vulnerabilities"]["sources"]) == set(mock_workload.SOURCES)
    assert set(summary["vulnerabilities"]["severities"]) == set(mock_workload.SEVERITIES)
    assert summary["findings"]["suppressed"] > 0
    assert summary["findings"]["with_comments"] > 0
    assert summary["findings"]["with_justification"] > 0
    assert summary["vulnerabilities"]["with_cvss_v3"] < summary["vulnerabilities"]["count"]


def test_findings_keep_unique_matrix_keys_and_dependency_graph_is_consistent(tmp_path):
    workload = expand(tmp_path)
    unit = workload.projects[0]["uuid"]
    findings = workload.findings(unit)
    matrices = [finding["matrix"] for finding in findings]
    assert len(set(matrices)) == len(matrices)

    bom = workload.bom(unit)
    refs = {entry["bom-ref"] for entry in bom["components"]} | {unit}
    for dependency in bom["dependencies"]:
        assert dependency["ref"] in refs
        assert set(dependency["dependsOn"]) <= refs


def test_bundle_with_no_manifest_is_rejected(tmp_path):
    with pytest.raises(mock_workload.WorkloadError, match="no workload.json"):
        mock_workload.load_workload(tmp_path)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"schema": 2}, "schema must be 1"),
        ({"projects": []}, "non-empty list"),
        ({"projects": [{"name": "X", "version": "1", "bogus": 1}]}, "unknown keys: bogus"),
        ({"projects": [{"name": "X", "version": "1", "suppressed_ratio": 1.5}]}, "from 0 to 1"),
        ({"projects": [{"name": "X", "version": "1", "analysis_states": {"MAYBE": 1}}]}, "unknown names"),
        ({"projects": [{"name": "X", "version": "1", "components": 3, "findings": 1}]}, "findings but no"),
        ({"projects": [{"name": "X", "version": "1", "components": 2, "findings": 3}],
          "vulnerabilities": {"count": 2}}, "more than half"),
        ({"projects": [{"name": "X", "version": "1", "components": 2, "direct_dependencies": 0}]},
         "at least one direct dependency"),
    ],
)
def test_invalid_manifest_is_rejected(tmp_path, change, message):
    manifest = {"schema": 1, "name": "bad", "projects": [{"name": "X", "version": "1"}], **change}
    with pytest.raises(mock_workload.WorkloadError, match=message):
        expand(tmp_path, manifest)


@pytest.fixture
def workload_mock(tmp_path, monkeypatch):
    """Reload the mock with a bundle active; restore the default mock afterwards."""
    bundle = write_bundle(tmp_path / "bundle")
    monkeypatch.setenv(mock_workload.ENV_VAR, str(bundle))
    module = importlib.reload(mock_dt)
    try:
        yield module
    finally:
        monkeypatch.delenv(mock_workload.ENV_VAR)
        importlib.reload(mock_dt)


def test_mock_serves_workload_projects_findings_and_bom(workload_mock):
    unit = workload_mock.WORKLOAD.projects[0]["uuid"]
    client = TestClient(workload_mock.app, headers={"X-Api-Key": "test"})

    projects = client.get("/api/v1/project", params={"pageSize": 100}).json()
    assert {p["name"] for p in projects} >= {"Unit Project", "Unit Empty", "Vulnerable Project"}

    visible = client.get(f"/api/v1/finding/project/{unit}").json()
    everything = client.get(f"/api/v1/finding/project/{unit}", params={"suppressed": True}).json()
    assert len(everything) == 400
    assert len(visible) < len(everything)  # Suppressed findings are hidden by default.
    assert all(finding["matrix"].startswith(unit) for finding in everything)

    bom = client.get(f"/api/v1/bom/cyclonedx/project/{unit}").json()
    assert len(bom["components"]) == 80


def test_analysis_edits_go_to_runtime_file_and_reset_restores_defaults(workload_mock):
    unit = workload_mock.WORKLOAD.projects[0]["uuid"]
    client = TestClient(workload_mock.app, headers={"X-Api-Key": "test"})
    finding = client.get(f"/api/v1/finding/project/{unit}").json()[0]
    default_state = finding["analysis"]["state"]
    params = {
        "project": unit,
        "component": finding["component"]["uuid"],
        "vulnerability": finding["vulnerability"]["uuid"],
    }
    new_state = "RESOLVED" if default_state != "RESOLVED" else "IN_TRIAGE"

    update = client.put("/api/v1/analysis", json={**params, "analysisState": new_state, "isSuppressed": False})
    assert update.status_code == 200
    assert client.get("/api/v1/analysis", params=params).json()["analysisState"] == new_state
    # The cached findings list must not keep the old state.
    listed = client.get(f"/api/v1/finding/project/{unit}", params={"suppressed": True}).json()
    edited = next(f for f in listed if f["matrix"] == finding["matrix"])
    assert edited["analysis"]["state"] == new_state
    assert workload_mock.WORKLOAD.runtime_analysis_path.exists()
    stored = json.loads(workload_mock.WORKLOAD.runtime_analysis_path.read_text(encoding="utf-8"))
    workload_keys = [key for key in stored["mock_analysis"] if key.split(":")[0] == unit]
    assert workload_keys == [finding["matrix"]]

    assert client.post("/api/v1/mock/analysis/reset").status_code == 200
    after_reset = json.loads(workload_mock.WORKLOAD.runtime_analysis_path.read_text(encoding="utf-8"))
    assert finding["matrix"] not in after_reset["mock_analysis"]
    assert client.get("/api/v1/analysis", params=params).json()["analysisState"] == default_state


def test_mock_serves_workload_vulnerabilities_by_id(workload_mock):
    vulnerability = next(iter(workload_mock.WORKLOAD.vulnerabilities.values()))
    client = TestClient(workload_mock.app, headers={"X-Api-Key": "test"})

    response = client.get(
        f"/api/v1/vulnerability/source/{vulnerability['source']}/vuln/{vulnerability['vulnId']}"
    )
    assert response.status_code == 200
    assert response.json()["uuid"] == vulnerability["uuid"]


def test_default_mock_has_no_workload(monkeypatch):
    monkeypatch.delenv(mock_workload.ENV_VAR, raising=False)
    assert mock_workload.workload_from_environment() is None
    assert mock_dt.WORKLOAD_PROJECT_UUIDS == frozenset()
