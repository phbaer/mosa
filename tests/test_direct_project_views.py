"""A direct project's version is read by the same project-level routes as a
Dependency-Track version (ADR 0024): the grouped-findings task lists it and
the per-project routes answer for its UUID. Those routes name it by its full
name, ``direct:<name>`` (ADR 0026)."""

import asyncio
import json
import time
from unittest.mock import patch

import pytest

from mosa import main
from mosa.project_backends import direct_project_uuid

BOM = json.dumps({
    "bomFormat": "CycloneDX", "specVersion": "1.6",
    "metadata": {"component": {"type": "application", "name": "mosa", "version": "2.0"}},
    "components": [
        {"type": "library", "name": "lib", "version": "1", "bom-ref": "lib", "purl": "pkg:pypi/lib@1"},
        {"type": "library", "name": "dep", "version": "2", "bom-ref": "dep", "purl": "pkg:pypi/dep@2"},
    ],
    "dependencies": [{"ref": "lib", "dependsOn": ["dep"]}],
}).encode()


def _wait_for_task(client, task_id):
    status = {}
    for _ in range(200):
        status = client.get(f"/api/tasks/{task_id}").json()
        if status.get("status") in ("completed", "failed", "error"):
            break
        time.sleep(0.05)
    return status


class _MockClientContext:
    """Stands in for ``DTClient(...)`` as the grouped task opens it."""

    def __init__(self, mock):
        self._mock = mock

    async def __aenter__(self):
        return self._mock

    async def __aexit__(self, *exc):
        return False


@pytest.fixture
def direct_mosa(client, mock_dt_client, tmp_path):
    """The direct project ``mosa`` with version 2.0 in the application's
    upload store, a signed-in user, and Dependency-Track kept off the network."""
    main.app.dependency_overrides[main.get_current_user] = lambda: "testuser"
    store = main.sbom_upload_store
    store.reset(path=str(tmp_path / "uploads.sqlite"))
    # The grouped task opens its own client through main.DTClient; keep it off the network.
    dt_client_patch = patch.object(
        main, "DTClient", lambda *args, **kwargs: _MockClientContext(mock_dt_client)
    )
    dt_client_patch.start()
    try:
        store.create_direct_project("mosa", created_by="admin")
        store.accept("mosa", "2.0", "ci/app", BOM, uploader="ci", token_id="t")
        mock_dt_client.get_projects.return_value = []
        yield direct_project_uuid("mosa", "2.0")
    finally:
        dt_client_patch.stop()
        store.reset(path=None)
        main.app.dependency_overrides.pop(main.get_current_user, None)


def _grouped_task_log(client, name):
    response = client.post("/api/tasks/group-vulns", params={"name": name})
    assert response.status_code == 200
    status = _wait_for_task(client, response.json()["task_id"])
    assert status["status"] == "completed"
    return status["log"]


def _version_counts(client, name):
    statistics = client.get("/api/statistics", params={"name": name})
    assert statistics.status_code == 200
    return statistics.json()["version_counts"]


def test_direct_version_is_read_by_grouped_task_and_project_routes(client, direct_mosa):
    uuid = direct_mosa

    assert "Found 1 versions. Fetching vulnerabilities..." in _grouped_task_log(client, "direct:mosa")
    # The direct version is counted, with the no findings an empty advisory index gives.
    assert _version_counts(client, "direct:mosa") == {"2.0": 0}
    inventory = client.get("/api/cyclonedx", params={"name": "direct:mosa", "version": "2.0", "variant": "inventory"})
    assert inventory.status_code == 200
    assert client.get(f"/api/project/{uuid}/component/lib/dependency-chains").status_code == 200
    assert client.get(f"/api/project/{uuid}/gone-findings").status_code == 200
    assert client.get("/api/gone-findings", params={"name": "direct:mosa"}).status_code == 200
    assert client.get(f"/api/project/{uuid}/cyclonedx").status_code == 200
    assert client.get(
        f"/api/project/{uuid}/earlier-assessments",
        params={"vulnerability_uuid": "00000000-0000-0000-0000-000000000000"},
    ).status_code == 200


def test_the_local_name_of_a_direct_project_is_no_name_on_the_general_routes(client, direct_mosa):
    # "mosa" alone is the Dependency-Track project of that name, and there is none.
    assert "Found 1 versions. Fetching vulnerabilities..." not in _grouped_task_log(client, "mosa")
    assert _version_counts(client, "mosa") == {}
    assert client.get(
        "/api/cyclonedx", params={"name": "mosa", "version": "2.0", "variant": "inventory"}
    ).status_code == 404


def _remote_mosa(mock_dt_client):
    """Dependency-Track holds a project ``mosa`` as well, with version 9.0."""
    mock_dt_client.get_projects.return_value = [{"uuid": "remote-mosa-9", "name": "mosa", "version": "9.0"}]
    mock_dt_client.get_bom.return_value = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
    mock_dt_client.get_project_vulnerabilities.return_value = []


def test_a_direct_and_a_dependency_track_project_of_one_name_have_their_own_versions(
    client, mock_dt_client, direct_mosa,
):
    _remote_mosa(mock_dt_client)

    listed = client.get("/api/projects").json()
    assert [(entry["name"], entry["version"], entry["uuid"]) for entry in listed] == [
        ("mosa", "9.0", "remote-mosa-9"), ("direct:mosa", "2.0", direct_mosa),
    ]
    assert all("mosaNameConflict" not in entry for entry in listed)

    assert _version_counts(client, "direct:mosa") == {"2.0": 0}
    assert _version_counts(client, "mosa") == {"9.0": 0}
    # Without a name the statistics cover both projects.
    assert _version_counts(client, "") == {"9.0": 0, "2.0": 0}
    assert "Found 1 versions. Fetching vulnerabilities..." in _grouped_task_log(client, "direct:mosa")
    assert "Found 1 versions. Fetching vulnerabilities..." in _grouped_task_log(client, "mosa")


def test_the_dt_prefix_names_the_dependency_track_project(client, mock_dt_client, direct_mosa):
    _remote_mosa(mock_dt_client)

    assert _version_counts(client, "dt:mosa") == {"9.0": 0}
    assert client.get("/api/gone-findings", params={"name": "dt:mosa"}).json()["name"] == "mosa"
    # The task of "dt:mosa" is the task of "mosa": both are keyed by the full name.
    first = client.post("/api/tasks/group-vulns", params={"name": "mosa"}).json()["task_id"]
    _wait_for_task(client, first)
    assert main.tasks[first]["_project_name"] == "mosa"
    second = client.post("/api/tasks/group-vulns", params={"name": "dt:mosa"}).json()["task_id"]
    _wait_for_task(client, second)
    assert main.tasks[second]["_project_name"] == "mosa"


def _mirror_with_a_vulnerable_lib(tmp_path):
    from mosa.matcher.advisory import Advisory, Affected, Event, Package, VersionRange
    from mosa.matcher.mirror import MirrorStore

    index = MirrorStore(str(tmp_path / "index.sqlite3"))
    fixed_in_2 = (VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", "2"))),)
    index.write("osv:PyPI", [Advisory(
        source="osv:PyPI", advisory_id="GHSA-lib", aliases=(), modified="2026-12-01T00:00:00Z",
        withdrawn=None,
        affected=(Affected(package=Package(ecosystem="PyPI", name="lib"), purl=None, ranges=fixed_in_2),),
    )])
    return index


def test_a_direct_finding_is_stored_assessed_and_shown_through_the_application(
    client, mock_dt_client, tmp_path, monkeypatch,
):
    """The whole path of ADR 0024 in the wired application: the grouped task
    stores the findings of a direct version, a reviewer assesses one, and
    the next read shows the assessment. Dependency-Track is sent none of it."""
    main.app.dependency_overrides[main.get_current_user] = lambda: "testuser"
    store = main.sbom_upload_store
    store.reset(path=str(tmp_path / "uploads.sqlite"))
    monkeypatch.setattr(main.direct_project_backend, "_advisories", _mirror_with_a_vulnerable_lib(tmp_path))
    monkeypatch.setattr(main, "DTClient", lambda *args, **kwargs: _MockClientContext(mock_dt_client))
    cache = main.cache_manager
    try:
        store.create_direct_project("mosa", created_by="admin")
        store.accept("mosa", "2.0", "ci/app", BOM, uploader="ci", token_id="t")
        mock_dt_client.get_projects.return_value = []
        uuid = direct_project_uuid("mosa", "2.0")

        task = client.post("/api/tasks/group-vulns?name=direct:mosa").json()
        assert _wait_for_task(client, task["task_id"])["status"] == "completed"
        assert client.get("/api/statistics?name=direct:mosa").json()["version_counts"] == {"2.0": 1}
        # The statistics over all projects count the direct version too.
        everything = client.get("/api/statistics").json()
        assert (everything["total_findings"], everything["affected_projects_count"]) == (1, 1)
        # Stored like the findings of a Dependency-Track version.
        [finding] = cache._load_project_cache(cache._findings_ref(uuid), None)
        assert finding["vulnerability"]["vulnId"] == "GHSA-lib"
        key = (uuid, finding["component"]["uuid"], finding["vulnerability"]["uuid"])

        with patch("mosa.main.get_user_role", return_value="REVIEWER"):
            saved = client.post("/api/assessment", json={
                "instances": [{"project_uuid": key[0], "component_uuid": key[1],
                               "vulnerability_uuid": key[2], "finding_uuid": ":".join(key)}],
                "state": "NOT_AFFECTED", "details": "Not reachable.", "suppressed": False,
            })
        assert saved.status_code == 200, saved.text
        assert (saved.json()[0]["queued"], saved.json()[0]["sync_status"]) == (False, "synced")

        # The next read of the version reports the assessment and changes nothing.
        task = client.post("/api/tasks/group-vulns?name=direct:mosa").json()
        assert _wait_for_task(client, task["task_id"])["status"] == "completed"
        import asyncio

        [again] = asyncio.run(main.direct_project_backend.get_vulnerabilities(uuid))
        assert again["analysis"]["analysisState"] == "NOT_AFFECTED"
        record = cache.assessment_outbox.get_overlay(key)
        assert (record["sync_status"], record["revision"]) == ("synced", 1)
        assert cache.assessment_outbox.list_pending() == []
        assert client.get("/api/statistics?name=direct:mosa").json()["finding_state_counts"] == {"NOT_AFFECTED": 1}

        # Dependency-Track was asked for its project list and nothing else.
        mock_dt_client.update_analysis.assert_not_called()
        mock_dt_client.get_vulnerabilities.assert_not_called()
        mock_dt_client.get_bom.assert_not_called()
    finally:
        store.reset(path=None)
        main.app.dependency_overrides.pop(main.get_current_user, None)


def test_an_upload_and_a_deletion_in_the_application_reach_the_sync_scheduler(
    client, direct_mosa, monkeypatch
):
    """The direct project routes are wired to the scheduler in ``main``: an
    upload gives the version a sync row of the direct backend and requests
    its read, and deleting the version marks the row gone."""
    uuid = direct_mosa
    main.app.dependency_overrides[main.get_session_user] = lambda: "manager"
    monkeypatch.setattr(main, "can_manage_sboms", lambda user: True)
    sync_state = main.cache_manager.sync_state

    uploaded = client.post(
        "/api/direct/projects/mosa/versions/2.0/uploads",
        data={"source": "manual/app"},
        files={"file": ("bom.json", BOM, "application/json")},
    )
    assert uploaded.status_code == 201

    row = sync_state.row(uuid)
    assert row is not None
    assert row["backend"] == "direct"
    assert row["product_name"] == "direct:mosa"
    assert row["status"] != "gone"
    # The read is requested in the manager's name (still waiting, or already served).
    assert "manager" in (row.get("requested_by"), row.get("last_request_by"))

    assert client.delete("/api/direct/projects/mosa/versions/2.0").status_code == 200

    assert sync_state.row(uuid)["status"] == "gone"


# -- what only the direct page showed is served by the general routes ----------
#
# The direct project API has no findings, hierarchy or export route of its
# own. The tests below hold what those routes asserted, on the routes every
# project uses.


def _advisory_for(name):
    """Every version of the PyPI package ``name`` below 2 is vulnerable."""
    from mosa.matcher.advisory import Advisory, Affected, Event, Package, VersionRange

    fixed_in_2 = (VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", "2"))),)
    return Advisory(
        source="osv:PyPI", advisory_id=f"GHSA-{name}", aliases=(), modified="2026-12-01T00:00:00Z",
        withdrawn=None,
        affected=(Affected(package=Package(ecosystem="PyPI", name=name), purl=None, ranges=fixed_in_2),),
    )


def _pypi_synced(*advisories):
    """The application's advisory mirror after a successful PyPI sync."""
    from datetime import UTC, datetime

    main.advisory_index.write("osv:PyPI", list(advisories))
    main.advisory_index.record_success(
        "osv:PyPI", mode="bulk", cursor="x", written=len(advisories), rejected=0, note="", now=datetime.now(UTC),
    )


def _upload(version, components, project="mosa"):
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"type": "application", "name": "app", "version": version, "bom-ref": "app"}},
        "components": components,
        "dependencies": [{"ref": "app", "dependsOn": [c["bom-ref"] for c in components if "bom-ref" in c]}],
    }
    main.sbom_upload_store.accept(project, version, "ci/app", json.dumps(bom).encode(), uploader="ci", token_id="t")
    asyncio.run(main.direct_project_backend.refresh_match(direct_project_uuid(project, version)))
    return direct_project_uuid(project, version)


def _check_report(client, project_uuid):
    response = client.get(f"/api/project/{project_uuid}/vulnerability-check")
    assert response.status_code == 200, response.text
    assert set(response.json()) == {"report"}
    return response.json()["report"]


def _dependency_track_calls(mock_dt_client):
    return [call[0] for call in mock_dt_client.method_calls]


def test_the_check_report_of_a_direct_version_says_what_was_not_checked(client, mock_dt_client, direct_mosa):
    """No finding is not clean. The version below has no finding, and the
    report says why that proves little: one ecosystem has no advisory data,
    one component cannot be compared, and one verdict is undecided."""
    _pypi_synced(_advisory_for("lib"))
    uuid = _upload("3.0", [
        {"type": "library", "name": "lib", "version": "latest", "bom-ref": "lib", "purl": "pkg:pypi/lib@latest"},
        {"type": "library", "name": "x", "version": "1", "bom-ref": "x", "purl": "pkg:golang/example.org/x@1"},
        {"type": "library", "name": "z", "version": "1", "bom-ref": "z", "purl": "pkg:generic/z@1"},
    ])

    report = _check_report(client, uuid)

    assert set(report) == {"assembly", "coverage", "uncomparable", "unknown"}
    assert report["assembly"] == {"conflicts": 0, "skipped": 0, "unresolved_refs": 0}
    assert report["coverage"] == {"checked": ["PyPI"], "unchecked": ["Go"]}
    # ``z`` is of an ecosystem the matcher does not know. ``app``, the root
    # of the upload, has no package URL and is not counted: it is no package.
    assert report["uncomparable"] == {"no_purl": 0, "unsupported_ecosystem": 1, "no_version": 0}
    assert [(verdict["name"], verdict["version"], verdict["advisory"], verdict["reason"])
            for verdict in report["unknown"]] == [("lib", "latest", "GHSA-lib", "version_not_comparable")]
    assert _version_counts(client, "direct:mosa")["3.0"] == 0
    assert _dependency_track_calls(mock_dt_client) == ["get_projects"]


def test_the_check_report_of_a_fully_checked_direct_version_has_no_gap(client, direct_mosa):
    _pypi_synced(_advisory_for("lib"))
    uuid = _upload("3.0", [
        {"type": "library", "name": "lib", "version": "1", "bom-ref": "pkg:pypi/lib@1", "purl": "pkg:pypi/lib@1"},
    ])

    report = _check_report(client, uuid)

    # ``lib`` 1 is vulnerable and decided, so the report has nothing to add.
    assert report["coverage"] == {"checked": ["PyPI"], "unchecked": []}
    assert report["unknown"] == []
    assert _version_counts(client, "direct:mosa")["3.0"] == 1


def test_a_dependency_track_version_has_no_check_report_and_is_not_asked(client, mock_dt_client, direct_mosa):
    mock_dt_client.get_projects.return_value = [{"uuid": "remote-1", "name": "legacy", "version": "9"}]

    assert _check_report(client, "remote-1") is None
    # A UUID nobody holds: also not worth a request to Dependency-Track. An
    # empty report would read as "everything was checked".
    assert _check_report(client, "nobody-holds-this") is None
    assert _check_report(client, direct_project_uuid("mosa", "no-such-version")) is None

    assert _dependency_track_calls(mock_dt_client) == []


def test_the_feeds_are_matched_against_a_dependency_track_version_and_compared(
    client, mock_dt_client, direct_mosa, monkeypatch
):
    """Dependency-Track's findings stay the ones the version shows. The report
    says where the feeds agree with them and where they differ."""
    mock_dt_client.get_projects.return_value = [
        {"uuid": "remote-1", "name": "legacy", "version": "9", "active": True},
    ]
    mock_dt_client.get_bom.return_value = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "components": [
            {"bom-ref": "a", "type": "library", "name": "lib", "version": "1", "purl": "pkg:pypi/lib@1"},
            {"bom-ref": "b", "type": "library", "name": "other", "version": "1", "purl": "pkg:pypi/other@1"},
        ],
    }
    remote_findings = [
        {
            "component": {"uuid": "c-a", "name": "lib", "version": "1", "purl": "pkg:pypi/lib@1"},
            "vulnerability": {"uuid": "v-1", "vulnId": "GHSA-lib", "source": "GITHUB", "severity": "HIGH"},
            "analysis": {"state": "NOT_SET", "isSuppressed": False},
        },
        {
            "component": {"uuid": "c-a", "name": "lib", "version": "1", "purl": "pkg:pypi/lib@1"},
            "vulnerability": {"uuid": "v-2", "vulnId": "CVE-2026-777", "source": "NVD", "severity": "LOW"},
            "analysis": {"state": "NOT_SET", "isSuppressed": False},
        },
    ]
    mock_dt_client.get_vulnerabilities.return_value = remote_findings
    mock_dt_client.get_project_vulnerabilities.return_value = []
    _pypi_synced(_advisory_for("lib"), _advisory_for("other"))

    listed = client.get("/api/projects").json()
    assert next(entry for entry in listed if entry["uuid"] == "remote-1")["mosaCapabilities"]["checkReport"] is True
    asyncio.run(main.cache_manager.refresh_project("remote-1", mock_dt_client))
    report = _check_report(client, "remote-1")

    assert report["coverage"] == {"checked": ["PyPI"], "unchecked": []}
    comparison = report["comparison"]
    assert comparison["system"] == "Dependency-Track"
    assert (comparison["remote"], comparison["feeds"], comparison["agreement"]) == (2, 2, 1)
    assert [(entry["name"], entry["vulnerability"], entry["reason"]) for entry in comparison["feed_only"]] == [
        ("other", "GHSA-other", "remote_does_not_list"),
    ]
    assert [(entry["name"], entry["vulnerability"], entry["reason"]) for entry in comparison["remote_only"]] == [
        ("lib", "CVE-2026-777", "not_in_feeds"),
    ]
    # The findings mosa holds of the version are Dependency-Track's two, as
    # before: the one only the feeds give is not among them.
    held = asyncio.run(main.cache_manager.get_vulnerabilities(mock_dt_client, "remote-1"))
    assert sorted(finding["vulnerability"]["vulnId"] for finding in held) == ["CVE-2026-777", "GHSA-lib"]
    assert [finding["analysis"] for finding in held] == [finding["analysis"] for finding in remote_findings]
    # Nothing was written to Dependency-Track.
    mock_dt_client.update_analysis.assert_not_called()

    # Turned off, there is no report and the project list says so.
    monkeypatch.setattr(main.feed_comparison, "enabled", False)
    assert _check_report(client, "remote-1") is None
    listed = client.get("/api/projects").json()
    assert next(entry for entry in listed if entry["uuid"] == "remote-1")["mosaCapabilities"]["checkReport"] is False


def test_the_check_report_needs_a_signed_in_user(client, direct_mosa):
    main.app.dependency_overrides.pop(main.get_current_user)

    assert client.get(f"/api/project/{direct_mosa}/vulnerability-check").status_code == 401


def test_the_check_report_is_matched_once_and_again_after_an_upload_or_a_feed_sync(
    client, direct_mosa, monkeypatch,
):
    from mosa import project_backends

    runs = []
    original = project_backends.version_findings
    monkeypatch.setattr(project_backends, "version_findings", lambda *args: runs.append(1) or original(*args))

    assert _check_report(client, direct_mosa) is None
    assert not runs
    asyncio.run(main.direct_project_backend.refresh_match(direct_mosa))
    first = _check_report(client, direct_mosa)
    assert _check_report(client, direct_mosa) == first
    assert len(runs) == 1
    assert first["coverage"] == {"checked": [], "unchecked": ["PyPI"]}

    # The feeds synced: the mirror has a new revision.
    _pypi_synced(_advisory_for("lib"))
    assert _check_report(client, direct_mosa) is None
    asyncio.run(main.direct_project_backend.refresh_match(direct_mosa))
    assert _check_report(client, direct_mosa)["coverage"] == {"checked": ["PyPI"], "unchecked": []}
    assert len(runs) == 2

    # A new upload for the version.
    main.sbom_upload_store.accept("mosa", "2.0", "ci/tools", json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "components": [{"type": "library", "name": "x", "version": "1", "purl": "pkg:golang/example.org/x@1"}],
    }).encode(), uploader="ci", token_id="t")
    assert _check_report(client, direct_mosa) is None
    asyncio.run(main.direct_project_backend.refresh_match(direct_mosa))
    assert _check_report(client, direct_mosa)["coverage"] == {"checked": ["PyPI"], "unchecked": ["Go"]}
    assert len(runs) == 3
    assert _check_report(client, direct_mosa)["coverage"]["unchecked"] == ["Go"]
    assert len(runs) == 3


def test_the_hierarchy_route_places_and_counts_the_components_of_a_direct_version(client, direct_mosa):
    """The tree of a direct version comes from the route every project uses."""
    _pypi_synced(_advisory_for("lib"))

    response = client.get(f"/api/project/{direct_mosa}/sbom-hierarchy")

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["findings_available"] is True
    nodes = {node["name"]: node for node in body["nodes"]}
    # The version root sits above the root of the upload, which is depth 1.
    assert {name: nodes[name]["depth"] for name in ("mosa", "lib", "dep")} == {"mosa": 1, "lib": 2, "dep": 3}
    assert nodes["lib"]["findings"] == {"total": 1, "unassessed": 1}
    # With findings available every other node carries counts too: zero, not unknown.
    assert nodes["dep"]["findings"] == {"total": 0, "unassessed": 0}


def _named_export(client, version="2.0", **params):
    return client.get("/api/cyclonedx", params={"name": "direct:mosa", "version": version, **params})


def test_the_inventory_of_a_direct_version_by_name_is_its_assembled_bom(client, direct_mosa):
    response = _named_export(client, variant="inventory")

    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/vnd.cyclonedx+json")
    assert sorted(c["name"] for c in response.json()["components"]) == ["dep", "lib", "mosa"]
    download = _named_export(client, variant="inventory", download="true")
    assert download.headers["content-disposition"] == 'attachment; filename="mosa-2.0.inventory.cdx.json"'


def test_the_vdr_of_a_direct_version_by_name_holds_its_finding_and_its_assessment(client, mock_dt_client, direct_mosa):
    _pypi_synced(_advisory_for("lib"))
    # The project is opened, which stores its findings, and one is assessed.
    _grouped_task_log(client, "direct:mosa")
    cache = main.cache_manager
    [finding] = cache._load_project_cache(cache._findings_ref(direct_mosa), None)
    key = (direct_mosa, finding["component"]["uuid"], finding["vulnerability"]["uuid"])
    with patch("mosa.main.get_user_role", return_value="REVIEWER"):
        saved = client.post("/api/assessment", json={
            "instances": [{"project_uuid": key[0], "component_uuid": key[1],
                           "vulnerability_uuid": key[2], "finding_uuid": ":".join(key)}],
            "state": "NOT_AFFECTED", "details": "Not reachable.", "suppressed": False,
        })
    assert saved.status_code == 200, saved.text
    mock_dt_client.reset_mock()

    # The VDR is the default variant.
    response = _named_export(client, download="true")

    assert response.status_code == 200, response.text
    assert response.headers["content-disposition"] == 'attachment; filename="mosa-2.0.vdr.cdx.json"'
    [vulnerability] = response.json()["vulnerabilities"]
    assert vulnerability["id"] == "GHSA-lib"
    assert vulnerability["analysis"]["state"] == "not_affected"
    assert "Not reachable." in vulnerability["analysis"]["detail"]
    lib = next(c for c in response.json()["components"] if c["name"] == "lib")
    assert vulnerability["affects"] == [{"ref": lib["bom-ref"]}]
    # A direct project never asks Dependency-Track for its export (ADR 0023).
    assert _dependency_track_calls(mock_dt_client) == []


@pytest.mark.parametrize("variant", ["inventory", "vdr"])
def test_a_direct_version_without_uploads_is_404_by_name_not_an_empty_export(
    client, mock_dt_client, direct_mosa, variant,
):
    """A mistyped version must not answer with an empty inventory or a VDR
    without vulnerabilities: both would read as a version that has none."""
    mock_dt_client.reset_mock()

    assert _named_export(client, variant=variant).status_code == 200
    assert _named_export(client, version="9.9", variant=variant).status_code == 404
    # A direct project without any version is not looked up in Dependency-Track either.
    main.sbom_upload_store.create_direct_project("empty", created_by="admin")
    assert client.get(
        "/api/cyclonedx", params={"name": "direct:empty", "version": "1", "variant": variant}
    ).status_code == 404

    assert _dependency_track_calls(mock_dt_client) == []


def test_the_download_by_name_of_a_version_with_quotes_and_non_latin_letters(client, direct_mosa):
    project, version = "Prüf–stand", 'β "1"'
    main.sbom_upload_store.create_direct_project(project, created_by="admin")
    _upload(version, [], project=project)

    response = client.get("/api/cyclonedx", params={
        "name": f"direct:{project}", "version": version, "variant": "inventory", "download": "true",
    })

    assert response.status_code == 200, response.text
    assert response.headers["content-disposition"] == 'attachment; filename="Pr_f_stand-_1.inventory.cdx.json"'


def test_a_dependency_track_project_named_like_a_direct_one_is_still_exported_by_name(
    client, mock_dt_client, direct_mosa,
):
    """Dependency-Track may hold a project literally named ``direct:legacy``
    while mosa has no direct project ``legacy``: the name means that one."""
    mock_dt_client.get_projects.return_value = [{"uuid": "remote-legacy", "name": "direct:legacy", "version": "1"}]
    mock_dt_client.get_bom.return_value = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "components": [{"type": "library", "name": "remote-lib", "version": "2"}],
    }

    response = client.get("/api/cyclonedx", params={"name": "direct:legacy", "version": "1", "variant": "inventory"})

    assert response.status_code == 200, response.text
    assert [component["name"] for component in response.json()["components"]] == ["remote-lib"]
