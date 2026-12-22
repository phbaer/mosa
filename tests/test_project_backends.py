"""The project backend interface and its router (ADR 0024)."""

import json
from datetime import UTC, datetime
from unittest.mock import AsyncMock

import pytest

from mosa import project_backends
from mosa.matcher.advisory import Advisory, Affected, Event, Package, VersionRange
from mosa.matcher.mirror import MirrorStore
from mosa.ports import (
    PROJECT_CAPABILITIES,
    AffectedVersionSource,
    ChangeHints,
    ProjectBackend,
    VulnerabilityCheckReporter,
)
from mosa.project_backends import (
    DependencyTrackBackend,
    DirectProjectBackend,
    ManagedBackends,
    direct_project_uuid,
)
from mosa.sbom_upload_services import SbomUploadStore

LIB = {"type": "library", "name": "lib", "version": "1", "purl": "pkg:pypi/lib@1"}
SHOP = direct_project_uuid("shop", "1.0")


class RemoteRecorder:
    """A stand-in Dependency-Track client that records every call."""

    def __init__(self, projects=None):
        self.calls: list[tuple[str, tuple]] = []
        self._projects = projects or []

    def _record(self, name, *args):
        self.calls.append((name, args))

    async def get_projects(self, name=None):
        self._record("get_projects", name)
        return [p for p in self._projects if not name or p["name"] == name]

    async def get_bom(self, project_uuid):
        self._record("get_bom", project_uuid)
        return {"remote": True}

    async def get_vulnerabilities(self, project_uuid, cve=None, *, analysis_details=True):
        self._record("get_vulnerabilities", project_uuid, cve, analysis_details)
        return [{"remote": True}]

    async def get_project_vulnerabilities(self, project_uuid):
        self._record("get_project_vulnerabilities", project_uuid)
        return []

    async def get_analysis(self, project_uuid, component_uuid, vulnerability_uuid):
        self._record("get_analysis", project_uuid)
        return None

    async def update_analysis(self, project_uuid, *args, **kwargs):
        self._record("update_analysis", project_uuid)
        return "ok"

    async def finding_exists(self, project_uuid, component_uuid, vulnerability_uuid):
        self._record("finding_exists", project_uuid)
        return False

    async def get_assessment_history(self, project_uuid, component_uuid, vulnerability_uuid):
        self._record("get_assessment_history", project_uuid)
        return []

    async def get_vulnerability_affected(self, source, vuln_id):
        self._record("get_vulnerability_affected", source, vuln_id)
        return {"affectedComponents": []}

    async def portfolio_findings(self, **kwargs):
        self._record("portfolio_findings")
        return {}


@pytest.fixture
def store(tmp_path):
    return SbomUploadStore(path=str(tmp_path / "mosa.sqlite"))


@pytest.fixture
def advisories(tmp_path):
    return MirrorStore(str(tmp_path / "index.sqlite3"))


@pytest.fixture
def direct(store, advisories):
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1.0", "ci/app", json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [LIB],
    }).encode(), uploader="ci", token_id="t")
    return DirectProjectBackend(store, advisories)


@pytest.fixture
def managed(direct):
    remote = RemoteRecorder(projects=[{"uuid": "remote-1", "name": "legacy", "version": "9"}])
    return ManagedBackends(remote, direct), remote


def test_direct_version_uuid_is_stable_and_per_version():
    assert direct_project_uuid("shop", "1.0") == direct_project_uuid("shop", "1.0")
    assert direct_project_uuid("shop", "1.0") != direct_project_uuid("shop", "2.0")
    assert direct_project_uuid("shop", "1.0") != direct_project_uuid("shop2", "1.0")


def test_direct_version_uuid_is_of_the_local_name_and_did_not_change():
    # The value an installation computed before namespaces existed (ADR 0026).
    assert direct_project_uuid("shop", "1.0") == "dddb0eb9-8278-5b09-9cb9-1be27896fa4a"
    assert direct_project_uuid("direct:shop", "1.0") != direct_project_uuid("shop", "1.0")


async def test_a_listed_direct_version_keeps_the_uuid_of_its_local_name(direct):
    [entry] = await direct.get_projects()
    assert (entry["name"], entry["mosaLocalName"], entry["uuid"]) == ("direct:shop", "shop", SHOP)


# -- the interface -----------------------------------------------------------


def test_both_backends_implement_the_interface(direct):
    remote = DependencyTrackBackend(RemoteRecorder())
    for backend in (remote, direct):
        assert isinstance(backend, ProjectBackend)
        assert set(backend.capabilities) == set(PROJECT_CAPABILITIES)
    assert (remote.key, direct.key) == ("dependency-track", "direct")
    assert (remote.namespace, direct.namespace) == ("dt", "direct")
    assert dict(remote.capabilities) == {
        "sync": True, "archive": True, "assessments": True, "sbomUpload": False, "checkReport": False,
    }
    assert dict(direct.capabilities) == {
        "sync": True, "archive": True, "assessments": True, "sbomUpload": True, "checkReport": True,
    }
    # Only a backend that matches for itself reports what its check covered.
    assert isinstance(direct, VulnerabilityCheckReporter)
    assert not isinstance(remote, VulnerabilityCheckReporter)
    # Dependency-Track keeps the assessments it is sent; mosa's record is the
    # only copy of those of a direct version.
    assert (remote.local, direct.local) == (False, True)


def test_a_direct_backend_needs_its_advisory_store(store):
    # No silent default: a default store would open a database of its own.
    with pytest.raises(TypeError):
        DirectProjectBackend(store)


async def test_project_names_of_each_backend(store, direct):
    store.create_direct_project("empty", created_by="admin")
    remote = DependencyTrackBackend(RemoteRecorder(projects=[
        {"uuid": "r1", "name": "legacy", "version": "1"},
        {"uuid": "r2", "name": "legacy", "version": "2"},
    ]))
    # Each backend answers with full names: Dependency-Track's are plain.
    assert await remote.project_names() == {"legacy"}
    # A direct project without a version holds its name too.
    assert await direct.project_names() == {"direct:shop", "direct:empty"}


async def test_direct_projects_are_listed_by_a_case_insensitive_substring(store, direct):
    store.create_direct_project("Shop-API", created_by="admin")
    store.accept("Shop-API", "2", "ci/app", json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [LIB],
    }).encode(), uploader="ci", token_id="t")
    assert [p["name"] for p in await direct.get_projects("shop")] == ["direct:Shop-API", "direct:shop"]
    assert [p["name"] for p in await direct.get_projects("API")] == ["direct:Shop-API"]
    assert [p["name"] for p in await direct.get_projects("")] == ["direct:Shop-API", "direct:shop"]
    # The filter reads the full name, so it finds a project by its namespace too.
    assert [p["name"] for p in await direct.get_projects("DIRECT:SHOP-")] == ["direct:Shop-API"]
    assert await direct.get_projects("other") == []


async def test_the_remote_adapter_asks_for_short_analyses_only_where_the_client_can():
    recorder = RemoteRecorder()
    await DependencyTrackBackend(recorder).get_vulnerabilities("remote-1", analysis_details=False)
    assert recorder.calls == [("get_vulnerabilities", ("remote-1", None, False))]

    class PlainClient:
        def __init__(self):
            self.calls = []

        async def get_vulnerabilities(self, project_uuid, cve=None):
            self.calls.append((project_uuid, cve))
            return []

    plain = PlainClient()
    await DependencyTrackBackend(plain).get_vulnerabilities("remote-1", analysis_details=False)
    assert plain.calls == [("remote-1", None)]


async def test_direct_reads_never_enumerate_versions(direct, monkeypatch):
    listings = []
    original = DirectProjectBackend._versions
    monkeypatch.setattr(DirectProjectBackend, "_versions", lambda self: listings.append(1) or original(self))
    await direct.get_vulnerabilities(SHOP)
    await direct.get_project_vulnerabilities(SHOP)
    await direct.get_bom(SHOP)
    assert listings == []


def _lib_advisory():
    """Every version of ``lib`` below 2 is vulnerable."""
    fixed_in_2 = (VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", "2"))),)
    return Advisory(
        source="osv:PyPI", advisory_id="GHSA-lib", aliases=(), modified="2026-12-01T00:00:00Z",
        withdrawn=None,
        affected=(Affected(package=Package(ecosystem="PyPI", name="lib"), purl=None, ranges=fixed_in_2),),
    )


async def test_a_direct_version_lists_the_change_hints_the_scheduler_follows(store, advisories, direct):
    assert isinstance(direct, ChangeHints) and direct.change_hint_kinds() == ("bom", "analysis")
    [before] = [version["mosaSourceMarks"] for version in await direct.get_projects()]
    assert before["bom"] and before["analysis"] == f"{before['bom']}/0"
    assert [version["mosaSourceMarks"] for version in await direct.get_projects()] == [before]

    # New advisories can change the findings, not the BOM.
    advisories.write("osv:PyPI", [_lib_advisory()])
    [matched] = [version["mosaSourceMarks"] for version in await direct.get_projects()]
    assert matched == {"bom": before["bom"], "analysis": f"{before['bom']}/1"}

    # An upload changes both.
    store.accept("shop", "1.0", "ci/app", json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [LIB],
    }).encode(), uploader="ci", token_id="t")
    [uploaded] = [version["mosaSourceMarks"] for version in await direct.get_projects()]
    assert uploaded["bom"] != before["bom"] and uploaded["analysis"] == f"{uploaded['bom']}/1"


async def test_direct_scan_cannot_publish_across_forget(direct, monkeypatch):
    database = direct._matching.store()
    publish = database.matches.publish
    calls = []

    def forget_before_commit(*args, **kwargs):
        if not calls:
            database.delete_project_version(SHOP)
        calls.append(kwargs["generation"])
        return publish(*args, **kwargs)

    monkeypatch.setattr(database.matches, "publish", forget_before_commit)
    with pytest.raises(RuntimeError, match="Inventory changed"):
        await direct.refresh_match(SHOP)
    assert len(set(calls)) == 1
    assert await direct.check_report(SHOP) is None
    await direct.refresh_match(SHOP)
    assert await direct.check_report(SHOP)


async def test_unrelated_advisory_keeps_direct_scheduler_hint_and_report(advisories, direct):
    from dataclasses import replace

    advisories.write("osv:PyPI", [_lib_advisory()])
    await direct.get_vulnerabilities(SHOP)
    [before] = await direct.get_projects()
    advisories.write("osv:PyPI", [replace(_lib_advisory(), advisory_id="other", affected=())])
    [after] = await direct.get_projects()
    assert after["mosaSourceMarks"] == before["mosaSourceMarks"]
    assert await direct.check_report(SHOP)
    advisories.write("osv:PyPI", [replace(_lib_advisory(), advisory_id="new")])
    [changed] = await direct.get_projects()
    assert changed["mosaSourceMarks"] != before["mosaSourceMarks"]
    assert await direct.check_report(SHOP) is None


async def test_a_new_release_changes_the_hint_for_the_findings_only(store, advisories, direct):
    # What a release finds may differ although uploads and advisories are the
    # same: the scheduler reads every direct version again after an upgrade.
    [plain] = [version["mosaSourceMarks"] for version in await direct.get_projects()]

    async def marks(release):
        backend = DirectProjectBackend(store, advisories, matcher_revision=release)
        [version] = await backend.get_projects()
        return version["mosaSourceMarks"]

    old, new = await marks("1.4.0"), await marks("1.5.0")
    assert old["bom"] == new["bom"] == plain["bom"]
    assert old["analysis"] == f"{plain['analysis']}/1.4.0/{advisories.match_marker()[2]}"
    assert new["analysis"] == f"{plain['analysis']}/1.5.0/{advisories.match_marker()[2]}"


async def test_a_direct_finding_reports_the_assessment_mosas_record_exported(store, advisories, direct):
    advisories.write("osv:PyPI", [_lib_advisory()])
    exported = {}
    backend = DirectProjectBackend(store, advisories, lambda *finding: exported.get(finding))

    [finding] = await backend.get_vulnerabilities(SHOP)
    key = (SHOP, finding["component"]["uuid"], finding["vulnerability"]["uuid"])
    # Nothing exported: the matcher's "not analysed yet".
    assert finding["analysis"] == {"state": "NOT_SET", "isSuppressed": False}
    assert await backend.get_analysis(*key) is None
    assert await backend.finding_exists(*key) is True
    assert await backend.finding_exists(SHOP, "another-component", key[2]) is False
    assert await backend.finding_exists("another-version", key[1], key[2]) is False

    exported[key] = ("NOT_AFFECTED", "Not reachable.", True)
    held = {
        "state": "NOT_AFFECTED", "analysisState": "NOT_AFFECTED",
        "analysisDetails": "Not reachable.", "isSuppressed": True,
    }
    assert await backend.get_analysis(*key) == held
    assert [f["analysis"] for f in await backend.get_vulnerabilities(SHOP)] == [held]
    # The backend stores nothing itself: a write changes none of this.
    await backend.update_analysis(*key, "EXPLOITABLE", "other")
    assert await backend.get_analysis(*key) == held
    assert await backend.get_assessment_history(*key) == []


# -- what the vulnerability check covered --------------------------------------


def _synced(advisories, unit="osv:PyPI"):
    advisories.record_success(unit, mode="bulk", cursor="x", written=0, rejected=0, note="", now=datetime.now(UTC))


GO_LIB = {"type": "library", "name": "x", "version": "1", "purl": "pkg:golang/example.org/x@1"}


def _upload(store, components):
    """One more SBOM for shop 1.0. It has no root, so it is a source of its
    own beside the earlier uploads."""
    store.accept("shop", "1.0", "ci/app", json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "components": components,
    }).encode(), uploader="ci", token_id="t")


@pytest.fixture
def matcher_runs(monkeypatch):
    """How often the matcher ran, one entry for each run."""
    runs = []
    original = project_backends.version_findings

    def counted(*args):
        runs.append(1)
        return original(*args)

    monkeypatch.setattr(project_backends, "version_findings", counted)
    return runs


async def test_the_check_report_says_what_was_checked_and_what_was_not(store, advisories):
    """No finding is not clean: an ecosystem without a sync is unchecked, a
    component the matcher cannot compare is counted, and a verdict it cannot
    decide is listed with its reason."""
    advisories.write("osv:PyPI", [_lib_advisory()])
    _synced(advisories)
    store.create_direct_project("shop", created_by="admin")
    _upload(store, [
        dict(LIB, version="latest", purl="pkg:pypi/lib@latest"),
        GO_LIB,
        {"type": "library", "name": "z", "version": "1", "purl": "pkg:generic/z@1"},
        {"type": "library", "name": "bare", "version": "1"},
    ])
    backend = DirectProjectBackend(store, advisories)

    await backend.refresh_match(SHOP)
    report = await backend.check_report(SHOP)

    assert set(report) == {"assembly", "coverage", "uncomparable", "unknown"}
    assert report["coverage"] == {"checked": ["PyPI"], "unchecked": ["Go"]}
    # Without a package URL: ``bare``. The root mosa created for the upload
    # has none either, and is not counted: it is no package.
    assert report["uncomparable"] == {"no_purl": 1, "unsupported_ecosystem": 1, "no_version": 0}
    assert [(verdict["name"], verdict["advisory"], verdict["reason"]) for verdict in report["unknown"]] == [
        ("lib", "GHSA-lib", "version_not_comparable"),
    ]
    # The undecided component is no finding, which is why the report lists it.
    assert await backend.get_vulnerabilities(SHOP) == []


async def test_the_check_report_of_a_fully_checked_version_has_no_gap(advisories, direct):
    _synced(advisories)

    await direct.refresh_match(SHOP)
    assert await direct.check_report(SHOP) == {
        "assembly": {"conflicts": 0, "skipped": 0, "unresolved_refs": 0},
        "coverage": {"checked": ["PyPI"], "unchecked": []},
        "uncomparable": {"no_purl": 0, "unsupported_ecosystem": 0, "no_version": 0},
        "unknown": [],
    }


async def test_a_version_the_direct_backend_does_not_hold_has_no_check_report(direct):
    assert await direct.check_report("another-version") is None


async def test_the_matcher_runs_once_while_uploads_and_advisories_stay_as_they_are(advisories, direct, matcher_runs):
    advisories.write("osv:PyPI", [_lib_advisory()])

    await direct.refresh_match(SHOP)
    first = await direct.check_report(SHOP)
    assert await direct.check_report(SHOP) == first
    # The scheduler's reads share the match of the report.
    [finding] = await direct.get_vulnerabilities(SHOP)
    assert len(await direct.get_project_vulnerabilities(SHOP)) == 1
    assert await direct.finding_exists(SHOP, finding["component"]["uuid"], finding["vulnerability"]["uuid"])

    assert len(matcher_runs) == 1


async def test_a_changed_upload_is_matched_again(store, advisories, direct, matcher_runs):
    await direct.refresh_match(SHOP)
    assert (await direct.check_report(SHOP))["coverage"] == {"checked": [], "unchecked": ["PyPI"]}

    _upload(store, [GO_LIB])

    await direct.refresh_match(SHOP)
    assert (await direct.check_report(SHOP))["coverage"] == {"checked": [], "unchecked": ["Go", "PyPI"]}
    assert len(matcher_runs) == 2


async def test_a_root_edit_is_matched_again(store, advisories, matcher_runs):
    store.create_direct_project("shop", created_by="admin")
    # Two components and no root: mosa creates the root, which can be edited.
    _upload(store, [LIB, GO_LIB])
    backend = DirectProjectBackend(store, advisories)
    await backend.refresh_match(SHOP)
    await backend.check_report(SHOP)
    [root] = [root for root in store.assembled("shop", "1.0")["roots"] if root["created"]]

    store.set_created_root(
        "shop", "1.0", root["source"], name="Shop", root_version="1.0", children=root["children"], user="rita",
    )
    await backend.refresh_match(SHOP)
    await backend.check_report(SHOP)

    assert len(matcher_runs) == 2


async def test_a_changed_advisory_mirror_is_matched_again(advisories, direct, matcher_runs):
    assert await direct.get_vulnerabilities(SHOP) == []

    advisories.write("osv:PyPI", [_lib_advisory()])

    assert len(await direct.get_vulnerabilities(SHOP)) == 1
    assert len(matcher_runs) == 2


async def test_a_feed_that_synced_without_new_advisories_is_matched_again(advisories, direct, matcher_runs):
    """The mirror revision only moves with a stored advisory. Which feeds have
    synced decides what the report calls checked, so it counts as well."""
    await direct.refresh_match(SHOP)
    assert (await direct.check_report(SHOP))["coverage"] == {"checked": [], "unchecked": ["PyPI"]}

    before = (await direct.get_projects())[0]["mosaSourceMarks"]
    _synced(advisories)
    after = (await direct.get_projects())[0]["mosaSourceMarks"]
    assert before["bom"] == after["bom"] and before["analysis"] != after["analysis"]
    assert await direct.check_report(SHOP) is None
    await direct.refresh_match(SHOP)
    assert (await direct.check_report(SHOP))["coverage"] == {"checked": ["PyPI"], "unchecked": []}

    advisories.record_failure("osv:PyPI", "network down", datetime.now(UTC))
    await direct.refresh_match(SHOP)
    assert (await direct.check_report(SHOP))["coverage"] == {"checked": [], "unchecked": ["PyPI"]}
    assert len(matcher_runs) == 3


async def test_what_a_caller_does_with_an_answer_does_not_reach_the_remembered_match(advisories, direct):
    advisories.write("osv:PyPI", [_lib_advisory()])
    [finding] = await direct.get_vulnerabilities(SHOP)
    await direct.refresh_match(SHOP)
    report = await direct.check_report(SHOP)

    finding["analysis"]["state"] = "NOT_AFFECTED"
    report["coverage"]["unchecked"].clear()

    [again] = await direct.get_vulnerabilities(SHOP)
    assert again["analysis"]["state"] == "NOT_SET"
    await direct.refresh_match(SHOP)
    assert (await direct.check_report(SHOP))["coverage"]["unchecked"] == ["PyPI"]


async def test_reopened_backend_reads_all_persisted_versions(store, advisories, direct, matcher_runs):
    bom = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [LIB]}).encode()
    for version in ("2.0", "3.0"):
        store.accept("shop", version, "ci/app", bom, uploader="ci", token_id="t")
    one, two, three = (direct_project_uuid("shop", version) for version in ("1.0", "2.0", "3.0"))

    for project_uuid in (one, two, three):
        await direct.refresh_match(project_uuid)
        assert await direct.check_report(project_uuid)
    assert len(matcher_runs) == 3

    direct = DirectProjectBackend(store, advisories)
    assert await direct.check_report(three)
    assert await direct.check_report(two)
    assert len(matcher_runs) == 3
    assert await direct.check_report(one)
    assert len(matcher_runs) == 3


# -- the router --------------------------------------------------------------


async def test_the_backends_are_asked_in_order_and_dependency_track_last(managed, direct):
    backends, _remote = managed
    assert [backend.key for backend in backends.backends] == ["direct", "dependency-track"]
    assert await backends.owner_of(SHOP) is direct
    assert await backends.owner_of("remote-1") is backends.primary


async def test_the_remote_list_the_cache_stores_has_no_direct_versions(managed):
    backends, _remote = managed
    projects = await backends.get_projects()
    assert [p["name"] for p in projects] == ["legacy"]
    assert all("mosaSource" not in p for p in projects)


async def test_live_versions_are_listed_with_their_backend_and_capabilities(managed):
    backends, _remote = managed
    [entry] = await backends.get_live_projects("shop")
    assert (entry["mosaSource"], entry["name"], entry["uuid"]) == ("direct", "direct:shop", SHOP)
    assert (entry["mosaNamespace"], entry["mosaLocalName"]) == ("direct", "shop")
    assert entry["version"] == "1.0" and entry["active"] is True
    assert entry["mosaBomImportedAt"]
    assert entry["mosaCapabilities"] == {
        "sync": True, "archive": True, "assessments": True, "sbomUpload": True, "checkReport": True,
    }


async def test_bom_of_a_direct_version_is_its_assembled_sbom(managed):
    backends, remote = managed
    bom = await backends.get_bom(SHOP)
    assert bom["bomFormat"] == "CycloneDX"
    assert [c["name"] for c in bom["components"] if c["name"] == "lib"] == ["lib"]
    assert remote.calls == []


async def test_a_direct_uuid_never_reaches_dependency_track(managed):
    backends, remote = managed
    assert await backends.get_bom(SHOP) is not None
    assert await backends.get_vulnerabilities(SHOP, "CVE-1") == []
    assert await backends.get_vulnerabilities(SHOP, analysis_details=False) == []
    assert await backends.get_project_vulnerabilities(SHOP) == []
    assert await backends.get_analysis(SHOP, "c", "v") is None
    assert await backends.finding_exists(SHOP, "c", "v") is False
    assert await backends.get_assessment_history(SHOP, "c", "v") == []
    assert await backends.update_analysis(SHOP, "c", "v", "NOT_AFFECTED", "text") is None
    assert remote.calls == []


async def test_a_remote_uuid_goes_to_dependency_track(managed):
    backends, remote = managed
    assert await backends.get_bom("remote-1") == {"remote": True}
    assert await backends.get_vulnerabilities("remote-1", "CVE-1") == [{"remote": True}]
    await backends.get_project_vulnerabilities("remote-1")
    await backends.get_analysis("remote-1", "c", "v")
    await backends.finding_exists("remote-1", "c", "v")
    await backends.get_assessment_history("remote-1", "c", "v")
    assert [name for name, _ in remote.calls] == [
        "get_bom", "get_vulnerabilities", "get_project_vulnerabilities",
        "get_analysis", "finding_exists", "get_assessment_history",
    ]


async def test_an_assessment_write_to_a_direct_version_is_accepted_and_stays_in_mosa(managed):
    backends, remote = managed
    assert await backends.update_analysis(SHOP, "c", "v", "NOT_AFFECTED", "text") is None
    # The backend stored nothing: it reports what mosa's record exported.
    assert await backends.get_analysis(SHOP, "c", "v") is None
    assert remote.calls == []


async def test_assessment_writes_to_a_remote_version_still_go_to_dependency_track(managed):
    backends, remote = managed
    assert await backends.update_analysis("remote-1", "c", "v", "NOT_AFFECTED", "text") == "ok"
    assert remote.calls == [("update_analysis", ("remote-1",))]


async def test_an_assessment_write_reaches_dependency_track_with_named_arguments(direct):
    """The export queue, its traces and its tests read the write by name."""
    client = AsyncMock()
    await ManagedBackends(client, direct).update_analysis(
        project_uuid="remote-1", component_uuid="c", vulnerability_uuid="v",
        state="NOT_AFFECTED", details="text", response="WILL_NOT_FIX",
    )
    client.update_analysis.assert_awaited_once_with(
        project_uuid="remote-1", component_uuid="c", vulnerability_uuid="v",
        state="NOT_AFFECTED", details="text",
        comment=None, justification=None, suppressed=False, response="WILL_NOT_FIX",
    )


async def test_the_router_has_no_pass_through_to_the_client(managed):
    # A call the router does not list cannot reach Dependency-Track through
    # it, whatever its arguments are.
    backends, remote = managed
    assert not hasattr(backends, "portfolio_findings")
    with pytest.raises(AttributeError):
        backends.upload_bom  # noqa: B018
    assert remote.calls == []


async def test_the_one_call_without_a_project_names_a_vulnerability(managed):
    backends, remote = managed
    assert isinstance(backends, AffectedVersionSource)
    assert await backends.get_vulnerability_affected("NVD", "CVE-2026-1") == {"affectedComponents": []}
    assert remote.calls == [("get_vulnerability_affected", ("NVD", "CVE-2026-1"))]


async def test_the_router_asks_the_owning_backend_for_its_check_report(managed):
    backends, remote = managed

    await backends.by_key("direct").refresh_match(SHOP)
    report = await backends.check_report(SHOP)
    assert report["coverage"] == {"checked": [], "unchecked": ["PyPI"]}
    # Dependency-Track matches for itself: no report, and no request to learn
    # that, also not for a UUID that nobody holds.
    assert await backends.check_report("remote-1") is None
    assert await backends.check_report("nobody-holds-this") is None
    assert remote.calls == []


async def test_a_removed_direct_version_is_no_longer_routed_to_direct(store, managed):
    backends, remote = managed
    assert await backends.owner_of(SHOP) is not backends.primary
    store.remove_version("shop", "1.0")
    assert await backends.get_bom(SHOP) == {"remote": True}
    assert remote.calls == [("get_bom", (SHOP,))]
