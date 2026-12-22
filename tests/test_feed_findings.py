"""The feed findings of Dependency-Track versions, stored per version (ADR 0038, decision 15, step 2)."""

from datetime import UTC, datetime

import pytest

from mosa import matching_service as feed_store_module
from mosa.feed_findings import FeedFindings, MatchPending
from mosa.local_store import KIND_BOM, DocumentRef, LocalStore
from mosa.matcher.advisory import Advisory, Affected, Event, Package, VersionRange
from mosa.matcher.mirror import MirrorStore


def _affected(name, *, fixed="2"):
    ranges = (VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", fixed))),)
    return Affected(package=Package(ecosystem="PyPI", name=name), purl=None, ranges=ranges)


def _bom(*purls):
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "app", "type": "application", "name": "app", "version": "1"}},
        "components": [
            {"bom-ref": purl, "type": "library", "name": purl.split("/")[-1].split("@")[0],
             "version": purl.split("@")[1], "purl": purl}
            for purl in purls
        ],
    }


@pytest.fixture
def index(tmp_path):
    store = MirrorStore(str(tmp_path / "index.sqlite3"))
    store.record_success("osv:PyPI", mode="bulk", cursor="x", written=0, rejected=0, note="", now=datetime.now(UTC))
    store.write("osv:PyPI", [Advisory(
        source="osv:PyPI", advisory_id="GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-5",),
        modified="2026-12-01T00:00:00Z", withdrawn=None, affected=(_affected("lib"),),
    )])
    return store


PROJECT = "project-1"
PURL = "pkg:pypi/lib@1.0"


@pytest.fixture
def directory(tmp_path):
    return tmp_path / "matches.sqlite3"


def _store(index, directory, enabled=True, *, bom=None, refresh=True):
    database = LocalStore(str(directory))
    matching = feed_store_module.MatchingService(index, store=lambda: database)
    ref = DocumentRef(KIND_BOM, PROJECT)
    database.write(ref, bom or _bom_with_uuid(PURL))
    service = FeedFindings(matching, lambda: enabled, current_bom=lambda _: database.read(ref))
    if refresh:
        service.refresh(PROJECT)
    return service


def test_reads_and_restart_use_sqlite_without_running_matcher(index, directory, monkeypatch):
    store = _store(index, directory, refresh=False)
    with pytest.raises(MatchPending):
        store.origins(PROJECT, [])
    assert store.refresh(PROJECT)
    store.matching.store().close()
    monkeypatch.setattr(feed_store_module, "version_findings", lambda *_: pytest.fail("rematched"))
    reopened = _store(index, directory)
    assert len(reopened.origins(PROJECT, [])) == 1
    assert not reopened.refresh(PROJECT)
    vulnerability = reopened.read(PROJECT, reopened.current_revision(PROJECT))["findings"][0]["vulnerability"]["uuid"]
    assert reopened.matching.store().matches.matched_keys(PROJECT, {vulnerability})
    reopened.matching.store().delete_project_version(PROJECT)
    assert reopened.read(PROJECT, reopened.current_revision(PROJECT)) is None
    assert not reopened.matching.store().matches.matched_keys(PROJECT, {vulnerability})


def test_withdrawal_during_publication_retries_and_never_returns_stale_rows(index, directory, monkeypatch):
    store = _store(index, directory, refresh=False)
    original = store.matching.managed
    calls = []
    original_keys = set()

    def withdraw(*args):
        result = original(*args)
        calls.append(1)
        if len(calls) == 1:
            original_keys.add(result["findings"][0]["vulnerability"]["uuid"])
            index.write("osv:PyPI", [Advisory(
                source="osv:PyPI", advisory_id="GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-5",),
                modified="2026-12-03T00:00:00Z", withdrawn="2026-12-02T00:00:00Z", affected=(_affected("lib"),),
            )])
            assert store.read(PROJECT, store.current_revision(PROJECT)) is None
        return result

    monkeypatch.setattr(store.matching, "managed", withdraw)
    assert store.refresh(PROJECT)
    assert len(calls) == 2
    assert store.read(PROJECT, store.current_revision(PROJECT))["findings"] == []
    assert store.matching.store().matches.matched_keys(PROJECT, original_keys)


def test_repeated_packages_nested_and_root_keep_their_own_refs(index, directory):
    bom = _bom_with_uuid(PURL)
    component = bom["components"][0]
    root, nested = "a" * 8 + DT_UUID[8:], "b" * 8 + DT_UUID[8:]
    bom["metadata"]["component"] = {**component, "bom-ref": root}
    component["components"] = [{**component, "bom-ref": nested}]
    store = _store(index, directory, bom=bom)
    rows = store.origins(PROJECT, [_dt_finding(PURL, "CVE-2026-5")])
    assert len(rows) == 3
    assert {row["component"]["uuid"]: row["mosaFoundBy"] for row in rows} == {
        DT_UUID: ["dependency-track", "feeds"], root: ["feeds"], nested: ["feeds"],
    }


def test_disabled_and_missing_bom_never_return_historical_findings(index, directory):
    store = _store(index, directory, enabled=False)
    assert not store.refresh(PROJECT)
    assert store.read(PROJECT, store.current_revision(PROJECT)) is None
    store = _store(index, directory)
    store.matching.store().delete_project_version(PROJECT)
    assert not store.refresh(PROJECT)
    assert store.read(PROJECT, store.current_revision(PROJECT)) is None


DT_UUID = "3f2a9c1e-5b7d-4e8f-9a1b-0c2d3e4f5a6b"


def _dt_finding(purl, vuln_id, uuid=DT_UUID):
    return {
        "component": {"uuid": uuid, "name": "lib", "version": "1.0", "purl": purl},
        "vulnerability": {"uuid": f"v-{vuln_id}", "vulnId": vuln_id, "source": "NVD", "aliases": []},
        "analysis": {"state": "NOT_SET", "isSuppressed": False},
    }


def _bom_with_uuid(purl, uuid=DT_UUID):
    bom = _bom(purl)
    bom["components"][0]["bom-ref"] = uuid
    return bom


def test_while_off_every_finding_is_dependency_track_only(index, directory):
    store = _store(index, directory, enabled=False)
    origins = store.origins(PROJECT, [_dt_finding("pkg:pypi/lib@1.0", "CVE-9")])

    assert [finding["mosaFoundBy"] for finding in origins] == [["dependency-track"]]


def test_a_feed_only_finding_is_added_on_the_dependency_track_uuid(index, directory):
    store = _store(index, directory)
    origins = store.origins(PROJECT, [])

    assert len(origins) == 1
    assert origins[0]["mosaFoundBy"] == ["feeds"]
    assert origins[0]["component"]["uuid"] == DT_UUID
    assert origins[0]["vulnerability"]["vulnId"] == "CVE-2026-5"


def test_a_finding_both_give_is_marked_with_both_and_not_repeated(index, directory):
    store = _store(index, directory)
    origins = store.origins(
        PROJECT, [_dt_finding("pkg:pypi/lib@1.0", "CVE-2026-5")],
    )

    assert [finding["mosaFoundBy"] for finding in origins] == [["dependency-track", "feeds"]]


def test_a_feed_finding_the_other_system_lacks_is_added_beside_its_own(index, directory):
    store = _store(index, directory)
    origins = store.origins(
        PROJECT, [_dt_finding("pkg:pypi/lib@1.0", "CVE-9")],
    )

    assert [(f["vulnerability"]["vulnId"], f["mosaFoundBy"]) for f in origins] == [
        ("CVE-9", ["dependency-track"]),
        ("CVE-2026-5", ["feeds"]),
    ]


def test_a_feed_finding_without_a_uuid_to_place_it_on_is_left_out(index, directory):
    bom = _bom("pkg:pypi/lib@1.0")
    bom["components"][0]["bom-ref"] = "not-a-uuid"

    assert _store(index, directory, bom=bom).origins(PROJECT, []) == []


def test_statistics_count_each_finding_by_its_source():
    from mosa.logic import _found_by_key

    assert [_found_by_key(value) for value in (
        ["dependency-track"], ["feeds"], ["dependency-track", "feeds"], [], None,
    )] == ["dependency-track", "feeds", "both", "unmarked", "unmarked"]


def test_a_direct_finding_is_marked_as_the_feeds_give_it(index, directory):
    store = _store(index, directory)
    direct = {**_dt_finding("pkg:pypi/lib@1.0", "CVE-9"),
              "vulnerability": {"uuid": "v", "vulnId": "CVE-9", "mosaSource": "direct"}}

    assert [finding["mosaFoundBy"] for finding in store.origins(PROJECT, [direct])] == [["feeds"]]


@pytest.mark.asyncio
@pytest.mark.parametrize("connected", [True, False])
async def test_real_managed_match_stays_local_across_restart(index, directory, tmp_path, connected):
    from unittest.mock import AsyncMock

    from mosa.dt_cache import CacheManager

    manager = CacheManager(str(tmp_path / "cache"))
    store = _store(index, directory)
    manager.finding_origins = store.origins
    manager.feed_findings_on = lambda: True
    manager.stored_bom = lambda project: _bom_with_uuid("pkg:pypi/lib@1.0")
    manager.store.write(manager._findings_ref(PROJECT), [])
    sink = AsyncMock()
    [finding] = await manager.get_vulnerabilities(sink, PROJECT)
    assert finding["vulnerability"].get("mosaSource") != "direct"
    payload = dict(project_uuid=PROJECT, component_uuid=DT_UUID,
                   vulnerability_uuid=finding["vulnerability"]["uuid"],
                   state="NOT_AFFECTED", details="Reviewed", suppressed=False)
    [saved] = await manager.persist_assessment_updates([payload])
    assert saved["exported"] and manager.list_export_queue() == []
    restarted = CacheManager(manager.base_path)
    await restarted.flush_pending_updates(sink if connected else None)
    sink.update_analysis.assert_not_awaited()
    assert restarted.list_export_queue() == []
    assert restarted.get_assessment_overlay(PROJECT, DT_UUID, payload["vulnerability_uuid"])["analysisDetails"] == "Reviewed"


def test_qualified_package_and_alias_have_one_origin_row(index, directory):
    remote = _dt_finding("pkg:pypi/lib@1.0?arch=x86", "GHSA-aaaa-bbbb-cccc")
    [row] = _store(index, directory).origins(PROJECT, [remote])
    assert row["mosaFoundBy"] == ["dependency-track", "feeds"]


@pytest.mark.asyncio
async def test_comparison_reads_only_backend_rows(index, directory, tmp_path):
    from unittest.mock import AsyncMock

    from mosa.dt_cache import CacheManager
    from mosa.feed_comparison import FeedComparison

    manager = CacheManager(str(tmp_path / "cache"))
    manager.feed_findings_on = lambda: True
    manager.finding_origins = _store(index, directory).origins
    bom = _bom_with_uuid("pkg:pypi/lib@1.0")
    manager.stored_bom = lambda project: bom
    manager.store.write(manager._findings_ref(PROJECT), [])
    service = FeedComparison(index, matches=_store(index, directory), read_bom=AsyncMock(return_value=bom),
                             read_findings=manager.source_findings, knows=lambda project: True)
    assert len(await manager.get_vulnerabilities(None, PROJECT)) == 1
    comparison = (await service.report(None, PROJECT, system="Dependency-Track"))["comparison"]
    assert comparison["agreement"] == comparison["remote"] == 0
    assert comparison["feed_only_count"] == 1


def test_single_flight_and_independent_versions(index, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    service = feed_store_module.MatchingService(index)
    from concurrent.futures import Future

    ready = Barrier(4)

    class WaitingFuture(Future):
        def result(self, *args, **kwargs):
            ready.wait(timeout=5)
            return super().result(*args, **kwargs)

    monkeypatch.setattr(feed_store_module, "Future", WaitingFuture)
    calls = []

    def match():
        calls.append(1)
        ready.wait(timeout=5)
        return {"result": True}

    with ThreadPoolExecutor(4) as pool:
        results = [pool.submit(service.run, (key,), match) for key in ("a", "a", "b", "b")]
        assert all(result.result()["result"] for result in results)
    assert len(calls) == 2


def test_stale_bom_cannot_replace_current_document(index, directory):
    old = _bom("pkg:pypi/lib@1.0")
    current = _bom("pkg:pypi/lib@3.0")
    store = _store(index, directory, bom=old)
    previous = store.current_revision(PROJECT)
    store.matching.store().write(DocumentRef(KIND_BOM, PROJECT), current)
    assert store.refresh(PROJECT)
    assert store.read(PROJECT, previous) is None
    assert store.read(PROJECT, store.current_revision(PROJECT))["findings"] == []


def test_deletion_fences_inflight_publication_even_after_uuid_reuse(index, directory, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    service = _store(index, directory, refresh=False)
    database = service.matching.store()
    publish = database.matches.publish
    waiting, resume = Event(), Event()

    def delayed(*args, **kwargs):
        waiting.set()
        assert resume.wait(5)
        return publish(*args, **kwargs)

    monkeypatch.setattr(database.matches, "publish", delayed)
    with ThreadPoolExecutor(1) as pool:
        task = pool.submit(service.refresh, PROJECT)
        try:
            assert waiting.wait(5)
            database.delete_project_version(PROJECT)
            database.write(DocumentRef(KIND_BOM, PROJECT), _bom_with_uuid(PURL))
        finally:
            resume.set()
        assert task.result(timeout=5) is False
    for table in ("project_matches", "matched_findings", "matched_identities", "match_inputs"):
        assert not database._connection().execute(f"SELECT 1 FROM {table}").fetchall()
    assert service.refresh(PROJECT)


def test_only_changed_dependencies_rescan_and_reports_skip_finding_rows(index, directory, monkeypatch):
    service = _store(index, directory, refresh=False)
    database = service.matching.store()
    ref = DocumentRef(KIND_BOM, PROJECT)
    database.write(ref, _bom_with_uuid(PURL))
    reads = []

    def read_bom(project):
        reads.append(project)
        return database.read(ref)

    service = FeedFindings(service.matching, lambda: True, current_bom=read_bom)
    assert service.refresh(PROJECT)
    assert reads == [PROJECT]
    matches = database.matches
    owner = "dependency-track"
    queries = []
    database._connection().set_trace_callback(queries.append)
    try:
        assert not service.refresh(PROJECT)
        report = matches.read(PROJECT, owner, service.current_revision(PROJECT), findings=False)
        assert "coverage" in report and "findings" not in report
    finally:
        database._connection().set_trace_callback(None)
    assert not any("matched_findings" in q for q in queries)

    def update(name, aliases=()):
        index.write("osv:PyPI", [Advisory(
            source="osv:PyPI", advisory_id="GHSA-" + name, aliases=aliases,
            modified="2026-12-03T00:00:00Z", withdrawn=None, affected=(_affected(name),),
        )])

    update("other")
    with pytest.raises(MatchPending):
        service.origins(PROJECT, [])
    reads.clear()
    with monkeypatch.context() as patch:
        patch.setattr(feed_store_module, "version_findings", lambda *_: pytest.fail("unrelated change"))
        assert not service.refresh(PROJECT)
        assert matches.revision(PROJECT, owner) == service.current_revision(PROJECT)
    assert not reads
    update("related", ("CVE-2026-5",))
    assert service.refresh(PROJECT)
    assert reads == [PROJECT]
    database.write(ref, _bom_with_uuid("pkg:pypi/new@1.0"))
    assert service.refresh(PROJECT)
    assert not service.origins(PROJECT, [])
    update("new")
    assert service.refresh(PROJECT)
    assert service.origins(PROJECT, [])
