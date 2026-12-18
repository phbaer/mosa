"""A direct version in the cache manager (ADR 0024): what is read of it is
stored and followed like a Dependency-Track version, and its assessments are
recorded, exported to the direct backend and never sent to Dependency-Track."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from mosa.dt_cache import CacheManager
from mosa.matcher.advisory import Advisory, Affected, Event, Package, VersionRange
from mosa.matcher.mirror import MirrorStore
from mosa.ports import bom_component_uuid
from mosa.project_backends import (
    DirectProjectBackend,
    ManagedBackends,
    direct_project_uuid,
)
from mosa.sbom_upload_services import SbomUploadStore

EXPORT_MODES = ("auto", "manual", "disabled")


def _raw(name, version="1"):
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "metadata": {"component": {"type": "application", "name": "shop", "version": "1"}},
           "components": [{"type": "library", "name": name, "version": version,
                           "purl": f"pkg:pypi/{name}@{version}"}]}
    return json.dumps(bom).encode("utf-8")


def _advisories(tmp_path):
    """A mirror in which every version of ``first`` and ``second`` below 2 is vulnerable."""
    index = MirrorStore(str(tmp_path / "index.sqlite3"))
    fixed_in_2 = (VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", "2"))),)
    index.write("osv:PyPI", [
        Advisory(
            source="osv:PyPI", advisory_id=f"GHSA-{name}", aliases=(), modified="2026-12-01T00:00:00Z",
            withdrawn=None,
            affected=(Affected(package=Package(ecosystem="PyPI", name=name), purl=None, ranges=fixed_in_2),),
        )
        for name in ("first", "second")
    ])
    return index


def names(bom):
    """The component names, without the project's own root."""
    return [c["name"] for c in bom["components"] if c["name"] != "shop"]


@pytest.fixture
def shop(tmp_path, make_cache_manager):
    """The direct project "shop" 1 with one vulnerable component, wired as
    in ``main.py``: the backend reports what the cache manager's record
    exported, and the cache manager knows it as a local backend."""
    store = SbomUploadStore(path=str(tmp_path / "mosa.sqlite"))
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/app", _raw("first"), uploader="ci", token_id="t")
    cache = make_cache_manager(base_path=str(tmp_path / "cache"))
    direct = DirectProjectBackend(store, _advisories(tmp_path), cache.exported_assessment)
    cache.local_backends = (direct,)
    remote = AsyncMock()
    return SimpleNamespace(
        store=store, cache=cache, direct=direct, remote=remote,
        backends=ManagedBackends(remote, direct), uuid=direct_project_uuid("shop", "1"),
    )


def _payload(project_uuid, finding, details="Not reachable."):
    return {
        "project_uuid": project_uuid,
        "component_uuid": finding["component"]["uuid"],
        "vulnerability_uuid": finding["vulnerability"]["uuid"],
        "state": "NOT_AFFECTED",
        "details": details,
        "suppressed": False,
    }


def _key(payload):
    return (payload["project_uuid"], payload["component_uuid"], payload["vulnerability_uuid"])


async def _assess(shop, details="Not reachable."):
    """Read the version, assess its one finding and return the saved entry."""
    [finding] = await shop.cache.get_vulnerabilities(shop.backends, shop.uuid)
    payload = _payload(shop.uuid, finding, details)
    [entry] = await shop.cache.persist_assessment_updates([payload], author="rev")
    return payload, entry


def _stored_rows(cache, project_uuid):
    """How many rows the local store holds for the version, per table."""
    tables = ("source_findings", "source_project_vulnerabilities", "source_boms", "source_analyses")
    connection = cache.store._connection()
    return {
        table: connection.execute(
            f"SELECT COUNT(*) FROM {table} WHERE project_uuid = ?", (project_uuid,)
        ).fetchone()[0]
        for table in tables
    }


# -- stored like a Dependency-Track version -----------------------------------


async def test_the_bom_of_a_direct_version_is_stored_and_read_again_on_a_refresh(shop):
    first = await shop.cache.get_bom(shop.backends, shop.uuid)
    assert names(first) == ["first"]

    shop.store.accept("shop", "1", "ci/app", _raw("second"), uploader="ci", token_id="t")
    # The stored copy answers until the version is read again, as for
    # Dependency-Track. The scheduler reads it again after an upload.
    assert names(await shop.cache.get_bom(shop.backends, shop.uuid)) == ["first"]
    assert names(await shop.cache.get_bom(shop.backends, shop.uuid, refresh=True)) == ["second"]
    assert names(await shop.cache.get_bom(shop.backends, shop.uuid)) == ["second"]
    assert shop.remote.mock_calls == []


async def test_the_vulnerabilities_of_a_direct_version_are_stored_and_read_again_on_a_refresh(shop):
    first = await shop.cache.get_project_vulnerabilities(shop.backends, shop.uuid)
    assert [v["vulnId"] for v in first] == ["GHSA-first"]

    shop.store.accept("shop", "1", "ci/app", _raw("second"), uploader="ci", token_id="t")
    stored = await shop.cache.get_project_vulnerabilities(shop.backends, shop.uuid)
    assert [v["vulnId"] for v in stored] == ["GHSA-first"]
    again = await shop.cache.get_project_vulnerabilities(shop.backends, shop.uuid, refresh=True)
    assert [v["vulnId"] for v in again] == ["GHSA-second"]
    assert shop.remote.mock_calls == []


async def test_a_read_is_recorded_and_the_version_belongs_to_the_backend_that_lists_it(shop):
    await shop.cache.get_vulnerabilities(shop.backends, shop.uuid)
    # A read alone does not say whose the version is.
    assert shop.cache.sync_state.row(shop.uuid)["backend"] == ""
    assert shop.cache.sync_state.local_versions() == []

    await shop.cache.record_local_versions()
    row = shop.cache.sync_state.row(shop.uuid)
    assert (row["backend"], row["product_name"], row["version"]) == ("direct", "direct:shop", "1")
    assert [v["project_uuid"] for v in shop.cache.sync_state.local_versions()] == [shop.uuid]
    assert shop.cache.local_project_versions() == [
        {"uuid": shop.uuid, "name": "direct:shop", "version": "1", "mosaSource": "direct"}
    ]


async def test_the_stored_bom_states_the_component_uuid_the_findings_use(shop):
    [finding] = await shop.cache.get_vulnerabilities(shop.backends, shop.uuid)
    bom = await shop.cache.get_bom(shop.backends, shop.uuid)
    [component] = [c for c in bom["components"] if c["name"] == "first"]
    assert bom_component_uuid(component) == finding["component"]["uuid"]
    # The uploader's own reference stays what it was.
    assert component.get("bom-ref") != finding["component"]["uuid"]


async def test_remote_vulnerabilities_are_still_read_once_and_cached(tmp_path):
    remote = AsyncMock()
    remote.get_project_vulnerabilities.return_value = [{"vulnId": "CVE-1"}]
    cache = CacheManager(base_path=str(tmp_path / "cache"))

    await cache.get_project_vulnerabilities(remote, "remote-uuid")
    again = await cache.get_project_vulnerabilities(remote, "remote-uuid")

    assert again == [{"vulnId": "CVE-1"}]
    assert remote.get_project_vulnerabilities.await_count == 1


async def test_a_remote_project_is_still_read_once_and_cached(tmp_path):
    remote = AsyncMock()
    remote.get_bom.return_value = {"components": [{"name": "remote-lib"}]}
    cache = CacheManager(base_path=str(tmp_path / "cache"))

    await cache.get_bom(remote, "remote-uuid")
    again = await cache.get_bom(remote, "remote-uuid")

    assert again["components"] == [{"name": "remote-lib"}]
    assert remote.get_bom.await_count == 1


# -- assessments ----------------------------------------------------------------


async def test_an_assessment_of_a_direct_finding_is_saved_and_read_back(shop):
    payload, entry = await _assess(shop)
    key = _key(payload)

    # Exported at once: the record is its only copy and holds it as synced.
    assert entry["exported"] is True
    record = shop.cache.assessment_outbox.get_overlay(key)
    assert (record["sync_status"], record["revision"]) == ("synced", 1)
    assert shop.cache.assessment_outbox.list_pending() == []

    # The backend reports it, on the finding and on its own.
    analysis = await shop.direct.get_analysis(*key)
    assert analysis["analysisState"] == "NOT_AFFECTED"
    assert "Not reachable." in analysis["analysisDetails"]
    [live] = await shop.direct.get_vulnerabilities(shop.uuid)
    assert live["analysis"] == analysis

    # And so does a new read through the cache manager.
    [finding] = await shop.cache.get_vulnerabilities(shop.backends, shop.uuid, refresh=True)
    assert finding["analysis"]["analysisState"] == "NOT_AFFECTED"
    assert "Not reachable." in finding["analysis"]["analysisDetails"]
    assert shop.remote.mock_calls == []


async def test_an_assessment_of_a_direct_finding_survives_the_next_reads_without_a_review(shop):
    payload, _entry = await _assess(shop)
    key = _key(payload)

    for _read in range(2):
        result = await shop.cache.import_findings(shop.backends, shop.uuid)
        assert (result.went, result.returned, result.carried_over) == ({}, 0, [])

    record = shop.cache.assessment_outbox.get_overlay(key)
    assert (record["sync_status"], record["revision"]) == ("synced", 1)
    assert "[Status: Pending Review]" not in record["analysisDetails"]
    assert shop.cache.list_export_queue() == []
    # Nothing was read one by one either: the finding carries its details.
    [finding] = await shop.cache.get_vulnerabilities(shop.backends, shop.uuid)
    assert finding["analysis"]["analysisState"] == "NOT_AFFECTED"
    assert "[Status: Pending Review]" not in finding["analysis"]["analysisDetails"]


@pytest.mark.parametrize("mode", EXPORT_MODES)
async def test_an_assessment_of_a_direct_version_is_exported_in_every_mode_and_never_reaches_dependency_track(
    shop, monkeypatch, mode,
):
    monkeypatch.setenv("MOSA_EXPORT_MODE", mode)
    [finding] = await shop.cache.get_vulnerabilities(shop.backends, shop.uuid)
    remote_payload = {
        "project_uuid": "remote-version", "component_uuid": "c", "vulnerability_uuid": "v",
        "state": "NOT_AFFECTED", "details": "Safe", "suppressed": False,
    }
    direct_payload = _payload(shop.uuid, finding)

    by_key = {
        _key(entry["payload"]): entry
        for entry in await shop.cache.persist_assessment_updates([remote_payload, direct_payload])
    }

    # The direct one went out with the save; the other waits for its mode.
    assert by_key[_key(direct_payload)]["exported"] is True
    assert not by_key[_key(remote_payload)].get("exported")
    assert shop.cache.assessment_outbox.get_overlay(_key(direct_payload))["sync_status"] == "synced"
    assert [entry["payload"]["project_uuid"] for entry in shop.cache.assessment_outbox.list_pending()] \
        == ["remote-version"]

    # The background step, with and without Dependency-Track.
    await shop.cache.export_if_automatic(None)
    ran = await shop.cache.export_if_automatic(shop.remote)
    assert ran is (mode == "auto")
    sent = [call.kwargs["project_uuid"] for call in shop.remote.update_analysis.await_args_list]
    assert sent == (["remote-version"] if mode == "auto" else [])


async def test_a_waiting_assessment_of_a_direct_version_is_listed_with_its_project(shop, monkeypatch):
    """The export queue names the direct project of a waiting entry, and does
    not show it as an entry of a project that was deleted."""
    await shop.cache.record_local_versions()
    [finding] = await shop.cache.get_vulnerabilities(shop.backends, shop.uuid)
    shop.cache.assessment_outbox.enqueue_many([_payload(shop.uuid, finding)])

    [waiting] = shop.cache.list_export_queue()

    assert waiting["project_known"] is True
    assert (waiting["project_name"], waiting["project_version"]) == ("direct:shop", "1")


@pytest.mark.parametrize("mode", EXPORT_MODES)
async def test_native_save_never_calls_an_export_sink(
    shop, monkeypatch, mode,
):
    monkeypatch.setenv("MOSA_EXPORT_MODE", mode)
    await shop.cache.record_local_versions()
    [finding] = await shop.cache.get_vulnerabilities(shop.backends, shop.uuid)
    payload = _payload(shop.uuid, finding)
    monkeypatch.setattr(shop.direct, "update_analysis", AsyncMock(side_effect=RuntimeError("busy")))

    [entry] = await shop.cache.persist_assessment_updates([payload])
    assert entry["exported"] is True
    shop.direct.update_analysis.assert_not_awaited()
    assert shop.cache.assessment_outbox.list_pending() == []
    assert shop.cache.assessment_outbox.get_overlay(_key(payload))["sync_status"] == "synced"
    assert shop.remote.mock_calls == []


async def test_a_queued_assessment_of_a_deleted_direct_version_never_reaches_dependency_track(
    shop, monkeypatch,
):
    await shop.cache.record_local_versions()
    [finding] = await shop.cache.get_vulnerabilities(shop.backends, shop.uuid)
    payload = _payload(shop.uuid, finding)
    shop.cache.assessment_outbox.enqueue_many([payload])
    assert len(shop.cache.assessment_outbox.list_pending()) == 1

    # The version is deleted while its assessment still waits. The sync state
    # remembers whose it was, so the entry still goes to the direct backend.
    shop.store.remove_version("shop", "1")
    await shop.cache.record_local_versions()
    await shop.cache.forget_project_version(shop.uuid)
    assert shop.cache.sync_state.row(shop.uuid)["status"] == "gone"

    attempted = await shop.cache.flush_pending_updates(shop.remote, manual=True)

    assert not attempted
    assert shop.cache.assessment_outbox.list_pending() == []
    assert shop.remote.mock_calls == []


async def test_dependency_track_is_not_asked_while_a_local_backend_cannot_be_listed(shop, monkeypatch):
    """Whose a version is must be known before anything is sent."""
    await shop.cache.persist_assessment_updates([{
        "project_uuid": "remote-version", "component_uuid": "c", "vulnerability_uuid": "v",
        "state": "NOT_AFFECTED", "details": "Safe", "suppressed": False,
    }])
    monkeypatch.setattr(shop.direct, "owns", AsyncMock(side_effect=RuntimeError("locked")))

    with pytest.raises(RuntimeError):
        await shop.cache.flush_pending_updates(shop.remote)

    assert shop.remote.mock_calls == []
    assert len(shop.cache.assessment_outbox.list_pending()) == 1


async def test_a_re_upload_that_replaces_a_component_carries_its_assessment_over(shop):
    payload, _entry = await _assess(shop)
    old_key = _key(payload)

    # The same package in a newer version that is still vulnerable.
    shop.store.accept("shop", "1", "ci/app", _raw("first", "1.5"), uploader="ci", token_id="t")
    result = await shop.cache.import_findings(shop.backends, shop.uuid)

    [finding] = result.findings
    new_key = (shop.uuid, finding["component"]["uuid"], finding["vulnerability"]["uuid"])
    assert new_key != old_key
    assert result.carried_over == [new_key]
    carried = shop.cache.assessment_outbox.get_overlay(new_key)
    assert carried["analysisState"] == "NOT_AFFECTED"
    assert "Not reachable." in carried["analysisDetails"]
    # A new version of the component: a reviewer confirms it, as for
    # Dependency-Track.
    assert "[Status: Pending Review]" in carried["analysisDetails"]
    assert shop.cache.assessment_outbox.get_overlay(old_key)["sync_status"] == "superseded"
    old = shop.cache.finding_lifecycle.presence(shop.uuid)[(old_key[1], old_key[2])]
    assert (old["status"], old["gone_reason"], old["carry_over"]) == ("gone", "replaced", "carried")

    # The carried value is exported to the direct backend like a saved one.
    await shop.cache.export_if_automatic(None)
    assert shop.cache.assessment_outbox.list_pending() == []
    assert (await shop.direct.get_analysis(*new_key))["analysisState"] == "NOT_AFFECTED"
    assert shop.remote.mock_calls == []


async def test_a_finding_that_goes_while_its_component_stays_is_no_longer_matched(shop, tmp_path):
    """The BOM of a direct version names its components by other references
    than the findings do. The stated UUID tells that the component stayed."""
    payload, _entry = await _assess(shop)
    # The advisory is withdrawn: the component stays, its finding goes.
    shop.direct._advisories.write("osv:PyPI", [Advisory(
        source="osv:PyPI", advisory_id="GHSA-first", aliases=(), modified="2026-12-02T00:00:00Z",
        withdrawn="2026-12-02T00:00:00Z", affected=(),
    )])

    result = await shop.cache.import_findings(shop.backends, shop.uuid)

    assert result.findings == []
    assert result.went == {"no_longer_matched": 1}


# -- deletion --------------------------------------------------------------------


async def test_deleting_a_direct_version_removes_what_was_stored_of_it(shop):
    payload, _entry = await _assess(shop)
    await shop.cache.get_project_vulnerabilities(shop.backends, shop.uuid)
    await shop.cache.get_bom(shop.backends, shop.uuid)
    await shop.cache.record_local_versions()
    await shop.cache.flush_cache_writes()
    before = _stored_rows(shop.cache, shop.uuid)
    assert before["source_findings"] == 1 and before["source_boms"] == 1
    assert before["source_project_vulnerabilities"] == 1 and before["source_analyses"] == 0

    shop.store.remove_version("shop", "1")
    await shop.cache.forget_project_version(shop.uuid)

    assert set(_stored_rows(shop.cache, shop.uuid).values()) == {0}
    row = shop.cache.sync_state.row(shop.uuid)
    assert (row["status"], row["backend"], row["findings_digest"], row["last_success_at"]) \
        == ("gone", "direct", None, None)
    # Nothing of the deleted version is served from a stored copy.
    for path in (shop.cache._findings_ref(shop.uuid), shop.cache._bom_ref(shop.uuid)):
        assert shop.cache._load_project_cache(path, None) is None
    # The assessment record is mosa's own and stays.
    assert shop.cache.assessment_outbox.get_overlay(_key(payload)) is not None


async def test_a_version_created_again_under_the_same_uuid_starts_with_a_first_import(shop):
    await shop.cache.get_vulnerabilities(shop.backends, shop.uuid)
    await shop.cache.record_local_versions()
    shop.store.remove_version("shop", "1")
    await shop.cache.forget_project_version(shop.uuid)

    shop.store.accept("shop", "1", "ci/app", _raw("second"), uploader="ci", token_id="t")
    await shop.cache.record_local_versions()

    row = shop.cache.sync_state.row(shop.uuid)
    assert (row["status"], row["backend"], row["last_success_at"]) == ("never_synced", "direct", None)
    [finding] = await shop.cache.get_vulnerabilities(shop.backends, shop.uuid)
    assert finding["vulnerability"]["vulnId"] == "GHSA-second"
