"""The sync scheduler and local backends (ADR 0024): one scheduler follows
the versions of every backend. A direct version is read from its backend
object, also while Dependency-Track is down, and is never named to it."""

import json

import httpx

from mosa.matcher.advisory import Advisory, Affected, Event, Package, VersionRange
from mosa.matcher.mirror import MirrorStore
from mosa.project_backends import DirectProjectBackend, direct_project_uuid
from mosa.sbom_upload_services import SbomUploadStore
from tests.test_source_sync import Source, _scheduler

SHOP = direct_project_uuid("shop", "1")


def _raw(*names):
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "metadata": {"component": {"type": "application", "name": "shop", "version": "1"}},
           "components": [{"type": "library", "name": name, "version": "1", "purl": f"pkg:pypi/{name}@1"}
                          for name in names]}
    return json.dumps(bom).encode("utf-8")


def _advisory(name):
    """Every version of the package ``name`` below 2 is vulnerable."""
    fixed_in_2 = (VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", "2"))),)
    return Advisory(
        source="osv:PyPI", advisory_id=f"GHSA-{name}", aliases=(), modified="2026-12-01T00:00:00Z",
        withdrawn=None,
        affected=(Affected(package=Package(ecosystem="PyPI", name=name), purl=None, ranges=fixed_in_2),),
    )


class CountingDirect(DirectProjectBackend):
    """The direct backend, counting how often a version's findings are read."""

    reads = 0

    async def get_vulnerabilities(self, project_uuid, cve=None, *, analysis_details=True):
        self.reads += 1
        return await super().get_vulnerabilities(project_uuid, cve, analysis_details=analysis_details)


def _with_shop(tmp_path, **options):
    """A scheduler whose cache manager has the direct project "shop" 1, with
    one vulnerable component, as its local backend."""
    scheduler, manager, hub, clock = _scheduler(tmp_path / "cache", **options)
    store = SbomUploadStore(path=str(tmp_path / "mosa.sqlite"))
    store.create_direct_project("shop", created_by="admin")
    store.accept("shop", "1", "ci/app", _raw("first"), uploader="ci", token_id="t")
    mirror = MirrorStore(str(tmp_path / "index.sqlite3"))
    mirror.write("osv:PyPI", [_advisory("first")])
    direct = CountingDirect(store, mirror, manager.exported_assessment)
    manager.local_backends = (direct,)
    return scheduler, manager, hub, clock, store, mirror, direct


def _stored_ids(manager, project_uuid=SHOP):
    findings = manager._load_project_cache(manager._findings_ref(project_uuid), None)
    return None if findings is None else [finding["vulnerability"]["vulnId"] for finding in findings]


def _open_the_breaker(scheduler):
    for _ in range(5):
        scheduler.breaker.failure(httpx.ConnectError("down"))
    assert scheduler.breaker.open


async def test_an_upload_is_read_and_announced_while_dependency_track_is_down(tmp_path):
    # Nobody uses mosa either: a read someone asked for runs anyway.
    scheduler, manager, hub, _clock, _store, _mirror, _direct = _with_shop(tmp_path, active=False)
    source = Source()
    _open_the_breaker(scheduler)

    # What the upload route does after it stored the SBOM.
    await scheduler.local_version_changed(SHOP, by="ci")
    row = manager.sync_state.row(SHOP)
    assert (row["backend"], row["requested_by"], row["product_name"]) == ("direct", "ci", "direct:shop")

    await scheduler.run_cycle(source)

    assert source.calls == []
    assert _stored_ids(manager) == ["GHSA-first"]
    row = manager.sync_state.row(SHOP)
    assert (row["status"], row["requested_at"]) == ("synced", None)
    assert [event["uuid"] for event in hub.of("version.synced")] == [SHOP]
    assert scheduler.breaker.open
    await manager.close()


async def test_one_scheduler_follows_the_versions_of_every_backend(tmp_path):
    scheduler, manager, hub, _clock, _store, _mirror, direct = _with_shop(tmp_path, concurrency=3)
    source = Source()

    await scheduler.run_cycle(source)

    backends = {row["project_uuid"]: row["backend"] for row in manager.sync_state.rows()}
    assert backends == {"a1": "dependency-track", "b1": "dependency-track", SHOP: "direct"}
    assert sorted(event["uuid"] for event in hub.of("version.synced")) == sorted(["a1", "b1", SHOP])
    assert _stored_ids(manager) == ["GHSA-first"]
    # Each version was read from its own backend, and only from it.
    assert sorted(source.synced()) == ["a1", "b1"]
    assert all(SHOP not in call for call in source.calls)
    assert direct.reads == 1
    await manager.close()


async def test_a_version_is_read_again_only_when_a_change_hint_moved(tmp_path):
    scheduler, manager, _hub, clock, store, mirror, direct = _with_shop(tmp_path)
    source = Source()
    await scheduler.run_cycle(source)
    assert direct.reads == 1

    # Nothing changed: recording the list again makes nothing due.
    scheduler.local_versions_changed()
    clock.advance(20)
    await scheduler.run_cycle(source)
    assert direct.reads == 1

    # An upload that no route announced waits for the next list.
    store.accept("shop", "1", "ci/app", _raw("first", "second"), uploader="ci", token_id="t")
    mirror.write("osv:PyPI", [_advisory("second")])
    await scheduler.run_cycle(source)
    assert direct.reads == 1

    scheduler.local_versions_changed()
    clock.advance(20)
    await scheduler.run_cycle(source)

    assert direct.reads == 2
    assert sorted(_stored_ids(manager)) == ["GHSA-first", "GHSA-second"]
    await manager.close()


async def test_a_mirror_change_alone_leads_to_a_re_read_of_the_findings(tmp_path):
    scheduler, manager, _hub, clock, store, mirror, direct = _with_shop(tmp_path)
    store.accept("shop", "1", "ci/app", _raw("first", "second"), uploader="ci", token_id="t")
    source = Source()
    await scheduler.run_cycle(source)
    assert _stored_ids(manager) == ["GHSA-first"]

    mirror.write("osv:PyPI", [_advisory("second")])
    scheduler.local_versions_changed()
    scheduler.plan = _recording(scheduler.plan, reasons := [], scheduler)
    clock.advance(20)
    await scheduler.run_cycle(source)

    assert reasons == ["change hint: analysis"]
    assert sorted(_stored_ids(manager)) == ["GHSA-first", "GHSA-second"]
    await manager.close()


async def test_a_requested_check_reads_every_local_version_again_although_nothing_changed(tmp_path):
    # The administrator's "check all projects again": no hint moved, nobody
    # uses mosa, and Dependency-Track is not asked for anything.
    scheduler, manager, hub, clock, store, _mirror, direct = _with_shop(tmp_path)
    store.accept("shop", "2", "ci/app", _raw("first"), uploader="ci", token_id="t")
    source = Source()
    await scheduler.run_cycle(source)
    assert direct.reads == 2
    events_before = len(hub.events)
    source.calls.clear()

    requests = await scheduler.request_local_reads(by="admin")

    other = str(direct_project_uuid("shop", "2"))
    assert sorted(entry["project_uuid"] for entry in requests) == sorted([SHOP, other])
    assert all(entry["new"] for entry in requests)
    # Asked again before the reads ran: the waiting requests are kept.
    assert not any(entry["new"] for entry in await scheduler.request_local_reads(by="admin"))

    clock.advance(1)
    await scheduler.run_cycle(source)

    assert direct.reads == 4
    # Both were read and say so; nothing changed, so nothing is announced as new.
    after = hub.events[events_before:]
    assert {data["uuid"] for kind, data in after if kind == "version.sync_state"} == {SHOP, other}
    assert not [data for kind, data in after if kind == "version.synced"]
    assert not any(call[0] == "sync" for call in source.calls if isinstance(call, tuple))
    assert manager.sync_state.row(SHOP)["requested_at"] is None
    await manager.close()


async def test_a_requested_check_includes_a_version_no_list_has_recorded_yet(tmp_path):
    scheduler, manager, _hub, _clock, store, _mirror, _direct = _with_shop(tmp_path)
    assert manager.sync_state.row(SHOP) is None

    requests = await scheduler.request_local_reads(by="admin")

    assert [entry["project_uuid"] for entry in requests] == [SHOP]
    assert manager.sync_state.row(SHOP)["requested_by"] == "admin"
    await manager.close()


async def test_a_new_release_reads_every_local_version_again(tmp_path):
    # What a release finds may differ although uploads and advisories are the same.
    scheduler, manager, _hub, clock, _store, _mirror, direct = _with_shop(tmp_path)
    source = Source()
    await scheduler.run_cycle(source)
    assert direct.reads == 1

    direct._matcher_revision = "2.0.0"
    scheduler.local_versions_changed()
    scheduler.plan = _recording(scheduler.plan, reasons := [], scheduler)
    clock.advance(20)
    await scheduler.run_cycle(source)

    assert reasons == ["change hint: analysis"]
    assert direct.reads == 2
    await manager.close()


def _recording(plan, reasons, scheduler):
    """``plan``, noting why the direct version was queued."""
    def planned(**options):
        plan(**options)
        if SHOP in scheduler.queue:
            reasons.append(scheduler.queue[SHOP].reason)
    return planned


async def test_a_deleted_version_is_forgotten_and_not_read_again(tmp_path):
    scheduler, manager, hub, clock, store, _mirror, direct = _with_shop(tmp_path)
    source = Source()
    await scheduler.run_cycle(source)
    assert _stored_ids(manager) == ["GHSA-first"]

    # What the route does after it deleted the version.
    store.remove_version("shop", "1")
    await scheduler.forget_version(SHOP)

    assert _stored_ids(manager) is None
    assert manager.sync_state.row(SHOP)["status"] == "gone"
    assert hub.of("version.sync_state")[-1]["uuid"] == SHOP
    assert hub.of("version.sync_state")[-1]["status"] == "gone"
    clock.advance(20)
    await scheduler.run_cycle(source)
    assert direct.reads == 1 and SHOP not in scheduler.queue
    assert all(SHOP not in call for call in source.calls)
    await manager.close()


async def test_deleting_the_last_upload_of_a_version_forgets_it(tmp_path):
    scheduler, manager, _hub, _clock, store, _mirror, _direct = _with_shop(tmp_path)
    await scheduler.run_cycle(Source())
    assert _stored_ids(manager) == ["GHSA-first"]

    # The route reports a change; the version no longer exists.
    store.remove_version("shop", "1")
    await scheduler.local_version_changed(SHOP, by="admin")

    assert _stored_ids(manager) is None
    assert manager.sync_state.row(SHOP)["status"] == "gone"
    await manager.close()


async def test_a_direct_version_stays_out_of_what_only_dependency_track_answers(tmp_path, monkeypatch):
    scheduler, manager, _hub, _clock, _store, _mirror, direct = _with_shop(tmp_path)
    source = Source()
    await scheduler.run_cycle(source)
    calls_before = list(source.calls)

    # The portfolio pass lists findings of the whole source in one call.
    scheduler.queue.clear()
    manager.sync_state.request([SHOP, "a1"], by="rev")
    scheduler.plan()
    assert scheduler._pass_candidates() in ([], ["a1"])
    assert SHOP not in scheduler._pass_candidates()

    # "Analyse again" is a plain read for it, also with exports disabled
    # and although this source takes no analysis requests.
    monkeypatch.setenv("MOSA_EXPORT_MODE", "disabled")
    manager.sync_state.cancel_requests([SHOP])
    assert await scheduler.request_analysis([SHOP], by="rev") == [SHOP]
    assert manager.sync_state.row(SHOP)["requested_by"] == "rev"
    assert source.calls == calls_before
    await manager.close()


async def test_a_version_no_project_list_has_named_is_not_read_in_the_background(tmp_path):
    """A read that a request asked for creates the row. Whose the version
    is, is not known then, so Dependency-Track is not asked for it."""
    scheduler, manager, _hub, _clock, _store, _mirror, _direct = _with_shop(tmp_path)
    manager.sync_state.record_failure("unlisted", RuntimeError("failed"))
    assert manager.sync_state.row("unlisted")["backend"] == ""
    source = Source()
    source.projects = []  # an incomplete start: the list names nothing yet

    scheduler.plan()

    assert "unlisted" not in scheduler.queue
    assert await scheduler.request_analysis(["unlisted"], by="rev") == []
    assert source.calls == []
    await manager.close()
