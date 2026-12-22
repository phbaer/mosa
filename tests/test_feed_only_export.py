"""A finding only the feeds give is assessed in mosa and never exported (ADR 0038, decision 15, step 4)."""

from unittest.mock import AsyncMock, Mock

import pytest

from mosa.assessment_routing import Destination
from mosa.dt_cache import CacheManager

PROJECT = "project-1"
DT_KEY = (PROJECT, "c-dt", "v-dt")
FEED_KEY = (PROJECT, "c-feed", "v-feed")


def _feed_finding():
    return {
        "component": {"uuid": "c-feed", "name": "lib", "version": "1.0", "purl": "pkg:pypi/lib@1.0"},
        "vulnerability": {"uuid": "v-feed", "vulnId": "CVE-2026-7", "source": "OSV", "aliases": []},
        "analysis": {"state": "NOT_SET", "isSuppressed": False},
        "mosaFoundBy": ["feeds"],
    }


def _origins(project_uuid, findings):
    """Stands in for the feed findings: one finding only the feeds give."""
    return [{**finding, "mosaFoundBy": ["dependency-track"]} for finding in findings] + [_feed_finding()]


def _dt_finding():
    return {
        "component": {"uuid": "c-dt", "name": "lib", "version": "1.0", "purl": "pkg:pypi/lib@1.0"},
        "vulnerability": {"uuid": "v-dt", "vulnId": "CVE-2026-8", "source": "OSV", "aliases": []},
        "analysis": {"state": "NOT_SET", "isSuppressed": False},
    }


def _store_findings(manager):
    """The version's Dependency-Track findings are stored, as they are once a user has seen them."""
    manager.store.write(manager._findings_ref(PROJECT), [_dt_finding()])


def _save(manager, key, text="Reviewed."):
    project_uuid, component_uuid, vulnerability_uuid = key
    return manager.persist_assessment_updates([{
        "project_uuid": project_uuid, "component_uuid": component_uuid,
        "vulnerability_uuid": vulnerability_uuid, "state": "NOT_AFFECTED", "details": text, "suppressed": False,
    }], origin="user")


def _queued(manager):
    return [entry for entry in manager.list_export_queue()]


@pytest.mark.asyncio
async def test_a_feed_only_assessment_is_kept_and_never_sent(tmp_path):
    manager = CacheManager(base_path=str(tmp_path))
    _store_findings(manager)
    manager.finding_origins = _origins
    manager.feed_findings_on = lambda: True
    client = AsyncMock()

    await _save(manager, FEED_KEY)
    await manager.flush_pending_updates(client)

    client.update_analysis.assert_not_awaited()
    assert _queued(manager) == []
    assert manager.get_assessment_overlay(*FEED_KEY)["analysisDetails"] == "Reviewed."


@pytest.mark.asyncio
async def test_a_dependency_track_assessment_is_still_exported(tmp_path):
    manager = CacheManager(base_path=str(tmp_path))
    _store_findings(manager)
    manager.finding_origins = _origins
    manager.feed_findings_on = lambda: True
    client = AsyncMock()

    await _save(manager, DT_KEY)
    await manager.flush_pending_updates(client)

    client.update_analysis.assert_awaited_once()
    assert "c-dt" in str(client.update_analysis.await_args)


@pytest.mark.asyncio
async def test_an_export_queued_before_the_finding_was_known_is_dropped_not_sent(tmp_path):
    manager = CacheManager(base_path=str(tmp_path))
    _store_findings(manager)
    client = AsyncMock()
    await _save(manager, FEED_KEY)
    assert len(_queued(manager)) == 1

    manager.finding_origins = _origins
    manager.feed_findings_on = lambda: True
    await manager.flush_pending_updates(client)

    client.update_analysis.assert_not_awaited()
    assert _queued(manager) == []


@pytest.mark.asyncio
async def test_while_the_feed_findings_are_off_nothing_is_held_back(tmp_path):
    manager = CacheManager(base_path=str(tmp_path))
    client = AsyncMock()

    await _save(manager, FEED_KEY)
    await manager.flush_pending_updates(client)

    client.update_analysis.assert_awaited_once()


@pytest.mark.asyncio
async def test_a_direct_projects_assessment_is_exported_even_though_its_finding_is_marked_feeds(tmp_path):
    """Direct findings are the feeds' own (ADR 0038, decision 15): they are never feed-only held back."""
    manager = CacheManager(base_path=str(tmp_path))

    def direct_origins(project_uuid, findings):
        return [{**_feed_finding(), "vulnerability": {"uuid": "v-feed", "vulnId": "CVE-2026-7",
                                                      "mosaSource": "direct"}, "mosaFoundBy": ["feeds"]}]

    manager.finding_origins = direct_origins
    client = AsyncMock()

    await _save(manager, FEED_KEY)
    await manager.flush_pending_updates(client)

    assert manager.routing.classify([FEED_KEY], enabled=False)[FEED_KEY] == Destination.SOURCE


@pytest.mark.asyncio
async def test_while_the_setting_is_on_an_assessment_is_held_when_the_version_findings_are_missing(tmp_path, caplog):
    """The source of a finding is unknown until its version's findings are stored: nothing is sent
    and nothing is recorded in mosa; the entry stays queued, and the hold is logged (ADR 0038, decision 15)."""
    manager = CacheManager(base_path=str(tmp_path))
    manager.finding_origins = _origins
    manager.feed_findings_on = lambda: True
    client = AsyncMock()

    await _save(manager, DT_KEY)
    with caplog.at_level("INFO", logger="mosa.assessment_export"):
        await manager.flush_pending_updates(client)

    client.update_analysis.assert_not_awaited()
    assert len(_queued(manager)) == 1
    assert any("Assessment held for version" in record.getMessage() for record in caplog.records)


@pytest.mark.asyncio
async def test_while_the_setting_is_off_missing_findings_do_not_hold_an_assessment(tmp_path):
    manager = CacheManager(base_path=str(tmp_path))
    manager.finding_origins = _origins
    manager.feed_findings_on = lambda: False
    client = AsyncMock()

    await _save(manager, DT_KEY)
    await manager.flush_pending_updates(client)

    client.update_analysis.assert_awaited_once()


@pytest.mark.asyncio
async def test_a_dependency_track_assessment_is_exported_once_its_version_findings_are_stored(tmp_path):
    manager = CacheManager(base_path=str(tmp_path))
    manager.finding_origins = _origins
    manager.feed_findings_on = lambda: True
    _store_findings(manager)
    client = AsyncMock()

    await _save(manager, DT_KEY)
    await manager.flush_pending_updates(client)

    client.update_analysis.assert_awaited_once()
    assert manager.routing.classify([DT_KEY], enabled=True)[DT_KEY] == Destination.SOURCE


@pytest.mark.asyncio
async def test_batch_reads_origins_once_per_version(tmp_path):
    from unittest.mock import Mock

    read = Mock(side_effect=_origins)
    manager = CacheManager(base_path=str(tmp_path), finding_origins=read, feed_findings_on=lambda: True)
    _store_findings(manager)
    rows = [dict(project_uuid=PROJECT, component_uuid=c, vulnerability_uuid=v,
                 state="NOT_AFFECTED", details="Reviewed", suppressed=False)
            for _, c, v in (DT_KEY, FEED_KEY)]
    saved = await manager.persist_assessment_updates(rows)
    assert len(saved) == 2
    read.assert_called_once()
    client = AsyncMock()
    await manager.flush_pending_updates(client)
    client.update_analysis.assert_awaited_once()
    assert client.update_analysis.await_args.kwargs["vulnerability_uuid"] == DT_KEY[2]
    assert "_mosa_destination" not in client.update_analysis.await_args.kwargs


def _payload(key):
    return dict(project_uuid=key[0], component_uuid=key[1], vulnerability_uuid=key[2],
                state="NOT_AFFECTED", details="Reviewed", suppressed=False)


@pytest.mark.asyncio
async def test_bulk_local_save_commits_history_without_per_row_connections(tmp_path, monkeypatch):
    manager = CacheManager(str(tmp_path))
    _store_findings(manager)
    keys = [(PROJECT, f"c-{i}", "v-feed") for i in range(100)]
    manager.finding_origins = lambda *_: [{**_feed_finding(), "component": {"uuid": key[1]}} for key in keys]
    manager.feed_findings_on = lambda: True
    outbox = manager.assessment_outbox
    connect = Mock(wraps=outbox._connect)
    monkeypatch.setattr(outbox, "_connect", connect)
    saved = await manager.persist_assessment_updates([_payload(key) for key in keys])
    assert len(saved) == 100 and all(entry["exported"] for entry in saved)
    assert connect.call_count == 1
    assert not outbox.list_pending()
    assert all(outbox.get_revision(key) == 1 for key in keys)
    assert len(outbox.list_revisions(keys[-1])) == 1

    # A history failure halfway through an edit must roll back every value.
    append = outbox._append_revision

    def fail_midway(connection, key, *args, **kwargs):
        if key == keys[50]:
            raise RuntimeError("history unavailable")
        return append(connection, key, *args, **kwargs)

    monkeypatch.setattr(outbox, "_append_revision", fail_midway)
    with pytest.raises(RuntimeError, match="history unavailable"):
        await manager.persist_assessment_updates([{**_payload(key), "details": "Changed"} for key in keys])
    assert len(outbox.list_revisions(keys[0])) == 1
    assert all(outbox.get_revision(key) == 1 for key in keys)
    assert not outbox.list_pending()


@pytest.mark.asyncio
async def test_legacy_entry_requires_evidence_and_failed_ack_is_not_reported(tmp_path, monkeypatch):
    manager = CacheManager(str(tmp_path))
    outbox = manager.assessment_outbox
    [entry] = outbox.enqueue_many([_payload(FEED_KEY)])
    sink = AsyncMock()
    await manager.flush_pending_updates(sink)
    assert outbox.pending_revision(FEED_KEY) == entry["revision"]
    manager.store.matches.publish(PROJECT, "dependency-track", "rev", {"findings": [_feed_finding()]}, generation=0, inputs=(), scan_counter=0)
    acknowledge = Mock(return_value=False)
    monkeypatch.setattr(outbox, "mark_synced", acknowledge)
    notify = AsyncMock()
    monkeypatch.setattr(manager, "_notify_assessments_changed", notify)
    await manager.flush_pending_updates(sink)
    assert outbox.pending_revision(FEED_KEY) == entry["revision"]
    acknowledge.assert_called_once_with(FEED_KEY, entry["revision"])
    notify.assert_not_awaited()
    sink.update_analysis.assert_not_awaited()


@pytest.mark.asyncio
async def test_source_uuid_version_is_irrelevant(tmp_path):
    manager = CacheManager(str(tmp_path))
    key = (PROJECT, "c-dt", "10000000-0000-5000-8000-000000000000")
    sink = AsyncMock()
    await _save(manager, key)
    await manager.flush_pending_updates(sink)
    sink.update_analysis.assert_awaited_once()
