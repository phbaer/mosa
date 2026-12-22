import json
from datetime import UTC, date, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from mosa.matcher.mirror import MirrorStore, Unit, default_units, sync_unit
from mosa.matcher.source_euvd import EUVD_HOST, PAGE_SIZE, EuvdSource, parse_when

TODAY = date(2026, 12, 13)
NOW = datetime(2026, 12, 13, 12, tzinfo=UTC)


def item(identifier, updated, aliases="CVE-2026-1\nGHSA-aaaa-bbbb-cccc\n"):
    return {"id": identifier, "aliases": aliases, "datePublished": updated, "dateUpdated": updated}


class Api:
    """A fake EUVD search API: filters by dateUpdated and pages like the real one."""

    def __init__(self, items, total_override=None):
        self.items = items
        self.total_override = total_override
        self.requests = []

    def __call__(self, url):
        assert urlsplit(url).hostname == EUVD_HOST
        query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        self.requests.append(query)
        start = datetime.strptime(query["fromUpdatedDate"], "%Y-%m-%d").replace(tzinfo=UTC)
        end = datetime.strptime(query["toUpdatedDate"], "%Y-%m-%d").replace(tzinfo=UTC) + timedelta(days=1)
        def when(record):
            return datetime.fromisoformat(parse_when(record["dateUpdated"]))

        selected = [i for i in self.items if start <= when(i) < end]
        page, size = int(query["page"]), int(query["size"])
        total = self.total_override if self.total_override is not None else len(selected)
        body = json.dumps({"items": selected[page * size:(page + 1) * size], "total": total}).encode()
        return body, None


@pytest.fixture
def store(tmp_path):
    return MirrorStore(str(tmp_path / "index.sqlite3"))


def test_a_bulk_sync_reads_the_bulk_window_and_sets_the_cursor_to_the_newest_day():
    records = [item("EUVD-2026-1", "Dec 10, 2026, 9:00:00 AM"), item("EUVD-2026-2", "Dec 12, 2026, 4:16:07 PM")]
    api = Api(records)
    cursor, advisories = EuvdSource(fetch=api, today=TODAY).sync(None)
    advisories = list(advisories)
    assert cursor == "2026-12-12"
    assert {a.advisory_id for a in advisories} == {"EUVD-2026-1", "EUVD-2026-2"}
    first = advisories[0]
    assert first.source == "euvd" and first.aliases == ("CVE-2026-1", "GHSA-aaaa-bbbb-cccc")
    assert first.modified == "2026-12-10T09:00:00+00:00"
    assert api.requests[0]["fromUpdatedDate"] == "2026-11-29"  # 14 days back
    assert api.requests[0]["toUpdatedDate"] == "2026-12-13"


def test_a_delta_starts_on_the_cursor_day_and_pages_through_the_window():
    records = [item(f"EUVD-2026-{n}", "Dec 12, 2026, 1:00:00 PM") for n in range(PAGE_SIZE + 5)]
    api = Api(records)
    cursor, advisories = EuvdSource(fetch=api, today=TODAY).sync("2026-12-12")
    assert len(list(advisories)) == PAGE_SIZE + 5
    assert [r["page"] for r in api.requests] == ["0", "1"]
    assert api.requests[0]["fromUpdatedDate"] == "2026-12-12"
    assert cursor == "2026-12-12"


def test_no_new_records_keeps_the_cursor():
    api = Api([item("EUVD-2026-1", "Dec 01, 2026, 1:00:00 PM")])
    cursor, advisories = EuvdSource(fetch=api, today=TODAY).sync("2026-12-12")
    assert cursor == "2026-12-12" and list(advisories) == []


def test_a_window_above_the_limit_fails_instead_of_storing_a_partial_feed(monkeypatch):
    import mosa.matcher.source_euvd as euvd

    monkeypatch.setattr(euvd, "MAX_RECORDS", 10)
    api = Api([item("EUVD-2026-1", "Dec 12, 2026, 1:00:00 PM")], total_override=11)
    with pytest.raises(ValueError, match="above the 10 limit"):
        EuvdSource(fetch=api, today=TODAY).sync(None)


def test_a_failed_sync_keeps_the_earlier_cursor(store):
    api = Api([])
    euvd = EuvdSource(fetch=api, today=TODAY)
    unit = Unit(key="euvd", description=euvd.description, bulk=euvd.sync, delta=lambda c: euvd.sync(c))
    store.record_success("euvd", mode="bulk", cursor="2026-12-01", written=0, rejected=0, note="", now=NOW)
    api.total_override = 10**9
    sync_unit(unit, store, NOW)
    state = store.state("euvd")
    assert state.status == "failed" and state.cursor == "2026-12-01"


def test_euvd_is_one_of_the_default_units_and_is_a_delta_unit():
    units = {unit.key: unit for unit in default_units(fetch=Api([]), current_year=2026)}
    assert "euvd" in units and units["euvd"].delta is not None
