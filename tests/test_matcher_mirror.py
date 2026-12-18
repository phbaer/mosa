import gzip
import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from mosa.matcher.advisory import Advisory
from mosa.matcher.mirror import (
    AdvisoryMirror,
    MirrorBusy,
    MirrorStore,
    Unit,
    default_units,
    sync_unit,
)
from mosa.matcher.source_nvd import NvdModifiedSource, NvdYearSource
from mosa.matcher.source_osv import OsvBulkSource

OSV = "https://osv-vulnerabilities.storage.googleapis.com/PyPI"
NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified"
T0 = datetime(2026, 12, 10, tzinfo=UTC)


def osv_record(advisory_id, modified, name="lib", fixed="1.1"):
    return {
        "schema_version": "1.6", "id": advisory_id, "modified": modified,
        "published": "2026-12-01T00:00:00Z",
        "affected": [{"package": {"ecosystem": "PyPI", "name": name},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}],
    }


def osv_zip(*records):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for record in records:
            archive.writestr(f"{record['id']}.json", json.dumps(record))
    return buffer.getvalue()


class Feeds:
    """A fake network: a dict of URL → body. Missing URLs fail like a dead host."""

    def __init__(self, bodies):
        self.bodies = dict(bodies)
        self.requested = []

    def __call__(self, url):
        self.requested.append(url)
        if url not in self.bodies:
            raise OSError(f"no such feed in the fake: {url}")
        body = self.bodies[url]
        if isinstance(body, Exception):
            raise body
        return body, None


@pytest.fixture
def store(tmp_path):
    return MirrorStore(path=str(tmp_path / "index.sqlite3"))


def osv_unit(fetch):
    source = OsvBulkSource("PyPI", fetch=fetch)

    def head_then_bulk(cursor):
        head = source.head()
        _validator, records = source.sync(None)
        return head, records

    return Unit(key=source.description.name, description=source.description, bulk=head_then_bulk,
                delta=lambda cursor: (lambda r: (r[0], list(r[1])))(source.delta(cursor)))


def test_osv_first_sync_is_bulk_then_later_syncs_take_only_the_changes(store):
    index = f"{OSV}/modified_id.csv"
    feeds = Feeds({
        index: b"2026-12-10T00:00:00Z,OSV-2\n2026-12-08T00:00:00Z,OSV-1\n",
        f"{OSV}/all.zip": osv_zip(osv_record("OSV-1", "2026-12-08T00:00:00Z"),
                                  osv_record("OSV-2", "2026-12-09T00:00:00Z")),
    })
    unit = osv_unit(feeds)
    sync_unit(unit, store, T0)
    state = store.state("osv:PyPI")
    assert (state.status, state.mode, state.cursor) == ("ok", "bulk", "2026-12-10T00:00:00Z")
    assert store.count("osv:PyPI") == 2

    # A change to OSV-3 only: the delta reads the index and that one record.
    feeds.bodies[index] = b"2026-12-11T00:00:00Z,OSV-3\n2026-12-10T00:00:00Z,OSV-2\n"
    feeds.bodies[f"{OSV}/OSV-3.json"] = json.dumps(osv_record("OSV-3", "2026-12-11T00:00:00Z")).encode()
    feeds.requested.clear()
    sync_unit(unit, store, T0 + timedelta(days=1))
    state = store.state("osv:PyPI")
    assert (state.mode, state.cursor, state.stored) == ("delta", "2026-12-11T00:00:00Z", 1)
    assert f"{OSV}/all.zip" not in feeds.requested
    assert store.count("osv:PyPI") == 3


def test_too_many_changes_fall_back_to_a_bulk_read(store, monkeypatch):
    import mosa.matcher.source_osv as osv_module

    monkeypatch.setattr(osv_module, "MAX_DELTA_RECORDS", 1)
    index = f"{OSV}/modified_id.csv"
    feeds = Feeds({
        index: b"2026-12-10T00:00:00Z,OSV-1\n",
        f"{OSV}/all.zip": osv_zip(osv_record("OSV-1", "2026-12-10T00:00:00Z")),
    })
    unit = osv_unit(feeds)
    sync_unit(unit, store, T0)
    feeds.bodies[index] = b"2026-12-12T00:00:00Z,OSV-2\n2026-12-11T00:00:00Z,OSV-3\n2026-12-10T00:00:00Z,OSV-1\n"
    sync_unit(unit, store, T0 + timedelta(days=1))
    state = store.state("osv:PyPI")
    assert state.mode == "bulk"
    assert "delta limit" in state.note


def test_a_failed_sync_keeps_the_earlier_cursor_and_records(store):
    index = f"{OSV}/modified_id.csv"
    feeds = Feeds({index: b"2026-12-10T00:00:00Z,OSV-1\n",
                   f"{OSV}/all.zip": osv_zip(osv_record("OSV-1", "2026-12-10T00:00:00Z"))})
    unit = osv_unit(feeds)
    sync_unit(unit, store, T0)
    feeds.bodies[index] = b"2026-12-12T00:00:00Z,OSV-2\n2026-12-10T00:00:00Z,OSV-1\n"
    feeds.bodies[f"{OSV}/OSV-2.json"] = OSError("host unreachable")
    feeds.bodies[f"{OSV}/all.zip"] = OSError("host unreachable")
    sync_unit(unit, store, T0 + timedelta(days=1))
    state = store.state("osv:PyPI")
    assert state.status == "failed"
    assert state.cursor == "2026-12-10T00:00:00Z"
    assert "host unreachable" in state.last_error
    assert store.count("osv:PyPI") == 1


def test_a_failed_sync_for_a_certificate_says_which_authorities_were_trusted(store, monkeypatch):
    # Behind a TLS-inspecting proxy the feed status must lead to the fix.
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/etc/ssl/certs/ca-certificates.crt")
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        monkeypatch.delenv(name, raising=False)
    failure = OSError(
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "self-signed certificate in certificate chain (_ssl.c:1144)"
    )
    feeds = Feeds({f"{OSV}/modified_id.csv": failure, f"{OSV}/all.zip": failure})

    sync_unit(osv_unit(feeds), store, T0)

    state = store.state("osv:PyPI")
    assert state.status == "failed"
    assert state.last_error.startswith(
        "Trusted authorities: REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt."
    )
    assert "CERTIFICATE_VERIFY_FAILED" in state.last_error


def test_a_newer_record_is_not_replaced_by_an_older_one(store):
    store.write("osv:PyPI", [])
    from mosa.matcher.advisory import Advisory
    newer = Advisory(source="osv:PyPI", advisory_id="X", modified="2026-12-12T00:00:00Z", affected=())
    older = Advisory(source="osv:PyPI", advisory_id="X", modified="2026-12-01T00:00:00Z", affected=())
    store.write("osv:PyPI", [newer])
    store.write("osv:PyPI", [older])
    with store._connect() as connection:
        modified = connection.execute("SELECT modified FROM advisories WHERE advisory_id='X'").fetchone()[0]
    assert modified == "2026-12-12T00:00:00Z"


def nvd_feed(records):
    document = json.dumps({"vulnerabilities": [{"cve": record} for record in records]}).encode()
    meta = f"lastModifiedDate:2026-12-10T10:00:00-05:00\nsha256:{hashlib.sha256(document).hexdigest().upper()}\n"
    return document, gzip.compress(document), meta.encode()


def nvd_bodies(records):
    document, compressed, meta = nvd_feed(records)
    return {f"{NVD}.meta": meta, f"{NVD}.json.gz": compressed}


def test_nvd_modified_is_a_delta_only_within_the_window(store):
    cve = {"id": "CVE-2026-1", "lastModified": "2026-12-09T00:00:00.000", "published": "2026-12-01T00:00:00.000",
           "vulnStatus": "Analyzed"}
    bodies = nvd_bodies([cve])
    feeds = Feeds(bodies)
    source = NvdModifiedSource(fetch=feeds)
    unit = Unit(key="nvd:modified", description=source.description,
                bulk=lambda cursor: source.sync(cursor),
                delta=lambda cursor: (lambda r: (r[0], list(r[1])))(source.sync(cursor)),
                delta_window=timedelta(days=7))
    sync_unit(unit, store, T0)
    state = store.state("nvd:modified")
    assert state.mode == "bulk" and state.cursor and store.count("nvd") == 1

    # Inside the window the delta applies the feed; it records the new cursor.
    cve2 = dict(cve, id="CVE-2026-2", vulnStatus="Rejected")
    feeds.bodies.update(nvd_bodies([cve, cve2]))
    sync_unit(unit, store, T0 + timedelta(days=2))
    state = store.state("nvd:modified")
    assert state.mode == "delta" and state.stored == 2
    assert store.count("nvd") == 2

    # Outside the window the same unit takes the baseline path instead.
    feeds.bodies.update(nvd_bodies([cve]))
    sync_unit(unit, store, T0 + timedelta(days=30))
    assert store.state("nvd:modified").mode == "bulk"


def test_nvd_feed_failing_its_checksum_is_a_failure_not_data(store):
    bodies = nvd_bodies([{"id": "CVE-2026-9", "vulnStatus": "Analyzed"}])
    bodies[f"{NVD}.meta"] = bodies[f"{NVD}.meta"].replace(b"sha256:", b"sha256:00")
    feeds = Feeds(bodies)
    source = NvdModifiedSource(fetch=feeds)
    unit = Unit(key="nvd:modified", description=source.description,
                bulk=lambda cursor: source.sync(cursor),
                delta=lambda cursor: (lambda r: (r[0], list(r[1])))(source.sync(cursor)),
                delta_window=timedelta(days=7))
    store.record_success("nvd:modified", mode="delta", cursor="earlier", written=0, rejected=0, note="", now=T0)
    sync_unit(unit, store, T0 + timedelta(days=1))
    state = store.state("nvd:modified")
    assert state.status == "failed" and state.cursor == "earlier"
    assert "IntegrityError" in state.last_error


def test_nvd_year_failing_its_checksum_stores_none_of_its_records(store):
    # The records are read before the hash of the whole file is known; the one
    # transaction of the write is what keeps them out of the index.
    source = NvdYearSource(2026, fetch=None)
    bodies = nvd_bodies([{"id": "CVE-2026-9", "vulnStatus": "Analyzed"}])
    year = {key.replace(NVD, source.base): value for key, value in bodies.items()}
    year[f"{source.base}.meta"] = year[f"{source.base}.meta"].replace(b"sha256:", b"sha256:00")
    source = NvdYearSource(2026, fetch=Feeds(year))
    unit = Unit(key="nvd:2026", description=source.description, bulk=source.sync)
    sync_unit(unit, store, T0)
    state = store.state("nvd:2026")
    assert state.status == "failed" and "IntegrityError" in state.last_error
    assert store.count("nvd") == 0


def test_disabled_units_and_a_second_run_are_refused(store, tmp_path):
    from mosa.matcher.advisory import SourceDescription

    # No built-in source is disabled; a unit added as disabled stays unread.
    switched_off = SourceDescription(
        name="test:off", licence="test", attribution="test", role="matching", enabled=False
    )
    units = [
        *default_units(fetch=Feeds({}), current_year=2002),
        Unit(key="test:off", description=switched_off, bulk=lambda cursor: (cursor, ())),
    ]
    mirror = AdvisoryMirror(store, units)
    with pytest.raises(ValueError):
        mirror.sync(["test:off"])
    with pytest.raises(KeyError):
        mirror.sync(["osv:Nope"])
    assert mirror._running.acquire(blocking=False)
    try:
        with pytest.raises(MirrorBusy):
            mirror.sync(["nvd:2002"])
    finally:
        mirror._running.release()


def test_the_index_path_comes_from_its_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("MOSA_ADVISORY_INDEX_PATH", str(tmp_path / "idx.sqlite3"))
    assert MirrorStore().path == str(tmp_path / "idx.sqlite3")
    monkeypatch.delenv("MOSA_ADVISORY_INDEX_PATH")
    monkeypatch.setenv("MOSA_DT_CACHE_PATH", str(tmp_path / "cache"))
    assert MirrorStore().path == str(tmp_path / "cache" / "advisory_index.sqlite3")


def test_a_cve_in_the_yearly_and_modified_feeds_is_one_row(store):
    """NVD's yearly and modified feeds share one store name, so the same CVE is one row."""
    cve = {"id": "CVE-2026-7", "lastModified": "2026-12-09T00:00:00.000", "vulnStatus": "Analyzed"}
    _document, compressed, meta = nvd_feed([cve])
    yearly_base = NVD.replace("modified", "2026")
    feeds = Feeds({**nvd_bodies([cve]), f"{yearly_base}.meta": meta, f"{yearly_base}.json.gz": compressed})
    modified = NvdModifiedSource(fetch=feeds)
    yearly = NvdYearSource(2026, fetch=feeds)
    assert modified.description.stored_as == yearly.description.stored_as == "nvd"
    for source in (modified, yearly):
        store.write(source.description.stored_as, list(source.sync(None)[1]))
    assert store.count("nvd") == 1


def test_the_nvd_migration_drops_rows_stored_under_the_old_names(tmp_path):
    """A mirror built before NVD shared a store name is cleared, and its NVD cursors reset."""
    path = str(tmp_path / "index.sqlite3")
    store = MirrorStore(path)
    store.write("nvd:2026", [Advisory(source="nvd:2026", advisory_id="CVE-2026-8", affected=())])
    store.record_success("nvd:2026", mode="bulk", cursor="abc", written=1, rejected=0, note="", now=T0)
    with store._connect() as connection:
        connection.execute("DELETE FROM schema_migrations WHERE namespace = 'advisory_index' AND version = 2")
        connection.commit()
    store = MirrorStore(path)
    assert store.count("nvd:2026") == 0
    state = store.state("nvd:2026")
    assert state.cursor is None and state.status == "never"


def test_severities_and_identifiers_survive_a_round_trip(store):
    from mosa.matcher.advisory import Affected, Event, Package, Severity, VersionRange

    advisory = Advisory(
        source="osv:PyPI", advisory_id="GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-5",),
        modified="2026-12-01T00:00:00Z",
        affected=(Affected(package=Package("PyPI", "lib"), purl=None, ranges=(
            VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", "1.1"))),)),),
        severities=(Severity(vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Severity(text="HIGH")),
    )
    store.write("osv:PyPI", [advisory])
    [found] = store.advisories_for([("PyPI", "lib")])
    assert found.severities == advisory.severities
    enrichment = Advisory(source="nvd", advisory_id="CVE-2026-5", modified="2026-12-01T00:00:00Z",
                          severities=(Severity(vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                                               score=9.3, designated=True),))
    store.write("nvd", [enrichment])
    [related] = store.related([found])
    assert related.source == "nvd"
    assert related.severities == enrichment.severities


def test_a_record_rewritten_by_a_newer_one_refreshes_its_identifiers(store):
    older = Advisory(source="euvd", advisory_id="EUVD-1", aliases=("CVE-2026-1",), modified="2026-12-01T00:00:00Z")
    newer = Advisory(source="euvd", advisory_id="EUVD-1", aliases=("CVE-2026-2",), modified="2026-12-02T00:00:00Z")
    store.write("euvd", [older])
    store.write("euvd", [newer])
    probe = Advisory(source="osv:PyPI", advisory_id="GHSA-x", aliases=("CVE-2026-1",), modified=None)
    assert store.related([probe]) == []
    probe = Advisory(source="osv:PyPI", advisory_id="GHSA-x", aliases=("CVE-2026-2",), modified=None)
    assert [a.advisory_id for a in store.related([probe])] == ["EUVD-1"]


def test_the_identifier_migration_backfills_rows_stored_before_it(tmp_path):
    import sqlite3

    migrations = sorted((Path(__file__).resolve().parent.parent / "mosa" / "migrations" / "advisory_index").glob("*.sql"))
    path = tmp_path / "old.sqlite3"
    connection = sqlite3.connect(path)
    # Stop before the migrations that came after the identifier backfill (0004).
    backfill = next(index for index, migration in enumerate(migrations) if migration.name.startswith("0004_"))
    for migration in migrations[:backfill]:
        connection.executescript(migration.read_text())
    connection.execute(
        "INSERT INTO advisories (source, advisory_id, modified, withdrawn, body) VALUES (?, ?, ?, NULL, ?)",
        ("osv:PyPI", "GHSA-old", "2026-12-01", json.dumps({"aliases": ["CVE-2026-9"], "affected": []})),
    )
    connection.execute("INSERT INTO sync_state (unit, status, cursor) VALUES ('osv:PyPI', 'ok', 'c1')")
    connection.commit()
    connection.executescript(migrations[backfill].read_text())
    rows = connection.execute("SELECT identifier FROM advisory_identifiers ORDER BY identifier").fetchall()
    assert [row[0] for row in rows] == ["CVE-2026-9", "GHSA-OLD"]
    assert connection.execute("SELECT cursor, status FROM sync_state").fetchone() == (None, "never")
    connection.close()


def test_descriptions_cwes_cpes_and_mitigations_survive_a_round_trip(store):
    from mosa.matcher.advisory import (
        Affected,
        CpeMatch,
        Event,
        Mitigation,
        Package,
        VersionRange,
    )

    advisory = Advisory(
        source="nvd", advisory_id="CVE-2026-7", modified="2026-12-01T00:00:00Z",
        affected=(Affected(package=Package("PyPI", "lib"), purl=None, ranges=(
            VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"),)),)),),
        description="the text", weaknesses=("CWE-79",),
        cpes=(CpeMatch(criteria="cpe:2.3:a:v:lib:*:*:*:*:*:*:*:*", start="1.0", start_inclusive=False, end="2.0",
                       end_inclusive=True),),
        references=("https://a.example",), products=("Vendor lib",),
        mitigations=(Mitigation(kind="workaround", text="disable it", url=None),),
    )
    store.write("nvd", [advisory])
    store.write("osv:PyPI", [Advisory(source="osv:PyPI", advisory_id="GHSA-r", aliases=("CVE-2026-7",),
                                      modified="2026-12-01T00:00:00Z", affected=advisory.affected)])
    found = {a.advisory_id: a for a in store.advisories_for([("PyPI", "lib")])}
    stored = store.related([found["GHSA-r"]])[0]
    assert stored.description == "the text"
    assert stored.weaknesses == ("CWE-79",)
    assert stored.cpes == advisory.cpes
    assert stored.references == ("https://a.example",)
    assert stored.products == ("Vendor lib",)
    assert stored.mitigations == advisory.mitigations


def test_product_specifications_survive_a_round_trip(store):
    from mosa.matcher.advisory import ProductSpec

    specs = (
        ProductSpec("Microsoft", "Azure Linux", "cpe:2.3:o:microsoft:azure_linux:azl3:*:*:*:*:*:*:*", "azl3",
                    "known_affected"),
        ProductSpec(None, "Lib", None, "patch: 1.2", "affected"),
    )
    store.write("csaf:bsi-wid-white", [Advisory(source="csaf:bsi-wid-white", advisory_id="CVE-2026-8",
                                                modified="2026-12-01T00:00:00Z", product_specs=specs)])
    [stored] = store.named(["CVE-2026-8"])
    assert stored.product_specs == specs


# -- readers and the scheduler while a sync runs -----------------------------------

def test_reads_do_not_wait_for_a_running_write(store):
    """A sync holds its write transaction while it reads a feed. Status and matching read the
    index as it was before, instead of waiting for the sync to end."""
    import threading

    store.write("osv:PyPI", [Advisory(source="osv:PyPI", advisory_id="A-0")])
    writing, release = threading.Event(), threading.Event()

    def slow_records():
        yield Advisory(source="osv:PyPI", advisory_id="A-1")
        writing.set()
        release.wait(10)

    writer = threading.Thread(target=lambda: store.write("osv:PyPI", slow_records()))
    writer.start()
    try:
        assert writing.wait(10)
        done = threading.Event()
        counts = []

        def read():
            store.states()
            counts.append(store.count("osv:PyPI"))
            store.advisories_for([("PyPI", "lib")])
            done.set()

        threading.Thread(target=read, daemon=True).start()
        assert done.wait(5), "a read waited for the running write"
        assert counts == [1]  # the unfinished write is not visible yet
    finally:
        release.set()
        writer.join(10)
    assert store.count("osv:PyPI") == 2


def test_the_scheduler_keeps_running_after_a_failed_pass(store, caplog):
    """An error outside a unit (the index cannot be read) is logged and the next pass still runs."""
    import threading
    from datetime import timedelta as delta

    from mosa.matcher.advisory import SourceDescription
    from mosa.matcher.mirror import AdvisoryScheduler

    passes = threading.Semaphore(0)

    class FailingStore(MirrorStore):
        def state(self, unit):
            passes.release()
            raise RuntimeError("database is locked")

    description = SourceDescription(name="unit", licence="", attribution="", role="matching")
    mirror = AdvisoryMirror(FailingStore(path=store.path), [Unit(key="unit", description=description,
                                                               bulk=lambda cursor: (None, []))])
    scheduler = AdvisoryScheduler(mirror, delta(seconds=0.01), first_delay=0.0)
    scheduler.start()
    try:
        assert passes.acquire(timeout=5) and passes.acquire(timeout=5), "no second pass after the failure"
    finally:
        scheduler.stop()
    assert mirror.running is False
    assert "The advisory sync pass failed" in caplog.text


def test_the_revision_moves_with_every_write_that_stored_an_advisory(store):
    """The findings of a direct version are matched again when it moved (ADR 0024)."""
    assert store.revision() == 0
    index = f"{OSV}/modified_id.csv"
    feeds = Feeds({
        index: b"2026-12-08T00:00:00Z,OSV-1\n",
        f"{OSV}/all.zip": osv_zip(osv_record("OSV-1", "2026-12-08T00:00:00Z")),
    })
    unit = osv_unit(feeds)
    sync_unit(unit, store, T0)
    assert store.revision() == 1

    # A sync that finds nothing new stores nothing and leaves the revision.
    sync_unit(unit, store, T0 + timedelta(days=1))
    assert store.revision() == 1
    store.write("osv:PyPI", [])
    assert store.revision() == 1

    feeds.bodies[index] = b"2026-12-11T00:00:00Z,OSV-3\n2026-12-08T00:00:00Z,OSV-1\n"
    feeds.bodies[f"{OSV}/OSV-3.json"] = json.dumps(osv_record("OSV-3", "2026-12-11T00:00:00Z")).encode()
    sync_unit(unit, store, T0 + timedelta(days=2))
    assert store.revision() == 2
    # Another connection reads the same number.
    assert MirrorStore(path=store.path).revision() == 2


def test_the_end_of_a_sync_is_reported_and_a_failing_listener_does_not_fail_it(store, caplog):
    feeds = Feeds({
        f"{OSV}/modified_id.csv": b"2026-12-08T00:00:00Z,OSV-1\n",
        f"{OSV}/all.zip": osv_zip(osv_record("OSV-1", "2026-12-08T00:00:00Z")),
    })
    mirror = AdvisoryMirror(store, [osv_unit(feeds)])
    finished = []
    mirror.on_finished = lambda: finished.append(store.revision())

    mirror.sync(["osv:PyPI"])
    # Called after the advisories were stored.
    assert finished == [1]

    def failing():
        raise RuntimeError("listener")

    mirror.on_finished = failing
    mirror.sync(["osv:PyPI"])
    assert "The listener of the advisory sync failed" in caplog.text
    assert store.state("osv:PyPI").status == "ok"
