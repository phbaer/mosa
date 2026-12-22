"""Migrations of the advisory index that change what stored rows mean."""

from datetime import UTC, datetime

from mosa.matcher.advisory import Advisory, Affected, Event, Package, VersionRange
from mosa.matcher.mirror import MirrorStore

NOW = datetime(2026, 12, 14, tzinfo=UTC)


def _advisory(source, advisory_id, ecosystem, name):
    return Advisory(
        source=source, advisory_id=advisory_id, aliases=("CVE-2026-1",), modified="2026-12-01T00:00:00Z",
        affected=(Affected(package=Package(ecosystem, name), purl=None, ranges=(
            VersionRange(kind="SEMVER", events=(Event("introduced", "0"), Event("fixed", "1.1.1"))),)),),
    )


def _run_again(path, version):
    """Forget that a migration ran, then open the index again so it runs on the stored rows."""
    store = MirrorStore(path)
    with store._connect() as connection:
        connection.execute(
            "DELETE FROM schema_migrations WHERE namespace = 'advisory_index' AND version = ?", (version,)
        )
        connection.commit()
    return MirrorStore(path)


def _count(store, table, source):
    with store._connect() as connection:
        return connection.execute(f"SELECT COUNT(*) FROM {table} WHERE source = ?", (source,)).fetchone()[0]


def test_migration_6_drops_the_go_rows_stored_with_mixed_case_names(tmp_path):
    """Go names are compared in lower case since migration 6. Rows stored before carry the module
    path's own case and would never match, so they go, with their index rows, and Go is read in full."""
    path = str(tmp_path / "index.sqlite3")
    store = MirrorStore(path)
    store.write("osv:Go", [_advisory("osv:Go", "GO-2026-1", "Go", "github.com/Masterminds/goutils")])
    store.write("osv:PyPI", [_advisory("osv:PyPI", "PYSEC-2026-1", "PyPI", "lib")])
    for unit in ("osv:Go", "osv:PyPI", "euvd"):
        store.record_success(unit, mode="bulk", cursor="c1", written=1, rejected=0, note="", now=NOW)

    store = _run_again(path, 6)

    for table in ("advisories", "affected_packages", "advisory_identifiers"):
        assert _count(store, table, "osv:Go") == 0
        assert _count(store, table, "osv:PyPI") >= 1
    go = store.state("osv:Go")
    assert (go.cursor, go.status, go.last_success, go.stored) == (None, "never", None, 0)


def test_migration_6_makes_every_osv_feed_a_full_read_and_keeps_it_checked(tmp_path):
    """The reader keeps records it rejected before. A delta would not bring them, so the cursor is
    cleared; the stored rows stay valid, so the feed keeps its status. Other feeds are untouched."""
    path = str(tmp_path / "index.sqlite3")
    store = MirrorStore(path)
    for unit in ("osv:PyPI", "euvd"):
        store.record_success(unit, mode="bulk", cursor="c1", written=1, rejected=0, note="", now=NOW)

    store = _run_again(path, 6)

    pypi, euvd = store.state("osv:PyPI"), store.state("euvd")
    assert (pypi.cursor, pypi.status, pypi.stored) == (None, "ok", 1)
    assert pypi.last_success is not None
    assert (euvd.cursor, euvd.status) == ("c1", "ok")


def test_migration_10_reads_euvd_again_and_leaves_the_other_feeds_alone(tmp_path):
    """EUVD rows stored before product specifications carry only flattened names. Its cursor is
    cleared so the next sync reads the bulk window in full. CSAF keeps its cursor: a reset would
    start its oldest-first feed again, months behind the current documents."""
    path = str(tmp_path / "index.sqlite3")
    store = MirrorStore(path)
    for unit in ("euvd", "csaf:bsi-wid-white", "osv:PyPI"):
        store.record_success(unit, mode="delta", cursor="c1", written=1, rejected=0, note="", now=NOW)

    store = _run_again(path, 10)

    euvd, csaf, pypi = store.state("euvd"), store.state("csaf:bsi-wid-white"), store.state("osv:PyPI")
    assert (euvd.cursor, euvd.status, euvd.last_success, euvd.stored) == (None, "never", None, 0)
    assert (csaf.cursor, csaf.status) == ("c1", "ok")
    assert (pypi.cursor, pypi.status) == ("c1", "ok")
