"""Test advisories from a directory (``MOSA_ADVISORY_TEST_DATA``), and the
records the repository ships for the local mock stack."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mosa import production_security
from mosa.direct_findings import version_findings
from mosa.feed_comparison import compare
from mosa.matcher.advisory import Advisory, Rejection
from mosa.matcher.mirror import AdvisoryMirror, MirrorStore, default_units
from mosa.matcher.source_local import (
    SOURCE_NAME,
    LocalOsvSource,
    local_advisories_from_env,
)

SHIPPED = Path(__file__).resolve().parent.parent / "test_setup" / "advisories"
RECORD = {
    "id": "MOSA-TEST-9", "modified": "2026-12-15T00:00:00Z",
    "affected": [{"package": {"ecosystem": "PyPI", "name": "lib"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2"}]}]}],
}


def _no_network(url):
    raise AssertionError(f"fetched {url}")


def test_the_directory_is_read_only_when_the_setting_names_one(monkeypatch):
    monkeypatch.delenv("MOSA_ADVISORY_TEST_DATA", raising=False)
    assert local_advisories_from_env() is None
    assert SOURCE_NAME not in [unit.key for unit in default_units(fetch=_no_network, current_year=2026)]

    monkeypatch.setenv("MOSA_ADVISORY_TEST_DATA", " some/directory ")
    assert local_advisories_from_env() == "some/directory"
    units = default_units(fetch=_no_network, current_year=2026, test_data="some/directory")
    assert units[0].key == SOURCE_NAME


def test_a_packaged_image_refuses_test_advisories(monkeypatch):
    monkeypatch.setenv("MOSA_ADVISORY_TEST_DATA", "some/directory")
    monkeypatch.setattr(production_security, "PACKAGED", True)

    with pytest.raises(ValueError, match="forbidden in packaged images"):
        local_advisories_from_env()


def test_records_are_read_like_osv_records_and_what_cannot_be_read_is_rejected(tmp_path):
    (tmp_path / "good.json").write_text(json.dumps(RECORD))
    (tmp_path / "broken.json").write_text("{")
    (tmp_path / "shapeless.json").write_text(json.dumps({"modified": "2026-12-15T00:00:00Z"}))
    (tmp_path / "notes.txt").write_text("not a record")
    (tmp_path / "folder.json").mkdir()

    cursor, records = LocalOsvSource(str(tmp_path)).sync(None)
    records = list(records)

    assert cursor is None
    assert [(r.source, r.advisory_id) for r in records if isinstance(r, Advisory)] == [(SOURCE_NAME, "MOSA-TEST-9")]
    assert sorted(r.record for r in records if isinstance(r, Rejection)) == [
        "broken.json", "folder.json", "shapeless.json",
    ]


def test_a_directory_that_cannot_be_listed_is_a_failed_sync(tmp_path):
    store = MirrorStore(str(tmp_path / "index.sqlite3"))
    mirror = AdvisoryMirror(store, default_units(
        fetch=_no_network, current_year=2026, test_data=str(tmp_path / "missing")))

    mirror.sync([SOURCE_NAME])

    assert store.state(SOURCE_NAME).status == "failed"
    assert store.count(SOURCE_NAME) == 0


def test_the_shipped_test_advisories_give_a_feed_only_finding_and_an_agreement(tmp_path):
    """What the local mock stack shows for the mock Dependency-Track's
    ``team-test-lib`` 1.0.0, which that mock lists CVE-2024-TEAM for."""
    store = MirrorStore(str(tmp_path / "index.sqlite3"))
    mirror = AdvisoryMirror(store, default_units(fetch=_no_network, current_year=2026, test_data=str(SHIPPED)))
    mirror.sync([SOURCE_NAME])
    state = store.state(SOURCE_NAME)
    assert (state.status, state.stored, state.rejected) == ("ok", 2, 0)
    store.record_success("osv:Maven", mode="bulk", cursor="x", written=0, rejected=0, note="", now=datetime.now(UTC))
    purl = "pkg:maven/org.example/team-test-lib@1.0.0"
    bom = {"components": [{"bom-ref": "lib", "type": "library", "name": "team-test-lib", "version": "1.0.0",
                           "purl": purl}]}
    remote = [
        {"component": {"name": "team-test-lib", "version": "1.0.0", "purl": purl},
         "vulnerability": {"vulnId": "CVE-2024-TEAM", "source": "NVD", "severity": "LOW"}},
        {"component": {"name": "team-test-lib", "version": "1.0.0", "purl": purl},
         "vulnerability": {"vulnId": "CVE-2026-TEAM-PARTIAL", "source": "NVD", "severity": "MEDIUM"}},
    ]

    matched = version_findings(store, "version", bom)
    comparison = compare(store, bom, matched, remote, system="Dependency-Track")

    assert (comparison["remote"], comparison["feeds"], comparison["agreement"]) == (2, 2, 1)
    assert [(entry["vulnerability"], entry["reason"], entry["fixed_in"]) for entry in comparison["feed_only"]] == [
        ("MOSA-TEST-0001", "remote_does_not_list", "1.0.1"),
    ]
    # A finding from a test advisory says so where its sources are shown.
    assert comparison["feed_only"][0]["sources"] == ["Test data"]
    assert [(entry["vulnerability"], entry["reason"]) for entry in comparison["remote_only"]] == [
        ("CVE-2026-TEAM-PARTIAL", "not_in_feeds"),
    ]
