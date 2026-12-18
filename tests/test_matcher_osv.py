"""OSV reader and the advisory source port (ADR 0009, phase 1b)."""

import pytest

from mosa.matcher.advisory import HostNotAllowed, check_host
from mosa.matcher.evaluate import (
    Component,
    Verdict,
    component_from_purl,
    match_component,
)
from mosa.matcher.osv import OsvRecordError, parse_osv

RECORD = {
    "id": "GHSA-aaaa-bbbb-cccc",
    "aliases": ["CVE-2026-0001", "CVE-2026-0000"],
    "upstream": ["OSV-2026-1"],
    "related": ["PYSEC-9"],
    "published": "2026-01-02T00:00:00Z",
    "modified": "2026-01-03T00:00:00Z",
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "Foo_Bar", "purl": "pkg:pypi/foo-bar"},
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "2.0"}],
                }
            ],
            "versions": ["1.5"],
        }
    ],
}


def test_reads_a_record_into_the_normalised_shape():
    advisory = parse_osv(RECORD, source="osv-pypi")
    assert advisory.source == "osv-pypi"
    assert advisory.advisory_id == "GHSA-aaaa-bbbb-cccc"
    assert advisory.aliases == ("CVE-2026-0000", "CVE-2026-0001")
    assert [(link.kind, link.target) for link in advisory.links] == [
        ("upstream", "OSV-2026-1"),
        ("related", "PYSEC-9"),
    ]
    entry = advisory.affected[0]
    assert (entry.package.ecosystem, entry.package.name) == ("PyPI", "foo-bar")
    assert entry.ranges[0].events[1].version == "2.0"
    assert entry.versions == ("1.5",)
    assert advisory.withdrawn is None


def test_withdrawn_is_kept_for_the_gone_reason_path():
    record = {**RECORD, "withdrawn": "2026-02-01T00:00:00Z"}
    assert parse_osv(record, source="osv").withdrawn == "2026-02-01T00:00:00Z"


@pytest.mark.parametrize(
    "change",
    [
        {"id": ""},
        {"id": None},
        {"aliases": "CVE-1"},
        {"aliases": [5]},
        {"severity": 5},
        {"references": {"url": "https://example.org"}},
        {"published": 5},
        {"withdrawn": True},
        {"affected": {}},
    ],
)
def test_a_record_with_a_malformed_top_level_is_refused_not_guessed(change):
    with pytest.raises(OsvRecordError):
        parse_osv({**RECORD, **change}, source="osv")


def test_a_record_that_is_no_object_is_refused():
    with pytest.raises(OsvRecordError):
        parse_osv([RECORD], source="osv")


READABLE_ENTRY = RECORD["affected"][0]


def _package_entry(**fields):
    return {"package": {"ecosystem": "PyPI", "name": "other"}, **fields}


@pytest.mark.parametrize(
    "unreadable",
    [
        _package_entry(ranges=[{"type": "TEXT", "events": [{"introduced": "0"}]}]),
        _package_entry(ranges=[{"type": "ECOSYSTEM", "events": []}]),
        _package_entry(ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0", "fixed": "1"}]}]),
        _package_entry(ranges=[{"type": "ECOSYSTEM", "events": [{"published": "1"}]}]),
        _package_entry(ranges="1.0"),
        _package_entry(versions=[1.0]),
        {"package": {"ecosystem": "PyPI", "name": "other", "purl": 5}, "versions": ["1.0"]},
    ],
)
def test_an_unreadable_entry_becomes_unknown_and_keeps_the_readable_one(unreadable):
    """One entry the reader cannot read must not hide what the record says about another package,
    and its own package must stay visible as "cannot be judged"."""
    advisory = parse_osv({**RECORD, "affected": [READABLE_ENTRY, unreadable]}, source="osv")
    readable, unknown = advisory.affected
    assert readable.package.name == "foo-bar" and readable.versions == ("1.5",)
    assert (unknown.package.name, unknown.ranges, unknown.versions) == ("other", (), ())

    affected = match_component(advisory, Component("PyPI", "foo-bar", "1.0"))
    assert affected.verdict is Verdict.AFFECTED
    judged = match_component(advisory, Component("PyPI", "other", "1.0"))
    assert (judged.verdict, judged.reason) == (Verdict.UNKNOWN, "no_version_data")


@pytest.mark.parametrize(
    "nameless",
    [
        {"ranges": [{"type": "GIT", "repo": "https://example.org/r", "events": [{"introduced": "0"}]}]},
        {"package": {"ecosystem": "PyPI"}},
        {"package": "foo"},
        "foo",
    ],
)
def test_an_entry_that_names_no_package_is_skipped(nameless):
    advisory = parse_osv({**RECORD, "affected": [nameless, READABLE_ENTRY]}, source="osv")
    assert [entry.package.name for entry in advisory.affected] == ["foo-bar"]


def test_an_unreadable_entry_of_a_package_keeps_its_answer_unknown():
    """Two entries for one package, one unreadable: outside the readable range the answer is unknown."""
    unreadable = {"package": READABLE_ENTRY["package"], "ranges": [{"type": "TEXT", "events": [{"introduced": "0"}]}]}
    advisory = parse_osv({**RECORD, "affected": [READABLE_ENTRY, unreadable]}, source="osv")
    assert match_component(advisory, Component("PyPI", "foo-bar", "1.0")).verdict is Verdict.AFFECTED
    assert match_component(advisory, Component("PyPI", "foo-bar", "3.0")).verdict is Verdict.UNKNOWN


def test_go_module_paths_are_stored_in_lower_case():
    """A package URL writes a Go module path in lower case, so the advisory's name must compare that way."""
    record = {"id": "GO-2026-1", "affected": [{
        "package": {"ecosystem": "Go", "name": "github.com/Masterminds/goutils"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.1.1"}]}],
    }]}
    advisory = parse_osv(record, source="osv:Go")
    component = component_from_purl("pkg:golang/github.com/masterminds/goutils@v1.1.0")
    assert match_component(advisory, component).verdict is Verdict.AFFECTED


@pytest.mark.parametrize(("stated", "kept"), [("MODERATE", "MEDIUM"), ("moderate", "MEDIUM"), ("High", "HIGH")])
def test_the_text_rating_uses_the_cvss_names(stated, kept):
    """GitHub writes MODERATE for the band every other feed calls MEDIUM."""
    advisory = parse_osv({"id": "GHSA-x", "database_specific": {"severity": stated}}, source="osv")
    assert [severity.text for severity in advisory.severities] == [kept]


def test_a_record_without_affected_data_is_read_and_has_no_entries():
    advisory = parse_osv({"id": "X-1"}, source="osv")
    assert advisory.affected == ()


def test_host_check_allows_only_listed_https_hosts():
    allowed = frozenset({"osv-vulnerabilities.storage.googleapis.com"})
    check_host("https://OSV-Vulnerabilities.storage.googleapis.com/PyPI/all.zip", allowed)
    with pytest.raises(HostNotAllowed):
        check_host("http://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip", allowed)
    with pytest.raises(HostNotAllowed):
        check_host("https://example.com/feed.json", allowed)
    with pytest.raises(HostNotAllowed):
        check_host("https://osv-vulnerabilities.storage.googleapis.com.evil.example/x", allowed)
