"""The feeds matched against a version another system holds, and compared
with that system's findings (ADR 0023, decision 9)."""

from datetime import UTC, datetime

import pytest

from mosa import feed_comparison, matching_service
from mosa.direct_findings import version_findings
from mosa.feed_comparison import FeedComparison, compare, comparison_enabled_from_env
from mosa.matcher.advisory import Advisory, Affected, Event, Package, VersionRange
from mosa.matcher.mirror import MirrorStore
from mosa.project_backends import DirectProjectBackend, ManagedBackends
from mosa.sbom_upload_services import SbomUploadStore

VERSION = "remote-1"


def _affected(name, *, fixed="2", ecosystem="PyPI"):
    """Every version of the package below ``fixed`` is vulnerable."""
    ranges = (VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", fixed))),)
    return Affected(package=Package(ecosystem=ecosystem, name=name), purl=None, ranges=ranges)


def _advisory(advisory_id, *affected, aliases=(), withdrawn=None, source="osv:PyPI"):
    return Advisory(source=source, advisory_id=advisory_id, aliases=aliases, modified="2026-12-01T00:00:00Z",
                    withdrawn=withdrawn, affected=tuple(affected))


def _bom(*purls):
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "app", "type": "application", "name": "app", "version": "1"}},
        "components": [
            {"bom-ref": purl, "type": "library", "name": purl.split("/")[-1].split("@")[0],
             "version": purl.split("@")[1] if "@" in purl else "", "purl": purl}
            for purl in purls
        ],
    }


def _remote(purl, vuln_id, *aliases, severity="HIGH"):
    """A finding as Dependency-Track lists it."""
    name = purl.split("/")[-1].split("@")[0] if purl else "unnamed"
    return {
        "component": {"uuid": f"c-{purl}", "name": name, "version": purl.split("@")[1] if purl and "@" in purl else "",
                      "purl": purl},
        "vulnerability": {"uuid": f"v-{vuln_id}", "vulnId": vuln_id, "source": "NVD", "severity": severity,
                          "aliases": [dict(alias) for alias in aliases]},
        "analysis": {"state": "NOT_SET", "isSuppressed": False},
    }


@pytest.fixture
def index(tmp_path):
    return MirrorStore(str(tmp_path / "index.sqlite3"))


def _synced(index, unit="osv:PyPI"):
    index.record_success(unit, mode="bulk", cursor="x", written=0, rejected=0, note="", now=datetime.now(UTC))


def _compared(index, bom, remote):
    return compare(index, bom, version_findings(index, VERSION, bom), remote, system="Dependency-Track")


def _reasons(entries):
    return {(entry["name"], entry["vulnerability"]): entry["reason"] for entry in entries}


def test_a_finding_both_give_is_an_agreement_whatever_id_either_lists_it_under(index):
    index.write("osv:PyPI", [_advisory("GHSA-aaaa-bbbb-cccc", _affected("lib"), aliases=("CVE-2026-5",))])
    _synced(index)
    bom = _bom("pkg:pypi/lib@1.0")

    by_cve = _compared(index, bom, [_remote("pkg:pypi/lib@1.0", "CVE-2026-5")])
    by_alias = _compared(index, bom, [_remote("pkg:pypi/lib@1.0", "GHSA-AAAA-BBBB-CCCC")])
    by_remote_alias = _compared(
        index, bom, [_remote("pkg:pypi/lib@1.0", "SNYK-1", {"snykId": "SNYK-1", "cveId": "cve-2026-5"})])

    for comparison in (by_cve, by_alias, by_remote_alias):
        assert comparison["system"] == "Dependency-Track"
        assert (comparison["remote"], comparison["feeds"], comparison["agreement"]) == (1, 1, 1)
        assert comparison["feed_only"] == [] and comparison["feed_only_count"] == 0
        assert comparison["remote_only"] == [] and comparison["remote_only_count"] == 0


def test_a_finding_only_the_feeds_give_says_how_it_matched_and_whether_the_other_system_knows_it(index):
    index.write("osv:PyPI", [
        _advisory("GHSA-aaaa-bbbb-cccc", _affected("lib"), aliases=("CVE-2026-5",)),
        _advisory("GHSA-dddd-eeee-ffff", _affected("other"), aliases=("CVE-2026-6",)),
    ])
    _synced(index)
    bom = _bom("pkg:pypi/lib@1.0", "pkg:pypi/other@1.0", "pkg:pypi/third@3")

    comparison = _compared(index, bom, [_remote("pkg:pypi/third@3", "CVE-2026-6")])

    assert comparison["agreement"] == 0
    assert comparison["feed_only_count"] == 2
    assert comparison["feed_only_reasons"] == {"remote_does_not_list": 1, "listed_for_other_component": 1}
    lib, other = comparison["feed_only"]
    assert lib == {
        "name": "lib", "version": "1.0", "purl": "pkg:pypi/lib@1.0", "vulnerability": "CVE-2026-5",
        "severity": lib["severity"], "reason": "remote_does_not_list", "rule": lib["rule"], "sources": ["OSV"],
        "fixed_in": "2",
    }
    assert lib["rule"]
    # Dependency-Track lists CVE-2026-6, but for another component.
    assert (other["name"], other["vulnerability"], other["reason"]) == ("other", "CVE-2026-6", "listed_for_other_component")


def test_a_finding_only_the_other_system_gives_says_why_the_feeds_have_none(index):
    index.write("osv:PyPI", [
        # ``fixed`` 1.5 is fixed in 1: the feeds say the version is not affected.
        _advisory("GHSA-fixed", _affected("fixed", fixed="1"), aliases=("CVE-2026-10",)),
        # The record names ``listed`` but no versions or ranges: undecided.
        _advisory("GHSA-listed", Affected(package=Package(ecosystem="PyPI", name="listed"), purl=None),
                  aliases=("CVE-2026-11",)),
        # The record of CVE-2026-12 names another package.
        _advisory("GHSA-elsewhere", _affected("elsewhere"), aliases=("CVE-2026-12",)),
        _advisory("GHSA-gone", _affected("withdrawn"), aliases=("CVE-2026-13",), withdrawn="2026-12-02T00:00:00Z"),
    ])
    _synced(index)
    bom = _bom(
        "pkg:pypi/fixed@1.5", "pkg:pypi/listed@1.5", "pkg:pypi/named@1.5", "pkg:pypi/withdrawn@1.5",
        "pkg:pypi/unknown@1.5", "pkg:golang/example.org/go@1.5",
    )
    remote = [
        _remote("pkg:pypi/fixed@1.5", "CVE-2026-10"),
        _remote("pkg:pypi/listed@1.5", "CVE-2026-11"),
        _remote("pkg:pypi/named@1.5", "CVE-2026-12"),
        _remote("pkg:pypi/withdrawn@1.5", "CVE-2026-13"),
        _remote("pkg:pypi/unknown@1.5", "CVE-2026-14"),
        _remote("pkg:golang/example.org/go@1.5", "CVE-2026-15"),
        _remote("pkg:pypi/absent@1.5", "CVE-2026-16"),
        _remote("pkg:generic/tool@1.5", "CVE-2026-17"),
        _remote("pkg:pypi/versionless", "CVE-2026-18"),
        _remote(None, "CVE-2026-19"),
    ]

    comparison = _compared(index, bom, remote)

    assert comparison["agreement"] == 0 and comparison["feed_only"] == []
    assert comparison["remote"] == comparison["remote_only_count"] == 10
    assert _reasons(comparison["remote_only"]) == {
        ("fixed", "CVE-2026-10"): "version_not_affected",
        ("listed", "CVE-2026-11"): "undecided",
        ("named", "CVE-2026-12"): "package_not_named",
        ("withdrawn", "CVE-2026-13"): "advisory_withdrawn",
        ("unknown", "CVE-2026-14"): "not_in_feeds",
        ("go", "CVE-2026-15"): "ecosystem_not_synced",
        ("absent", "CVE-2026-16"): "component_not_in_bom",
        ("tool", "CVE-2026-17"): "unsupported_ecosystem",
        ("versionless", "CVE-2026-18"): "no_version",
        ("unnamed", "CVE-2026-19"): "no_purl",
    }
    assert sum(comparison["remote_only_reasons"].values()) == 10


def test_a_finding_counts_once_per_package_version_and_vulnerability(index):
    """Dependency-Track lists a component once for each place it is used."""
    index.write("osv:PyPI", [_advisory("GHSA-aaaa-bbbb-cccc", _affected("lib"), aliases=("CVE-2026-5",))])
    _synced(index)
    bom = _bom("pkg:pypi/lib@1.0")
    bom["components"].append({**bom["components"][0], "bom-ref": "again"})
    twice = [_remote("pkg:pypi/lib@1.0", "CVE-2026-5"), _remote("pkg:pypi/lib@1.0", "CVE-2026-5")]

    comparison = _compared(index, bom, twice)

    assert (comparison["remote"], comparison["feeds"], comparison["agreement"]) == (1, 1, 1)


def test_the_lists_are_cut_and_the_counts_are_complete(index, monkeypatch):
    monkeypatch.setattr(feed_comparison, "COMPARISON_LISTED", 2)
    _synced(index)
    remote = [_remote("pkg:pypi/lib@1.0", f"CVE-2026-{number}") for number in range(5)]

    comparison = _compared(index, _bom("pkg:pypi/lib@1.0"), remote)

    assert comparison["remote_only_count"] == 5
    assert len(comparison["remote_only"]) == 2
    assert comparison["remote_only_reasons"] == {"not_in_feeds": 5}
    assert comparison["listed"] == 2


# -- the service ---------------------------------------------------------------


class _Held:
    """What the cache manager holds of one version, with the reads counted."""

    def __init__(self, bom, findings):
        self.bom, self.findings, self.reads = bom, findings, []

    async def read_bom(self, client, project_uuid):
        self.reads.append(("bom", project_uuid))
        return self.bom

    async def read_findings(self, client, project_uuid):
        self.reads.append(("findings", project_uuid))
        return self.findings


def _service(index, held, *, enabled=True, known=(VERSION,)):
    from mosa.feed_findings import FeedFindings
    from mosa.local_store import KIND_BOM, DocumentRef

    matching = matching_service.MatchingService(index)
    matching.store().write(DocumentRef(KIND_BOM, VERSION), held.bom)
    matches = FeedFindings(matching, lambda: enabled, current_bom=lambda _: held.bom)
    if enabled and VERSION in known:
        matches.refresh(VERSION)
    return FeedComparison(
        index, matches=matches, read_bom=held.read_bom, read_findings=held.read_findings,
        knows=lambda project_uuid: project_uuid in known, enabled=enabled,
    )


@pytest.mark.asyncio
async def test_the_report_has_the_coverage_and_the_comparison(index):
    index.write("osv:PyPI", [_advisory("GHSA-aaaa-bbbb-cccc", _affected("lib"), aliases=("CVE-2026-5",))])
    _synced(index)
    held = _Held(_bom("pkg:pypi/lib@1.0", "pkg:golang/example.org/go@1"), [_remote("pkg:pypi/lib@1.0", "CVE-2026-5")])

    report = await _service(index, held).report(object(), VERSION, system="Dependency-Track")

    assert held.reads == [("bom", VERSION), ("findings", VERSION)]
    assert set(report) == {"coverage", "uncomparable", "unknown", "comparison"}
    assert report["coverage"] == {"checked": ["PyPI"], "unchecked": ["Go"]}
    assert report["comparison"]["agreement"] == 1


@pytest.mark.asyncio
async def test_nothing_is_read_or_matched_when_it_is_off_or_the_version_is_unknown(index, monkeypatch):
    held = _Held(_bom("pkg:pypi/lib@1.0"), [])
    monkeypatch.setattr(matching_service, "version_findings", lambda *_args: pytest.fail("matched"))

    assert await _service(index, held, enabled=False).report(object(), VERSION, system=None) is None
    assert await _service(index, held, known=()).report(object(), "nobody-holds-this", system=None) is None

    assert held.reads == []


@pytest.mark.asyncio
async def test_remote_changes_reuse_the_match_until_the_mirror_changes(index, monkeypatch):
    _synced(index)
    held = _Held(_bom("pkg:pypi/lib@1.0"), [])
    matches = []
    matched = matching_service.version_findings
    monkeypatch.setattr(
        matching_service, "version_findings", lambda *args: matches.append(1) or matched(*args))

    service = _service(index, held)
    first = await service.report(object(), VERSION, system="Dependency-Track")
    assert await service.report(object(), VERSION, system="Dependency-Track") == first
    assert len(matches) == 1

    held.findings = [_remote("pkg:pypi/lib@1.0", "CVE-2026-5")]
    second = await service.report(object(), VERSION, system="Dependency-Track")
    assert second["comparison"]["remote_only_count"] == 1
    held.findings[0]["vulnerability"]["severity"] = "LOW"
    updated = await service.report(object(), VERSION, system="Dependency-Track")
    assert updated["comparison"]["remote_only"][0]["severity"] == "LOW"
    assert len(matches) == 1

    index.write("osv:PyPI", [_advisory("GHSA-aaaa-bbbb-cccc", _affected("lib"), aliases=("CVE-2026-5",))])
    assert await service.report(object(), VERSION, system="Dependency-Track") is None
    service._matches.refresh(VERSION)
    third = await service.report(object(), VERSION, system="Dependency-Track")
    assert third["comparison"]["agreement"] == 1
    assert len(matches) == 2


def test_the_comparison_is_on_unless_the_setting_turns_it_off(monkeypatch):
    monkeypatch.delenv("MOSA_FEED_COMPARISON", raising=False)
    assert comparison_enabled_from_env() is True
    for value in ("0", "false", "No", " off "):
        monkeypatch.setenv("MOSA_FEED_COMPARISON", value)
        assert comparison_enabled_from_env() is False
    monkeypatch.setenv("MOSA_FEED_COMPARISON", "true")
    assert comparison_enabled_from_env() is True


# -- the router ----------------------------------------------------------------


class _Remote:
    """A Dependency-Track client that fails the test when it is asked."""

    base_url = "https://dt.example"

    async def get_vulnerabilities(self, project_uuid, cve=None):
        raise AssertionError("Dependency-Track was asked for findings")

    async def get_bom(self, project_uuid):
        raise AssertionError("Dependency-Track was asked for a BOM")


def _router(index, tmp_path, comparison):
    direct = DirectProjectBackend(SbomUploadStore(path=str(tmp_path / "mosa.sqlite")), index)
    return ManagedBackends(_Remote(), direct, feed_comparison=comparison)


@pytest.mark.asyncio
async def test_the_router_reports_the_comparison_for_a_dependency_track_version(index, tmp_path):
    _synced(index)
    held = _Held(_bom("pkg:pypi/lib@1.0"), [_remote("pkg:pypi/lib@1.0", "CVE-2026-5")])
    router = _router(index, tmp_path, _service(index, held))

    report = await router.check_report(VERSION)

    assert report["comparison"]["system"] == "Dependency-Track"
    assert report["comparison"]["remote_only_count"] == 1
    # A copy: what a caller does with it does not reach the remembered report.
    report["comparison"]["remote_only"].clear()
    assert (await router.check_report(VERSION))["comparison"]["remote_only_count"] == 1
    assert len((await router.check_report(VERSION))["comparison"]["remote_only"]) == 1


@pytest.mark.asyncio
async def test_the_project_list_says_whether_a_dependency_track_version_has_a_report(index, tmp_path):
    held = _Held(_bom(), [])
    listed = [{"uuid": VERSION, "name": "legacy", "version": "9"}]

    on = _router(index, tmp_path, _service(index, held)).describe_primary(listed)
    off = _router(index, tmp_path, _service(index, held, enabled=False)).describe_primary(listed)
    without = _router(index, tmp_path, None).describe_primary(listed)

    assert on[0]["mosaCapabilities"]["checkReport"] is True
    assert off[0]["mosaCapabilities"]["checkReport"] is False
    assert without[0]["mosaCapabilities"]["checkReport"] is False
    assert await _router(index, tmp_path, _service(index, held, enabled=False)).check_report(VERSION) is None
    assert await _router(index, tmp_path, None).check_report(VERSION) is None


def _nvd(cve, *criteria):
    from mosa.matcher.advisory import CpeMatch

    return Advisory(source="nvd", advisory_id=cve, modified="2026-12-01T00:00:00Z",
                    cpes=tuple(CpeMatch(criteria=c, end="2") if isinstance(c, str) else c for c in criteria))


def _mapped_lib(index):
    """Three CVEs that OSV lists for lib and NVD names as vendor:lib, so the map gives lib that product."""
    index.write("osv:PyPI", [
        _advisory(f"GHSA-{n}", _affected("lib"), aliases=(f"CVE-2026-{n}",)) for n in (20, 21, 22)
    ])
    index.write("nvd", [_nvd(f"CVE-2026-{n}", "cpe:2.3:a:vendor:lib:*:*:*:*:*:*:*:*") for n in (20, 21, 22)])
    _synced(index)
    index.rebuild_product_map()


def test_an_nvd_only_cve_of_a_mapped_product_that_covers_the_version_agrees_with_the_matcher(index):
    _mapped_lib(index)
    index.write("nvd", [_nvd("CVE-2026-30", "cpe:2.3:a:vendor:lib:*:*:*:*:*:*:*:*")])
    bom = _bom("pkg:pypi/lib@1.5")

    comparison = _compared(index, bom, [_remote("pkg:pypi/lib@1.5", "CVE-2026-30")])

    # The three OSV CVEs of the map are feed findings too; only the NVD one has a remote counterpart.
    assert (comparison["remote"], comparison["feeds"], comparison["agreement"]) == (1, 4, 1)
    assert comparison["feed_only_count"] == 3 and comparison["remote_only"] == []


def test_an_nvd_cve_of_a_mapped_product_whose_cpe_does_not_cover_the_version_says_so(index):
    _mapped_lib(index)
    index.write("nvd", [_nvd("CVE-2026-31", "cpe:2.3:a:vendor:lib:*:*:*:*:*:*:*:*")])
    bom = _bom("pkg:pypi/lib@3.0")

    comparison = _compared(index, bom, [_remote("pkg:pypi/lib@3.0", "CVE-2026-31")])

    assert comparison["agreement"] == 0
    assert _reasons(comparison["remote_only"]) == {("lib", "CVE-2026-31"): "nvd_version_not_covered"}


def test_an_nvd_cve_of_another_vendor_is_still_package_not_named(index):
    _mapped_lib(index)
    index.write("nvd", [_nvd("CVE-2026-32", "cpe:2.3:a:someone:lib:*:*:*:*:*:*:*:*")])
    bom = _bom("pkg:pypi/lib@3.0")

    comparison = _compared(index, bom, [_remote("pkg:pypi/lib@3.0", "CVE-2026-32")])

    assert _reasons(comparison["remote_only"]) == {("lib", "CVE-2026-32"): "package_not_named"}
