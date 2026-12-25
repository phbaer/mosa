"""Direct projects' findings: the matcher's AFFECTED verdicts against the advisory mirror."""

import json

import pytest

from mosa.direct_findings import findings_of, version_findings
from mosa.dt_cache import AssessmentInventoryChangedError
from mosa.logic import group_vulnerabilities
from mosa.matcher.advisory import (
    Advisory,
    Affected,
    Event,
    Package,
    Severity,
    VersionRange,
)
from mosa.matcher.findings import (
    bom_components,
    evaluate_components,
    match_components,
    read_bom,
)
from mosa.matcher.mirror import MirrorStore
from mosa.project_backends import DirectProjectBackend, direct_project_uuid
from mosa.sbom_upload_services import SbomUploadStore


def _affected(name, fixed, ecosystem="PyPI"):
    return Affected(
        package=Package(ecosystem=ecosystem, name=name),
        purl=None,
        ranges=(VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", fixed))),),
    )


def _advisory(advisory_id="GHSA-aaaa-bbbb-cccc", *, name="lib", fixed="1.1", aliases=("CVE-2026-5",),
              withdrawn=None):
    return Advisory(source="osv:PyPI", advisory_id=advisory_id, aliases=aliases, modified="2026-12-01T00:00:00Z",
                    withdrawn=withdrawn, affected=(_affected(name, fixed),))


def _bom(*components):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"bom-ref": "shop", "type": "application", "name": "shop", "version": "1",
                                       "purl": "pkg:pypi/shop@1"}},
            "components": [{"bom-ref": f"ref-{purl}", "type": "library", "name": purl.split("/")[1].split("@")[0],
                            "version": purl.split("@")[1], "purl": purl} for purl in components]}


@pytest.fixture
def index(tmp_path):
    return MirrorStore(str(tmp_path / "index.sqlite3"))


@pytest.fixture
def uploads(tmp_path):
    store = SbomUploadStore(path=str(tmp_path / "mosa.sqlite"))
    store.create_direct_project("shop", created_by="admin")
    return store


def _accept(store, bom):
    store.accept("shop", "1", "ci/app", json.dumps(bom).encode("utf-8"), uploader="ci", token_id="t")


def test_a_vulnerable_version_is_an_affected_finding(index):
    index.write("osv:PyPI", [_advisory()])
    matches = match_components(index, bom_components(_bom("pkg:pypi/lib@1.0")))
    assert [(m.bom_component.name, m.advisory.advisory_id, m.result.fixed_in) for m in matches] == [
        ("lib", "GHSA-aaaa-bbbb-cccc", "1.1")
    ]


def test_a_fixed_version_is_not_a_finding(index):
    index.write("osv:PyPI", [_advisory()])
    assert match_components(index, bom_components(_bom("pkg:pypi/lib@1.1"))) == []


def test_names_compare_in_their_ecosystem_form(index):
    index.write("osv:PyPI", [_advisory(name="my-lib")])
    assert len(match_components(index, bom_components(_bom("pkg:pypi/My_Lib@1.0")))) == 1


def test_an_unknown_verdict_is_reported_as_unknown_never_as_clean(index):
    """A version the ordering cannot compare is no finding, and it is not silently dropped either."""
    index.write("osv:PyPI", [_advisory()])
    bom = _bom("pkg:pypi/lib@not~a~version")
    components = bom_components(bom)
    assert match_components(index, components) == []
    [unknown] = evaluate_components(index, components).unknown
    assert (unknown.bom_component.name, unknown.advisory.advisory_id, unknown.result.reason) == (
        "lib", "GHSA-aaaa-bbbb-cccc", "version_not_comparable")

    result = version_findings(index, "project-uuid", bom)
    assert result["findings"] == []
    assert result["unknown"] == [{
        "ref": "ref-pkg:pypi/lib@not~a~version", "name": "lib", "version": "not~a~version",
        "purl": "pkg:pypi/lib@not~a~version", "advisory": "GHSA-aaaa-bbbb-cccc", "reason": "version_not_comparable",
        "evidence": [],
    }]


def test_each_reason_for_an_unknown_verdict_is_listed(index):
    git_only = Advisory(source="osv:PyPI", advisory_id="GHSA-git", modified="2026-12-01T00:00:00Z", affected=(
        Affected(package=Package("PyPI", "lib"), purl=None,
                 ranges=(VersionRange(kind="GIT", events=(Event("introduced", "abc"),)),)),))
    no_data = Advisory(source="osv:PyPI", advisory_id="GHSA-none", modified="2026-12-01T00:00:00Z",
                       affected=(Affected(package=Package("PyPI", "lib"), purl=None),))
    index.write("osv:PyPI", [git_only, no_data, _advisory("GHSA-fine", fixed="0.5")])
    result = version_findings(index, "project-uuid", _bom("pkg:pypi/lib@1.0"))
    assert result["findings"] == []
    assert [(u["advisory"], u["reason"]) for u in result["unknown"]] == [
        ("GHSA-git", "git_range_only"), ("GHSA-none", "no_version_data")]


def test_an_advisory_stored_under_two_feeds_is_one_unknown_entry(index):
    index.write("osv:PyPI", [_advisory()])
    index.write("osv:npm", [Advisory(source="osv:npm", advisory_id="GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-5",),
                                     modified="2026-12-01T00:00:00Z", affected=(_affected("lib", "1.1"),))])
    result = version_findings(index, "project-uuid", _bom("pkg:pypi/lib@latest"))
    assert [u["advisory"] for u in result["unknown"]] == ["GHSA-aaaa-bbbb-cccc"]


def test_components_the_matcher_cannot_compare_are_counted_by_reason(index):
    bom = _bom("pkg:pypi/lib@1.0", "pkg:deb/debian/openssl@3.0", "pkg:generic/tool@1")
    bom["components"] += [
        {"bom-ref": "no-purl", "type": "library", "name": "vendored", "version": "1.0"},
        {"type": "library", "name": "no-ref-no-purl"},
        {"bom-ref": "bad-purl", "type": "library", "name": "bad", "purl": "not a purl"},
        {"bom-ref": "no-version", "type": "library", "name": "requests", "purl": "pkg:pypi/requests"},
    ]
    reading = read_bom(bom)
    assert [item.ref for item in reading.components] == ["shop", "ref-pkg:pypi/lib@1.0"]
    assert reading.uncomparable == {"no_purl": 3, "unsupported_ecosystem": 2, "no_version": 1}

    result = version_findings(index, "project-uuid", bom)
    assert result["uncomparable"] == {"no_purl": 3, "unsupported_ecosystem": 2, "no_version": 1}
    # The older single count: the entries with a package URL the matcher cannot compare.
    assert result["unmatched"] == 4


def test_a_root_without_a_package_is_not_counted_as_uncomparable():
    bom = {"metadata": {"component": {"bom-ref": "app", "type": "application", "name": "app"}}, "components": []}
    assert read_bom(bom).uncomparable == {"no_purl": 0, "unsupported_ecosystem": 0, "no_version": 0}
    assert read_bom(None).components == [] and read_bom({"metadata": "x"}).components == []


def _upload(root, *components):
    """An upload as a build tool writes it; ``root`` is its own component, or None."""
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(components)}
    if root is not None:
        bom["metadata"] = {"component": root}
    return json.dumps(bom).encode("utf-8")


def _package(name, purl=None):
    entry = {"bom-ref": name, "type": "library", "name": name, "version": "1"}
    return {**entry, "purl": purl} if purl else entry


def test_the_root_of_an_upload_is_not_counted_as_uncomparable(uploads):
    # An upload's own component and a root mosa creates name no package.
    # Counting them would report a gap for nearly every direct version.
    app = {"bom-ref": "app", "type": "application", "name": "app", "version": "1"}
    uploads.accept("shop", "1", "ci/named", _upload(app, _package("lib", "pkg:pypi/lib@1")), uploader="ci", token_id="t")
    uploads.accept(
        "shop", "1", "ci/rootless",
        _upload(None, _package("x", "pkg:pypi/x@1"), _package("y", "pkg:pypi/y@1")),
        uploader="ci", token_id="t",
    )

    reading = read_bom(uploads.assembled("shop", "1")["bom"])
    assert reading.uncomparable == {"no_purl": 0, "unsupported_ecosystem": 0, "no_version": 0}
    assert sorted(item.name for item in reading.components) == ["lib", "x", "y"]


def test_a_package_without_a_purl_below_an_upload_root_is_still_counted(uploads):
    app = {"bom-ref": "app", "type": "application", "name": "app", "version": "1"}
    uploads.accept(
        "shop", "1", "ci/app",
        _upload(app, _package("lib", "pkg:pypi/lib@1"), _package("vendored")),
        uploader="ci", token_id="t",
    )
    assert read_bom(uploads.assembled("shop", "1")["bom"]).uncomparable == {
        "no_purl": 1, "unsupported_ecosystem": 0, "no_version": 0,
    }


def test_withdrawn_advisories_are_not_matched(index):
    index.write("osv:PyPI", [_advisory(withdrawn="2026-12-02T00:00:00Z")])
    assert match_components(index, bom_components(_bom("pkg:pypi/lib@1.0"))) == []


def test_the_package_index_follows_an_update(index):
    """When a newer record names another package, the old package no longer matches."""
    index.write("osv:PyPI", [_advisory()])
    newer = _advisory(name="other", fixed="2.0")
    index.write("osv:PyPI", [Advisory(source=newer.source, advisory_id=newer.advisory_id, aliases=newer.aliases,
                                      modified="2026-12-05T00:00:00Z", affected=newer.affected)])
    assert match_components(index, bom_components(_bom("pkg:pypi/lib@1.0"))) == []
    assert len(match_components(index, bom_components(_bom("pkg:pypi/other@1.0")))) == 1


async def test_the_backend_serves_findings_in_the_dependency_track_shape(index, uploads):
    index.write("osv:PyPI", [_advisory()])
    _accept(uploads, _bom("pkg:pypi/lib@1.0"))
    backend = DirectProjectBackend(uploads, index)
    uuid = direct_project_uuid("shop", "1")

    findings = await backend.get_vulnerabilities(uuid)
    assert len(findings) == 1
    finding = findings[0]
    assert finding["vulnerability"]["vulnId"] == "CVE-2026-5"
    assert finding["vulnerability"]["aliases"] == [{"ghsaId": "GHSA-aaaa-bbbb-cccc"}]
    assert finding["component"]["name"] == "lib" and finding["component"]["version"] == "1.0"
    assert finding["analysis"]["state"] == "NOT_SET"


async def test_the_cve_filter_and_the_vulnerability_list(index, uploads):
    index.write("osv:PyPI", [_advisory(), _advisory("GHSA-zzzz-zzzz-zzzz", name="other", aliases=("CVE-2026-9",))])
    _accept(uploads, _bom("pkg:pypi/lib@1.0", "pkg:pypi/other@1.0"))
    backend = DirectProjectBackend(uploads, index)
    uuid = direct_project_uuid("shop", "1")

    only = await backend.get_vulnerabilities(uuid, "cve-2026-5")
    assert [f["vulnerability"]["vulnId"] for f in only] == ["CVE-2026-5"]
    vulns = await backend.get_project_vulnerabilities(uuid)
    assert sorted(v["vulnId"] for v in vulns) == ["CVE-2026-5", "CVE-2026-9"]


async def test_finding_uuids_are_stable_across_reads(index, uploads):
    index.write("osv:PyPI", [_advisory()])
    _accept(uploads, _bom("pkg:pypi/lib@1.0"))
    backend = DirectProjectBackend(uploads, index)
    uuid = direct_project_uuid("shop", "1")
    first = await backend.get_vulnerabilities(uuid)
    second = await backend.get_vulnerabilities(uuid)
    assert first[0]["uuid"] == second[0]["uuid"]


async def test_a_changed_direct_inventory_reopens_the_saved_assessment(index, uploads, make_cache_manager):
    index.write("osv:PyPI", [_advisory()])
    bom = _bom("pkg:pypi/lib@1.0")
    _accept(uploads, bom)
    cache = make_cache_manager()
    backend = DirectProjectBackend(uploads, index, cache.exported_assessment)
    cache.local_backends = (backend,)
    uuid = direct_project_uuid("shop", "1")
    await cache.record_local_versions()
    [original] = await cache.get_vulnerabilities(backend, uuid, refresh=True)
    key = uuid, original["component"]["uuid"], original["vulnerability"]["uuid"]
    payload = {
        **dict(zip(("project_uuid", "component_uuid", "vulnerability_uuid"), key, strict=True)),
        "state": "NOT_AFFECTED", "suppressed": True,
        "details": "--- [Team: General] [State: NOT_AFFECTED] [Reviewed By: Rita] ---\nOriginal rationale.",
    }
    await cache.persist_assessment_updates([payload], origin="assessment-approval")

    bom["components"][0]["hashes"] = [{"alg": "SHA-256", "content": "a" * 64}]
    _accept(uploads, bom)
    with pytest.raises(AssessmentInventoryChangedError):
        await cache.persist_assessment_updates([payload], origin="assessment-approval")

    [refreshed] = await cache.get_vulnerabilities(backend, uuid, refresh=True)
    assert refreshed["uuid"] == original["uuid"]
    record = cache.get_assessment_overlay(*key)
    assert "[Status: Pending Review]" in record["analysisDetails"]
    assert "Original rationale." in record["analysisDetails"]
    assert "[Reviewed By:" not in record["analysisDetails"]
    assert record["isSuppressed"] is False


async def test_an_unknown_version_has_no_findings(index, uploads):
    assert await DirectProjectBackend(uploads, index).get_vulnerabilities(direct_project_uuid("shop", "9")) == []


def _listed(index, *advisories):
    index.write("osv:PyPI", list(advisories))
    return match_components(index, bom_components(_bom("pkg:pypi/lib@1.0")))


def test_advisories_that_share_an_alias_are_one_finding(index):
    """Two OSV records for one CVE are listed once, under the CVE, with both records as references."""
    matches = _listed(
        index,
        _advisory("GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-5",)),
        _advisory("PYSEC-2026-1", aliases=("CVE-2026-5",)),
    )
    findings = findings_of("p", matches)
    assert len(findings) == 1
    vulnerability = findings[0]["vulnerability"]
    assert vulnerability["vulnId"] == "CVE-2026-5"
    assert {r["id"] for r in findings[0]["references"]} == {"CVE-2026-5", "GHSA-aaaa-bbbb-cccc", "PYSEC-2026-1"}


def test_without_a_cve_the_ghsa_is_the_identifier_shown(index):
    matches = _listed(
        index,
        _advisory("PYSEC-2026-2", aliases=("GHSA-aaaa-bbbb-cccc",)),
        _advisory("GHSA-aaaa-bbbb-cccc", aliases=()),
    )
    findings = findings_of("p", matches)
    assert [f["vulnerability"]["vulnId"] for f in findings] == ["GHSA-aaaa-bbbb-cccc"]


def test_advisories_for_different_vulnerabilities_stay_separate(index):
    matches = _listed(
        index,
        _advisory("GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-5",)),
        _advisory("GHSA-zzzz-zzzz-zzzz", aliases=("CVE-2026-6",)),
    )
    assert sorted(f["vulnerability"]["vulnId"] for f in findings_of("p", matches)) == ["CVE-2026-5", "CVE-2026-6"]


def test_each_reference_links_to_its_public_record():
    from mosa.direct_findings import reference_url

    assert reference_url("CVE-2026-5") == "https://nvd.nist.gov/vuln/detail/CVE-2026-5"
    assert reference_url("GHSA-aaaa-bbbb-cccc") == "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
    assert reference_url("EUVD-2026-1") == "https://euvd.enisa.europa.eu/vulnerability/EUVD-2026-1"
    assert reference_url("PYSEC-2026-1") == "https://osv.dev/vulnerability/PYSEC-2026-1"


V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"  # 9.3
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
V31_LOWER = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L"  # 9.4 when computed; some tests state 9.1 as the feed's score
V2 = "AV:N/AC:L/Au:N/C:P/I:P/A:P"  # 7.5


def _with_severities(advisory, *severities):
    return Advisory(source=advisory.source, advisory_id=advisory.advisory_id, aliases=advisory.aliases,
                    modified=advisory.modified, affected=advisory.affected, severities=tuple(severities))


def _enrichment(source, advisory_id, *severities, aliases=()):
    return Advisory(source=source, advisory_id=advisory_id, aliases=aliases, modified="2026-12-01T00:00:00Z",
                    severities=tuple(severities))


def _version_vulnerability(index, bom=None):
    findings = version_findings(index, "project-uuid", bom or _bom("pkg:pypi/lib@1.0"))["findings"]
    assert len(findings) == 1
    return findings[0]["vulnerability"]


def test_the_primary_severity_is_the_newest_cvss_version(index):
    index.write("osv:PyPI", [_with_severities(_advisory(), Severity(vector=V31))])
    index.write("nvd", [_enrichment("nvd", "CVE-2026-5",
                                    Severity(vector=V31_LOWER, score=9.1, designated=True),
                                    Severity(vector=V4, score=9.3))])
    vulnerability = _version_vulnerability(index)
    assert vulnerability["cvssV4Vector"] == V4
    assert vulnerability["cvssV4BaseScore"] == 9.3
    assert vulnerability["cvssV3Vector"] == V31_LOWER
    assert vulnerability["cvssV3BaseScore"] == 9.1
    assert vulnerability["cvssV2Vector"] is None
    assert vulnerability["severity"] == "CRITICAL"
    primary = [s for s in vulnerability["severities"] if s["primary"]]
    assert [(s["version"], s["vector"], s["source"]) for s in primary] == [("4.0", V4, "NVD")]
    assert vulnerability["severities"][0]["primary"] is True


def test_within_a_version_the_feeds_designated_rating_is_preferred(index):
    index.write("osv:PyPI", [_with_severities(_advisory(), Severity(vector=V31, score=9.1))])
    index.write("nvd", [_enrichment("nvd", "CVE-2026-5", Severity(vector=V31_LOWER, score=9.1, designated=True))])
    vulnerability = _version_vulnerability(index)
    assert vulnerability["cvssV3Vector"] == V31_LOWER
    assert vulnerability["severity"] == "CRITICAL"
    assert [s["source"] for s in vulnerability["severities"] if s["primary"]] == ["NVD"]


def test_every_statement_is_listed_with_its_source(index):
    index.write("osv:PyPI", [_with_severities(_advisory(), Severity(vector=V2), Severity(text="HIGH"))])
    index.write("nvd", [_enrichment("nvd", "CVE-2026-5", Severity(vector=V2, score=7.5, designated=True))])
    vulnerability = _version_vulnerability(index)
    listed = {(s["system"], s["vector"], s["source"], s["designated"]) for s in vulnerability["severities"] if s["vector"]}
    assert listed == {("CVSSv2", V2, "NVD", True), ("CVSSv2", V2, "OSV", False)}
    # OSV's text rating repeats the vectored one of the same source: listed once, with the vector.
    assert not [s for s in vulnerability["severities"] if not s["vector"]]
    assert vulnerability["cvssV2BaseScore"] == 7.5
    assert vulnerability["severity"] == "HIGH"


def test_a_textual_rating_without_a_vector_is_the_severity(index):
    """GitHub rates in words. Its MODERATE is read as MEDIUM, the name the card ranks by."""
    from mosa.matcher.osv import parse_osv

    index.write("osv:PyPI", [parse_osv({
        "id": "GHSA-aaaa-bbbb-cccc", "modified": "2026-12-01T00:00:00Z",
        "database_specific": {"severity": "MODERATE"},
        "affected": [{"package": {"ecosystem": "PyPI", "name": "lib"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}],
    }, source="osv:PyPI")])
    vulnerability = _version_vulnerability(index)
    assert vulnerability["severity"] == "MEDIUM"
    assert vulnerability["cvssV4Vector"] is None and vulnerability["cvssV3Vector"] is None
    assert [(s["text"], s["primary"]) for s in vulnerability["severities"]] == [("MEDIUM", True)]


def test_of_several_textual_ratings_the_worst_is_the_severity(index):
    index.write("osv:PyPI", [
        _with_severities(_advisory("GHSA-aaaa-bbbb-cccc"), Severity(text="LOW")),
        _with_severities(_advisory("PYSEC-2026-1"), Severity(text="HIGH")),
    ])
    assert _version_vulnerability(index)["severity"] == "HIGH"


def test_an_unreadable_vector_is_listed_but_never_the_primary_statement(index):
    """A newer CVSS version does not win when its vector cannot be scored."""
    broken = "CVSS:4.0/AV:N/garbage"
    index.write("osv:PyPI", [_with_severities(_advisory(), Severity(vector=broken), Severity(vector=V31))])
    vulnerability = _version_vulnerability(index)
    assert vulnerability["severity"] == "CRITICAL"
    assert vulnerability["cvssV4Vector"] is None and vulnerability["cvssV3Vector"] == V31
    assert [(s["vector"], s["score"], s["primary"]) for s in vulnerability["severities"]] == [
        (V31, 9.8, True), (broken, None, False)]


def test_a_score_without_a_vector_is_kept_and_sets_the_band_when_nothing_else_does(index):
    """EUVD often states a base score alone."""
    index.write("osv:PyPI", [_advisory()])
    index.write("euvd", [_enrichment("euvd", "EUVD-2026-1", Severity(score=7.4, designated=True), aliases=("CVE-2026-5",))])
    vulnerability = _version_vulnerability(index)
    assert vulnerability["severity"] == "HIGH"
    assert vulnerability["cvssV3Vector"] is None and vulnerability["cvssV3BaseScore"] is None
    assert [(s["source"], s["vector"], s["score"], s["severity"], s["primary"]) for s in vulnerability["severities"]] == [
        ("EUVD", None, 7.4, "HIGH", True)]


def test_a_vector_decides_before_a_score_without_one(index):
    index.write("osv:PyPI", [_with_severities(_advisory(), Severity(vector=V31_LOWER))])
    index.write("euvd", [_enrichment("euvd", "EUVD-2026-1", Severity(score=3.0, designated=True), aliases=("CVE-2026-5",))])
    vulnerability = _version_vulnerability(index)
    assert vulnerability["severity"] == "CRITICAL"
    assert [s["source"] for s in vulnerability["severities"] if s["primary"]] == ["OSV"]


@pytest.mark.parametrize("score", [-1.0, 10.5, float("nan"), float("inf"), True])
def test_a_feed_score_that_is_no_cvss_score_is_ignored(index, score):
    """With a vector the score is computed instead; without one there is no statement."""
    index.write("osv:PyPI", [_with_severities(_advisory(), Severity(vector=V31, score=score), Severity(score=score))])
    vulnerability = _version_vulnerability(index)
    assert [(s["vector"], s["score"]) for s in vulnerability["severities"]] == [(V31, 9.8)]


def test_a_vulnerability_without_any_rating_is_unassigned(index):
    index.write("osv:PyPI", [_advisory()])
    vulnerability = _version_vulnerability(index)
    assert vulnerability["severity"] == "UNASSIGNED"
    assert vulnerability["severities"] == []


def test_related_records_are_found_through_shared_identifiers_up_to_three_hops(index):
    seed = _advisory(aliases=("K1",))
    records = [
        _enrichment("euvd", "R1", aliases=("K1", "K2")),
        _enrichment("nvd", "R2", aliases=("K2", "K3")),
        _enrichment("nvd", "R3", aliases=("K3", "K4")),
        _enrichment("nvd", "R4", aliases=("K4",)),
    ]
    index.write("euvd", records[:1])
    index.write("nvd", records[1:])
    found = {a.advisory_id for a in index.related([seed])}
    assert found == {"R1", "R2", "R3"}


def test_an_unrelated_cve_is_not_a_related_record(index):
    index.write("osv:PyPI", [_advisory()])
    index.write("nvd", [_enrichment("nvd", "CVE-2026-6")])
    matched = index.advisories_for([("PyPI", "lib")])
    assert [advisory.advisory_id for advisory in matched] == ["GHSA-aaaa-bbbb-cccc"]
    assert index.related(matched) == []


def test_the_vulnerability_carries_its_description_cwes_cpes_and_mitigations(index):
    from mosa.matcher.advisory import CpeMatch, Mitigation

    osv = Advisory(source="osv:PyPI", advisory_id="GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-5",),
                   modified="2026-12-01T00:00:00Z", affected=(_affected("lib", "1.1"),),
                   description="osv details", weaknesses=("CWE-79",), references=("https://osv.example/a",))
    nvd = Advisory(source="nvd", advisory_id="CVE-2026-5", modified="2026-12-01T00:00:00Z",
                   description="the NVD text", weaknesses=("CWE-79", "CWE-89"),
                   cpes=(CpeMatch(criteria="cpe:2.3:a:vendor:lib:*:*:*:*:*:*:*:*", end="1.1"),),
                   references=("https://osv.example/a", "https://nvd.example/b"),
                   mitigations=(Mitigation(kind="mitigation", url="https://nvd.example/b"),))
    index.write("osv:PyPI", [osv])
    index.write("nvd", [nvd])
    [finding] = version_findings(index, "project-uuid", _bom("pkg:pypi/lib@1.0"))["findings"]
    vulnerability = finding["vulnerability"]
    assert vulnerability["description"] == "the NVD text"
    assert "mosaSource" not in vulnerability
    assert [d["text"] for d in vulnerability["descriptions"]] == ["the NVD text", "osv details"]
    assert vulnerability["cwes"] == [{"cweId": 79, "name": None}, {"cweId": 89, "name": None}]
    assert vulnerability["cpes"] == [{"criteria": "cpe:2.3:a:vendor:lib:*:*:*:*:*:*:*:*", "range": "< 1.1",
                                      "source": "NVD"}]
    assert {link["url"] for link in vulnerability["links"]} == {
        "https://github.com/advisories/GHSA-aaaa-bbbb-cccc", "https://nvd.nist.gov/vuln/detail/CVE-2026-5",
        "https://osv.example/a", "https://nvd.example/b"}
    assert vulnerability["mitigations"] == [
        {"kind": "mitigation", "text": None, "url": "https://nvd.example/b", "source": "NVD"}]
    matching = finding["matching"]
    assert (matching["ecosystem"], matching["package"], matching["version"]) == ("PyPI", "lib", "1.0")
    assert matching["reason"] == "in_range"
    assert matching["ranges"] == [{"kind": "ECOSYSTEM", "events": ["introduced 0", "fixed 1.1"]}]
    assert matching["fixedIn"] == "1.1"


def test_a_text_rating_repeating_a_vectored_one_of_the_same_source_is_listed_once():
    from mosa.direct_findings import _statements
    statements = _statements([_with_severities(_advisory(), Severity(vector=V31), Severity(text="CRITICAL"))])
    assert [(s["source"], s["vector"], s["severity"]) for s in statements] == [("OSV", V31, "CRITICAL")]



async def test_the_card_gets_the_enrichment_records_of_each_finding(index, uploads):
    """The records that name the same vulnerability through an identifier (NVD, EUVD) carry
    the severities and the description the card shows; the backend serving the card must
    include them, as the findings route does."""
    index.write("osv:PyPI", [_advisory()])
    index.write("nvd", [Advisory(
        source="nvd", advisory_id="CVE-2026-5", aliases=(), modified="2026-12-01T00:00:00Z",
        severities=(Severity(vector=V31, score=9.1),), description="Remote code execution.",
    )])
    _accept(uploads, _bom("pkg:pypi/lib@1.0"))
    backend = DirectProjectBackend(uploads, index)

    findings = await backend.get_vulnerabilities(direct_project_uuid("shop", "1"))
    vulnerability = findings[0]["vulnerability"]
    assert "NVD" in [s["source"] for s in vulnerability["severities"]]
    assert {"source": "NVD", "text": "Remote code execution."} in vulnerability["descriptions"]


# -- one vulnerability per CVE: records that name several CVEs are shared, never merged -------

V31_LOW = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"  # 1.8


def _by_id(findings):
    return {finding["vulnerability"]["vulnId"]: finding for finding in findings}


def test_an_advisory_covering_two_cves_gives_one_finding_per_cve(index):
    """A GHSA can cover two CVEs. Each CVE is a finding of its own with its own NVD and EUVD records;
    the GHSA is listed with both and decides neither's severity."""
    ghsa = Advisory(source="osv:PyPI", advisory_id="GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-5", "CVE-2026-6"),
                    modified="2026-12-01T00:00:00Z", affected=(_affected("lib", "1.1"),),
                    severities=(Severity(vector=V31_LOWER),), description="the GHSA text")
    index.write("osv:PyPI", [ghsa])
    index.write("nvd", [
        Advisory(source="nvd", advisory_id="CVE-2026-5", modified="2026-12-01T00:00:00Z",
                 severities=(Severity(vector=V31_LOW, score=1.8, designated=True),), description="NVD on CVE-5"),
        Advisory(source="nvd", advisory_id="CVE-2026-6", modified="2026-12-01T00:00:00Z",
                 severities=(Severity(vector=V31, score=9.8, designated=True),), description="NVD on CVE-6"),
    ])
    index.write("euvd", [Advisory(source="euvd", advisory_id="EUVD-2026-0006", aliases=("CVE-2026-6",),
                                  modified="2026-12-01T00:00:00Z",
                                  severities=(Severity(vector=V4, score=9.3, designated=True),),
                                  description="EUVD on CVE-6")])
    findings = _by_id(version_findings(index, "project-uuid", _bom("pkg:pypi/lib@1.0"))["findings"])
    assert sorted(findings) == ["CVE-2026-5", "CVE-2026-6"]

    first = findings["CVE-2026-5"]["vulnerability"]
    assert first["severity"] == "LOW"
    assert [(s["source"], s["score"], s["primary"], s["shared"]) for s in first["severities"]] == [
        ("NVD", 1.8, True, False), ("OSV", 9.4, False, True)]
    assert [d["text"] for d in first["descriptions"]] == ["NVD on CVE-5", "the GHSA text"]
    assert first["sharedWith"] == ["CVE-2026-6"]
    assert first["cvssV4Vector"] is None and first["cvssV3BaseScore"] == 1.8
    # The shared GHSA is a reference of the finding, but not an alias: an alias means this CVE alone.
    assert first["aliases"] == []
    assert [r["id"] for r in findings["CVE-2026-5"]["references"]] == ["CVE-2026-5", "GHSA-aaaa-bbbb-cccc"]

    second = findings["CVE-2026-6"]["vulnerability"]
    assert second["severity"] == "CRITICAL"
    assert [(s["source"], s["version"], s["primary"], s["shared"]) for s in second["severities"]] == [
        ("EUVD", "4.0", True, False), ("NVD", "3.1", False, False), ("OSV", "3.1", False, True)]
    assert second["aliases"] == [{"euvdId": "EUVD-2026-0006"}]
    assert second["sharedWith"] == ["CVE-2026-5"]
    assert findings["CVE-2026-5"]["uuid"] != findings["CVE-2026-6"]["uuid"]


def test_a_record_naming_two_cves_does_not_merge_the_findings_of_two_components(index):
    """liba has CVE-1 (LOW), libb has CVE-2 (CRITICAL). An EUVD record that names both CVEs must not
    put libb's finding under CVE-1 with CVE-1's rating."""
    index.write("osv:PyPI", [_advisory("GHSA-aaaa-aaaa-aaaa", name="liba", aliases=("CVE-2026-1",)),
                             _advisory("GHSA-bbbb-bbbb-bbbb", name="libb", aliases=("CVE-2026-2",))])
    index.write("nvd", [_enrichment("nvd", "CVE-2026-1", Severity(vector=V31_LOW, score=1.8, designated=True)),
                        _enrichment("nvd", "CVE-2026-2", Severity(vector=V31, score=9.8, designated=True))])
    bom = _bom("pkg:pypi/liba@1.0", "pkg:pypi/libb@1.0")
    before = version_findings(index, "project-uuid", bom)["findings"]
    index.write("euvd", [_enrichment("euvd", "EUVD-2026-0099", aliases=("CVE-2026-1", "CVE-2026-2"))])
    after = version_findings(index, "project-uuid", bom)["findings"]

    assert [(f["component"]["name"], f["vulnerability"]["vulnId"], f["vulnerability"]["severity"]) for f in after] == [
        ("liba", "CVE-2026-1", "LOW"), ("libb", "CVE-2026-2", "CRITICAL")]
    assert [f["uuid"] for f in after] == [f["uuid"] for f in before]
    assert [f["vulnerability"]["sharedWith"] for f in before] == [[], []]
    assert [f["vulnerability"]["sharedWith"] for f in after] == [["CVE-2026-2"], ["CVE-2026-1"]]
    assert [f["vulnerability"]["aliases"] for f in after] == [
        [{"ghsaId": "GHSA-aaaa-aaaa-aaaa"}], [{"ghsaId": "GHSA-bbbb-bbbb-bbbb"}]]


def test_two_vulnerabilities_of_one_component_keep_their_own_fixed_version(index):
    """Two advisories for two CVEs match one component, and a PYSEC record names both CVEs. They stay
    two findings, and each reports the fix of its own advisory."""
    index.write("osv:PyPI", [
        _advisory("GHSA-aaaa-aaaa-aaaa", fixed="1.1", aliases=("CVE-2026-1",)),
        _advisory("GHSA-bbbb-bbbb-bbbb", fixed="3.0", aliases=("CVE-2026-2",)),
        _advisory("PYSEC-2026-7", fixed="3.0", aliases=("CVE-2026-1", "CVE-2026-2")),
    ])
    findings = version_findings(index, "project-uuid", _bom("pkg:pypi/lib@1.0"))["findings"]
    assert [(f["vulnerability"]["vulnId"], f["fixedIn"], f["matching"]["fixedIn"]) for f in findings] == [
        ("CVE-2026-1", "1.1", "1.1"), ("CVE-2026-2", "3.0", "3.0")]
    assert [f["vulnerability"]["sharedWith"] for f in findings] == [["CVE-2026-2"], ["CVE-2026-1"]]


def test_a_shared_record_decides_the_severity_only_without_an_own_statement_and_then_the_worst(index):
    """Which CVE a shared record's rating belongs to is not known, so the worst is assumed."""
    shared = Advisory(source="osv:PyPI", advisory_id="GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-5", "CVE-2026-6"),
                      modified="2026-12-01T00:00:00Z", affected=(_affected("lib", "1.1"),),
                      severities=(Severity(vector=V4), Severity(vector=V31)))
    index.write("osv:PyPI", [shared])
    index.write("nvd", [_enrichment("nvd", "CVE-2026-6", Severity(vector=V31_LOW, score=1.8, designated=True))])
    findings = _by_id(version_findings(index, "project-uuid", _bom("pkg:pypi/lib@1.0"))["findings"])

    unrated = findings["CVE-2026-5"]["vulnerability"]
    assert unrated["severity"] == "CRITICAL"
    assert [(s["score"], s["primary"], s["shared"]) for s in unrated["severities"]] == [
        (9.8, True, True), (9.3, False, True)]
    assert (unrated["cvssV3BaseScore"], unrated["cvssV4BaseScore"]) == (9.8, 9.3)
    # The fix of a shared record is the only one known for this CVE.
    assert findings["CVE-2026-5"]["fixedIn"] == "1.1"

    rated = findings["CVE-2026-6"]["vulnerability"]
    assert rated["severity"] == "LOW"
    assert [s["source"] for s in rated["severities"] if s["primary"]] == ["NVD"]
    assert (rated["cvssV3BaseScore"], rated["cvssV4BaseScore"]) == (1.8, None)


def test_a_record_without_a_cve_joins_the_cve_of_the_record_it_names(index):
    """An EUVD record that only names the GHSA id belongs to the CVE that GHSA names."""
    index.write("osv:PyPI", [_advisory()])
    index.write("euvd", [_enrichment("euvd", "EUVD-2026-1", Severity(score=7.4, designated=True),
                                     aliases=("GHSA-aaaa-bbbb-cccc",))])
    [finding] = version_findings(index, "project-uuid", _bom("pkg:pypi/lib@1.0"))["findings"]
    assert finding["vulnerability"]["vulnId"] == "CVE-2026-5"
    assert finding["vulnerability"]["aliases"] == [{"ghsaId": "GHSA-aaaa-bbbb-cccc"}, {"euvdId": "EUVD-2026-1"}]
    assert finding["vulnerability"]["severity"] == "HIGH"
    assert finding["vulnerability"]["sharedWith"] == []


def test_a_record_without_a_cve_that_links_two_cves_is_shared_between_them(index):
    index.write("osv:PyPI", [
        _advisory("GHSA-aaaa-aaaa-aaaa", fixed="1.1", aliases=("CVE-2026-1",)),
        _advisory("GHSA-bbbb-bbbb-bbbb", fixed="3.0", aliases=("CVE-2026-2",)),
        _advisory("PYSEC-2026-7", fixed="2.0", aliases=("GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb")),
    ])
    findings = version_findings(index, "project-uuid", _bom("pkg:pypi/lib@1.0"))["findings"]
    assert [(f["vulnerability"]["vulnId"], f["fixedIn"]) for f in findings] == [
        ("CVE-2026-1", "1.1"), ("CVE-2026-2", "3.0")]
    # Each GHSA is the id of a record of one CVE alone, so it stays that CVE's alias.
    assert [f["vulnerability"]["aliases"] for f in findings] == [
        [{"ghsaId": "GHSA-aaaa-aaaa-aaaa"}], [{"ghsaId": "GHSA-bbbb-bbbb-bbbb"}]]
    assert [f["vulnerability"]["sharedWith"] for f in findings] == [["CVE-2026-2"], ["CVE-2026-1"]]


def test_no_finding_names_another_findings_identifier_as_its_alias(index):
    """The card groups findings by alias, so an identifier must belong to one vulnerability at most."""
    index.write("osv:PyPI", [
        _advisory("GHSA-aaaa-aaaa-aaaa", aliases=("CVE-2026-1",)),
        _advisory("GHSA-bbbb-bbbb-bbbb", aliases=("CVE-2026-2", "GHSA-aaaa-aaaa-aaaa")),
        _advisory("GHSA-cccc-cccc-cccc", aliases=("CVE-2026-1", "CVE-2026-2", "CVE-2026-3")),
        _advisory("PYSEC-2026-9", aliases=("GHSA-cccc-cccc-cccc",)),
    ])
    findings = version_findings(index, "project-uuid", _bom("pkg:pypi/lib@1.0"))["findings"]
    assert [f["vulnerability"]["vulnId"] for f in findings] == ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"]
    names = [
        [f["vulnerability"]["vulnId"], *(value for alias in f["vulnerability"]["aliases"] for value in alias.values())]
        for f in findings
    ]
    assert names == [["CVE-2026-1", "GHSA-aaaa-aaaa-aaaa"], ["CVE-2026-2", "GHSA-bbbb-bbbb-bbbb"], ["CVE-2026-3"]]
    groups = group_vulnerabilities([{"version": {"uuid": "project-uuid", "name": "shop", "version": "1"},
                                     "vulnerabilities": findings}])
    assert sorted(group["id"] for group in groups) == ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"]


def test_the_findings_do_not_depend_on_the_order_of_the_records(index):
    import itertools

    index.write("osv:PyPI", [
        _advisory("GHSA-aaaa-aaaa-aaaa", fixed="1.1", aliases=("CVE-2026-1",)),
        _advisory("GHSA-bbbb-bbbb-bbbb", fixed="3.0", aliases=("CVE-2026-2",)),
        _advisory("PYSEC-2026-7", fixed="3.0", aliases=("CVE-2026-1", "CVE-2026-2")),
        _advisory("PYSEC-2026-8", fixed="4.0", aliases=("OSV-2026-1",)),
    ])
    index.write("nvd", [_enrichment("nvd", "CVE-2026-1", Severity(vector=V31, score=9.8)),
                        _enrichment("nvd", "CVE-2026-2", Severity(vector=V31_LOW, score=1.8))])
    index.write("euvd", [_enrichment("euvd", "EUVD-2026-3", aliases=("OSV-2026-1",))])
    matches = match_components(index, bom_components(_bom("pkg:pypi/lib@1.0")))
    related = index.related([match.advisory for match in matches])
    expected = findings_of("p", matches, related)
    assert [f["vulnerability"]["vulnId"] for f in expected] == ["CVE-2026-1", "CVE-2026-2", "OSV-2026-1"]
    for some_matches in itertools.permutations(matches):
        assert findings_of("p", list(some_matches), reversed(related)) == expected


def test_records_without_any_cve_are_one_vulnerability_under_their_best_identifier(index):
    index.write("osv:PyPI", [_advisory("PYSEC-2026-8", aliases=("OSV-2026-1",))])
    index.write("euvd", [_enrichment("euvd", "EUVD-2026-3", aliases=("OSV-2026-1",))])
    [finding] = version_findings(index, "project-uuid", _bom("pkg:pypi/lib@1.0"))["findings"]
    assert finding["vulnerability"]["vulnId"] == "OSV-2026-1"
    assert finding["vulnerability"]["aliases"] == [{"osvId": "PYSEC-2026-8"}, {"euvdId": "EUVD-2026-3"}]
    assert finding["vulnerability"]["source"] == "EUVD, OSV"
    assert finding["vulnerability"]["advisory_sources"] == ["EUVD", "OSV"]


# -- what the card and its groups read ------------------------------------------------------

def test_a_direct_finding_groups_with_a_dependency_track_finding_of_its_alias(index):
    """The aliases carry Dependency-Track's keys, so the grouping reads them."""
    index.write("osv:PyPI", [_advisory()])
    direct = version_findings(index, "direct-uuid", _bom("pkg:pypi/lib@1.0"))["findings"]
    tracked = {"uuid": "f1", "component": {"uuid": "c1", "name": "lib", "version": "0.9"},
               "vulnerability": {"uuid": "v1", "vulnId": "GHSA-aaaa-bbbb-cccc", "source": "GITHUB", "severity": "HIGH"}}
    groups = group_vulnerabilities([
        {"version": {"uuid": "direct-uuid", "name": "shop", "version": "2"}, "vulnerabilities": direct},
        {"version": {"uuid": "dt-uuid", "name": "shop", "version": "1"}, "vulnerabilities": [tracked]},
    ])
    [group] = groups
    assert (group["id"], group["aliases"]) == ("CVE-2026-5", ["GHSA-AAAA-BBBB-CCCC"])
    assert len(group["affected_versions"]) == 2
    assert group["advisory_sources"] == ["OSV", "GITHUB"]


def test_the_matching_shows_the_entry_that_matched_and_the_version_compared(index):
    """An advisory can have two entries for one package. The finding shows the one the verdict came
    from, and the version of the package URL, which is the one compared."""
    advisory = Advisory(source="osv:PyPI", advisory_id="GHSA-aaaa-bbbb-cccc", modified="2026-12-01T00:00:00Z", affected=(
        Affected(package=Package("PyPI", "lib"), purl=None, ranges=(
            VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", "1.0.5"))),)),
        Affected(package=Package("PyPI", "lib"), purl=None, ranges=(
            VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "2.0"), Event("fixed", "2.5"))),)),
    ))
    index.write("osv:PyPI", [advisory])
    bom = _bom("pkg:pypi/lib@2.1")
    bom["components"][0]["version"] = "2.1 (vendored)"
    [finding] = version_findings(index, "project-uuid", bom)["findings"]
    assert finding["component"]["version"] == "2.1 (vendored)"
    assert finding["matching"]["version"] == "2.1"
    assert finding["matching"]["evidence"] == ["ECOSYSTEM 2.0 to 2.5"]
    assert finding["matching"]["ranges"] == [{"kind": "ECOSYSTEM", "events": ["introduced 2.0", "fixed 2.5"]}]
    assert finding["fixedIn"] == "2.5"


def test_packages_over_the_limit_of_one_check_are_counted_and_not_clean(index, monkeypatch):
    """Three versions of "big" with two advisories are six pairs, "lib" is one."""
    index.write("osv:PyPI", [_advisory(), *(
        _advisory(f"GHSA-big-{number}", name="big", aliases=(f"CVE-2026-9{number}",)) for number in range(2)
    )])
    bom = _bom("pkg:pypi/lib@1.0", *(f"pkg:pypi/big@0.{number}" for number in range(1, 4)))
    assert len(version_findings(index, "project-uuid", bom)["findings"]) == 7
    assert "too_many_results" not in version_findings(index, "project-uuid", bom)["uncomparable"]
    monkeypatch.setattr("mosa.matcher.findings.MAX_PAIRS", 6)
    result = version_findings(index, "project-uuid", bom)
    assert [finding["component"]["name"] for finding in result["findings"]] == ["lib"]
    assert result["uncomparable"]["too_many_results"] == 3
