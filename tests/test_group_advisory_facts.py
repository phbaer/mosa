"""The advisory facts a group carries for the assessment summary: CWEs and
the source's recommendation, from the findings Dependency-Track serves."""

from mosa.grouped_vuln_services import summarize_grouped_vulnerabilities
from mosa.logic import group_vulnerabilities, vulnerability_cwes


def _version(*vulnerabilities):
    return {
        "version": {"uuid": "p1", "name": "P1", "version": "1.0"},
        "vulnerabilities": [
            {"uuid": f"f{index}", "vulnerability": vulnerability}
            for index, vulnerability in enumerate(vulnerabilities)
        ],
    }


def test_cwes_come_from_the_list_or_the_older_single_fields():
    assert vulnerability_cwes(
        {"cwes": [{"cweId": 79, "name": " XSS "}, {"cweId": "79"}, {"cweId": "x"}, 20]}
    ) == [{"id": 79, "name": "XSS"}, {"id": 20, "name": None}]
    assert vulnerability_cwes({"cweId": 502, "cweName": "Deserialization"}) == [
        {"id": 502, "name": "Deserialization"}
    ]
    assert vulnerability_cwes({}) == []


def test_group_carries_cwes_and_recommendation_into_the_summary():
    groups = group_vulnerabilities([
        _version(
            {
                "uuid": "v1",
                "vulnId": "CVE-2023-1000",
                "source": "NVD",
                "aliases": [{"cveId": "CVE-2023-1000", "ghsaId": "GHSA-1000"}],
                "recommendation": "  ",
            },
            {
                "uuid": "v2",
                "vulnId": "GHSA-1000",
                "source": "GITHUB",
                "cwes": [{"cweId": 79, "name": "Cross-site Scripting"}],
                "recommendation": "Upgrade to 2.0.",
            },
        )
    ])
    assert len(groups) == 1
    # The CVE record has neither; its GitHub alias fills both in.
    assert groups[0]["cwes"] == [{"id": 79, "name": "Cross-site Scripting"}]
    assert groups[0]["recommendation"] == "Upgrade to 2.0."

    summary = summarize_grouped_vulnerabilities(groups, {})[0]
    assert summary["cwes"] == [{"id": 79, "name": "Cross-site Scripting"}]
    assert summary["recommendation"] == "Upgrade to 2.0."


def test_group_merges_each_alias_records_advisory_facts_once():
    description_nvd = {"source": "NVD", "text": "Remote code execution."}
    description_euvd = {"source": "EUVD", "text": "Remote code execution."}
    link = {"url": "https://nvd.nist.gov/vuln/detail/CVE-2023-1000", "source": "NVD"}
    groups = group_vulnerabilities([
        _version(
            {
                "uuid": "v1",
                "vulnId": "CVE-2023-1000",
                "source": "NVD",
                "aliases": [{"ghsaId": "GHSA-1000"}],
                "descriptions": [description_nvd],
                "links": [link],
            },
            {
                "uuid": "v2",
                "vulnId": "GHSA-1000",
                "source": "GITHUB",
                "descriptions": [description_nvd, description_euvd],
                "links": [link],
            },
        )
    ])
    group = groups[0]
    # Items repeated across the alias records appear once, in first-seen order.
    assert group["descriptions"] == [description_nvd, description_euvd]
    assert group["links"] == [link]
    assert group["advisory_sources"] == ["NVD", "GITHUB"]


def test_summary_passes_the_advisory_facts_to_the_frontend():
    description = {"source": "NVD", "text": "Remote code execution."}
    link = {"url": "https://nvd.nist.gov/vuln/detail/CVE-2023-1000", "source": "NVD"}
    groups = group_vulnerabilities([
        _version({
            "uuid": "v1",
            "vulnId": "CVE-2023-1000",
            "source": "NVD",
            "descriptions": [description],
            "links": [link],
            "cpes": [{"criteria": "cpe:2.3:a:x:y:*", "range": None, "source": "NVD"}],
            "mitigations": [{"kind": "Mitigation", "text": "Upgrade.", "url": None, "source": "NVD"}],
        })
    ])
    summary = summarize_grouped_vulnerabilities(groups, {})[0]
    assert summary["descriptions"] == [description]
    assert summary["links"] == [link]
    assert summary["cpes"][0]["criteria"] == "cpe:2.3:a:x:y:*"
    assert summary["mitigations"][0]["text"] == "Upgrade."
    assert summary["advisory_sources"] == ["NVD"]


def test_advisory_ssvc_reads_the_cached_cisa_values_of_the_group_cves():
    from mosa.evidence_services import advisory_ssvc

    snapshot = {"unavailable": False, "entries": {
        "kev": {"data": {"CVE-2024-1000": {"value": "A", "assessed_at": "2024-05-01"}}},
        "CVE-2024-1000": {"data": {"value": "P", "assessed_at": "2024-06-01", "source_version": "2.0.3"}},
    }}
    group = {"id": "GHSA-1000", "aliases": ["CVE-2024-1000", "not-a-cve"]}
    assert advisory_ssvc(group, snapshot) == [
        {"source": "CISA KEV", "value": "A", "assessed_at": "2024-05-01"},
        {"source": "CISA Vulnrichment", "value": "P", "assessed_at": "2024-06-01"},
    ]
    assert advisory_ssvc(group, {"unavailable": True, "entries": snapshot["entries"]}) == []
    assert advisory_ssvc({"id": "GHSA-9999"}, snapshot) == []


def test_a_mitigation_two_feeds_state_keeps_each_source_for_the_frontend():
    from mosa.logic import _merge_advisory

    group: dict = {}
    _merge_advisory(group, {"source": "NVD", "mitigations": [{"kind": "mitigation", "text": "Upgrade.", "url": None, "source": "NVD"}]})
    _merge_advisory(group, {"source": "OSV", "mitigations": [{"kind": "mitigation", "text": "Upgrade.", "url": None, "source": "OSV"}]})
    assert [m["source"] for m in group["mitigations"]] == ["NVD", "OSV"]


def test_a_dependency_track_references_become_the_group_links():
    from mosa.logic import _merge_advisory

    group: dict = {}
    _merge_advisory(group, {"source": "GITHUB", "references": "* [Advisory](https://github.com/advisories/GHSA-x)\n* https://nvd.nist.gov/vuln/detail/CVE-1\n* https://github.com/advisories/GHSA-x"})
    assert group["links"] == [
        {"url": "https://github.com/advisories/GHSA-x", "source": "GITHUB"},
        {"url": "https://nvd.nist.gov/vuln/detail/CVE-1", "source": "GITHUB"},
    ]


def test_a_direct_finding_names_its_feeds_as_a_list():
    """A direct finding has records of several feeds. It lists them, so no text has to be split."""
    from mosa.logic import _merge_advisory

    group: dict = {}
    _merge_advisory(group, {"source": "NVD, OSV", "advisory_sources": ["NVD", "OSV"]})
    _merge_advisory(group, {"source": "EUVD, OSV", "advisory_sources": ["EUVD", "OSV"]})
    _merge_advisory(group, {"source": "GITHUB"})
    assert group["advisory_sources"] == ["NVD", "OSV", "EUVD", "GITHUB"]


def test_an_euvd_alias_joins_two_records_into_one_group():
    """The native matcher names EUVD ids as aliases (ADR 0009, decision 8)."""
    groups = group_vulnerabilities([
        _version(
            {"uuid": "v1", "vulnId": "CVE-2026-1000", "source": "NVD", "aliases": [{"euvdId": "EUVD-2026-1"}]},
            {"uuid": "v2", "vulnId": "EUVD-2026-1", "source": "EUVD"},
        )
    ])
    assert [(group["id"], group["aliases"]) for group in groups] == [("CVE-2026-1000", ["EUVD-2026-1"])]


def test_a_group_names_the_cves_its_records_share_an_advisory_with():
    """Two CVEs named by one record stay two groups; each lists the other (ADR 0009, decision 8)."""
    groups = group_vulnerabilities([
        _version(
            {"uuid": "v1", "vulnId": "CVE-2026-1", "source": "EUVD", "sharedWith": ["CVE-2026-2"]},
            {"uuid": "v2", "vulnId": "CVE-2026-2", "source": "EUVD", "sharedWith": ["CVE-2026-1"]},
            {"uuid": "v3", "vulnId": "CVE-2026-3", "source": "NVD"},
        )
    ])
    summaries = {summary["id"]: summary for summary in summarize_grouped_vulnerabilities(groups, {})}
    assert summaries["CVE-2026-1"]["sharedWith"] == ["CVE-2026-2"]
    assert summaries["CVE-2026-2"]["sharedWith"] == ["CVE-2026-1"]
    assert summaries["CVE-2026-3"]["sharedWith"] == []


def test_an_instance_names_the_version_the_matcher_compared():
    """The matcher compares the version of the package URL, which can differ from the SBOM's version text."""
    version = _version({"uuid": "v1", "vulnId": "CVE-2026-1", "source": "NVD"})
    version["vulnerabilities"][0]["component"] = {"uuid": "c1", "name": "lib", "version": "v1.2.3-release"}
    version["vulnerabilities"][0]["matching"] = {"version": "1.2.3"}
    plain = _version({"uuid": "v2", "vulnId": "CVE-2026-2", "source": "NVD"})
    groups = group_vulnerabilities([version, plain])
    summaries = {summary["id"]: summary for summary in summarize_grouped_vulnerabilities(groups, {})}

    def instance(vuln_id):
        return summaries[vuln_id]["affected_versions"][0]["components"][0]

    assert instance("CVE-2026-1")["component_version"] == "v1.2.3-release"
    assert instance("CVE-2026-1")["matched_version"] == "1.2.3"
    assert instance("CVE-2026-2")["matched_version"] is None
