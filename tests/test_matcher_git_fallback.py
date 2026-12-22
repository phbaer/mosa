"""A commit-only range is unknown; the mirror may decide it through the same vulnerability (ADR 0028)."""

from mosa.matcher.advisory import (
    Advisory,
    Affected,
    CpeMatch,
    Event,
    Package,
    VersionRange,
)
from mosa.matcher.evaluate import Component, Verdict
from mosa.matcher.findings import BomComponent, evaluate_components
from mosa.matcher.source_nvd import nvd_cpes

GIT_REPO = "https://example.org/lib.git"


DEFAULT_MAP = {("PyPI", "lib"): {("vendor", "lib"): (3, 3)}}


class FakeStore:
    """The lookups the evaluation makes of the mirror, over a list of records. ``mapping`` is the
    package-to-product map the mirror would give: by default PyPI's lib is named as vendor:lib."""

    def __init__(self, advisories, mapping=DEFAULT_MAP):
        self.advisories = advisories
        self.mapping = mapping

    def mapped_products(self, packages):
        wanted = set(packages)
        return {package: products for package, products in self.mapping.items() if package in wanted}

    def nvd_records_for(self, products):
        from mosa.matcher.product_map import cpe_vendor_product

        wanted = set(products)
        return [a for a in self.advisories if a.source == "nvd"
                and any(cpe_vendor_product(c.criteria) in wanted for c in a.cpes)]

    def advisories_for(self, packages):
        wanted = set(packages)
        return [a for a in self.advisories
                if any((e.package.ecosystem, e.package.name) in wanted for e in a.affected)]

    def named(self, identifiers):
        wanted = {identifier.upper() for identifier in identifiers}
        return [a for a in self.advisories
                if ({a.advisory_id.upper(), *(alias.upper() for alias in a.aliases)} & wanted)]


def _git_record():
    rng = VersionRange(kind="GIT", events=(Event("introduced", "abc123"), Event("fixed", "def456")), repo=GIT_REPO)
    return Advisory(source="osv:PyPI", advisory_id="GHSA-git", aliases=("CVE-2026-1",),
                    affected=(Affected(package=Package("PyPI", "lib"), purl=None, ranges=(rng,)),))


def _readable_record(fixed="2.0", advisory_id="PYSEC-1"):
    rng = VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", fixed)))
    return Advisory(source="osv:PyPI", advisory_id=advisory_id, aliases=("CVE-2026-1",),
                    affected=(Affected(package=Package("PyPI", "lib"), purl=None, ranges=(rng,)),))


def _nvd_record(*cpes):
    return Advisory(source="nvd", advisory_id="CVE-2026-1", cpes=tuple(cpes))


def _item(version="1.0"):
    return BomComponent(ref="pkg:pypi/lib@1.0", name="lib", version=version, purl="pkg:pypi/lib@1.0",
                        component=Component(ecosystem="PyPI", name="lib", version=version))


def _evaluate(records, version="1.0", mapping=DEFAULT_MAP):
    return evaluate_components(FakeStore(records, mapping), [_item(version)])


def test_a_platform_condition_needs_evidence_beyond_the_package_version():
    cpes = nvd_cpes([{"operator": "AND", "nodes": [
        {"operator": "OR", "cpeMatch": [{
            "vulnerable": True, "criteria": "cpe:2.3:a:vendor:lib:1.0:*:*:*:*:*:*:*",
        }]},
        {"operator": "OR", "cpeMatch": [{
            "vulnerable": False, "criteria": "cpe:2.3:o:vendor:platform:*:*:*:*:*:*:*:*",
        }]},
    ]}])
    assert len(cpes) == 1
    result = _evaluate([_nvd_record(*cpes)])
    assert not result.affected
    [unknown] = result.unknown
    assert unknown.result.reason == "nvd_configuration_unverified"
    assert any("platform" in entry for entry in unknown.result.evidence)


def test_an_unreadable_git_range_names_its_repository_and_commits():
    unknown = _evaluate([_git_record()]).unknown

    assert len(unknown) == 1
    result = unknown[0].result
    assert (result.verdict, result.reason) == (Verdict.UNKNOWN, "git_range_only")
    assert f"repository {GIT_REPO}" in result.evidence
    assert "introduced commit abc123" in result.evidence
    assert "fixed commit def456" in result.evidence


def test_a_readable_record_of_the_same_vulnerability_decides_the_component():
    evaluation = _evaluate([_git_record(), _readable_record()])

    assert evaluation.unknown == []
    assert [(f.advisory.advisory_id, f.result.reason) for f in evaluation.affected] == [("PYSEC-1", "in_range")]


def test_a_not_affected_readable_record_does_not_clear_the_commit_range():
    evaluation = _evaluate([_git_record(), _readable_record(fixed="0.5")])

    assert evaluation.affected == []
    assert [f.result.reason for f in evaluation.unknown] == ["git_range_only"]


def test_an_nvd_cpe_covering_the_version_gives_an_affected_verdict():
    cpe = CpeMatch(criteria="cpe:2.3:a:vendor:lib:*:*:*:*:*:*:*:*", end="2.0")
    evaluation = _evaluate([_git_record(), _nvd_record(cpe)])

    assert evaluation.unknown == []
    assert [(f.advisory.source, f.result.reason) for f in evaluation.affected] == [("nvd", "nvd_cpe")]
    assert evaluation.affected[0].result.evidence[0] == f"NVD CPE {cpe.criteria}"


def test_an_nvd_cpe_that_does_not_cover_the_version_leaves_the_verdict_unknown():
    cpe = CpeMatch(criteria="cpe:2.3:a:vendor:lib:*:*:*:*:*:*:*:*", end="2.0")
    evaluation = _evaluate([_git_record(), _nvd_record(cpe)], version="3.0")

    assert evaluation.affected == []
    assert [f.result.reason for f in evaluation.unknown] == ["git_range_only"]


def test_a_cpe_of_another_product_is_ignored():
    cpe = CpeMatch(criteria="cpe:2.3:a:vendor:other:*:*:*:*:*:*:*:*", end="2.0")
    evaluation = _evaluate([_git_record(), _nvd_record(cpe)])

    assert evaluation.affected == []
    assert [f.result.reason for f in evaluation.unknown] == ["git_range_only"]


def test_an_exact_cpe_version_matches_only_that_version():
    cpe = CpeMatch(criteria="cpe:2.3:a:vendor:lib:1.0:*:*:*:*:*:*:*")

    assert [f.result.reason for f in _evaluate([_git_record(), _nvd_record(cpe)]).affected] == ["nvd_cpe"]
    evaluation = _evaluate([_git_record(), _nvd_record(cpe)], version="1.1")
    assert evaluation.affected == []
    assert [f.result.reason for f in evaluation.unknown] == ["git_range_only"]


def test_a_cpe_with_an_exclusive_start_cannot_be_read_and_stays_unknown():
    cpe = CpeMatch(criteria="cpe:2.3:a:vendor:lib:*:*:*:*:*:*:*:*", start="0.9", start_inclusive=False, end="2.0")
    evaluation = _evaluate([_git_record(), _nvd_record(cpe)])

    assert evaluation.affected == []
    assert [f.result.reason for f in evaluation.unknown] == ["git_range_only"]


def _mixed_record():
    """An entry with a version range and, for the same fix, a commit range."""
    version_range = VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"), Event("fixed", "2.0")))
    commit_range = VersionRange(kind="GIT", events=(Event("introduced", "abc123"), Event("fixed", "def456")), repo=GIT_REPO)
    return Advisory(source="osv:PyPI", advisory_id="PYSEC-mixed", aliases=("CVE-2026-1",),
                    affected=(Affected(package=Package("PyPI", "lib"), purl=None,
                                       ranges=(version_range, commit_range)),))


def test_a_version_outside_the_version_ranges_stays_unknown_with_the_commit_evidence():
    """ADR 0031: the commit range may cover this version, so the version ranges do not settle it."""
    evaluation = _evaluate([_mixed_record()], version="3.0")

    assert evaluation.affected == []
    [finding] = evaluation.unknown
    assert finding.result.reason == "git_range_only"
    assert finding.result.evidence == (f"repository {GIT_REPO}", "introduced commit abc123", "fixed commit def456")


def test_a_version_inside_the_version_ranges_is_affected_when_the_entry_has_them():
    evaluation = _evaluate([_mixed_record()], version="1.0")

    assert [(f.advisory.advisory_id, f.result.reason) for f in evaluation.affected] == [("PYSEC-mixed", "in_range")]


def test_a_cpe_whose_vendor_is_not_the_mapped_one_is_ignored():
    """The product name alone is not evidence: another vendor's lib does not count."""
    cpe = CpeMatch(criteria="cpe:2.3:a:someone:lib:*:*:*:*:*:*:*:*", end="2.0")
    evaluation = _evaluate([_git_record(), _nvd_record(cpe)])

    assert evaluation.affected == []
    assert [f.result.reason for f in evaluation.unknown] == ["git_range_only"]


def test_without_a_mapping_a_cpe_gives_no_verdict():
    cpe = CpeMatch(criteria="cpe:2.3:a:vendor:lib:*:*:*:*:*:*:*:*", end="2.0")
    evaluation = _evaluate([_git_record(), _nvd_record(cpe)], mapping={})

    assert evaluation.affected == []
    assert [f.result.reason for f in evaluation.unknown] == ["git_range_only"]


def test_an_nvd_only_cve_of_a_mapped_product_gives_an_affected_verdict():
    """A CVE that no OSV record names for the package still reaches the component through the map."""
    cpe = CpeMatch(criteria="cpe:2.3:a:vendor:lib:*:*:*:*:*:*:*:*", end="2.0")
    evaluation = _evaluate([_nvd_record(cpe)])

    assert evaluation.unknown == []
    [finding] = evaluation.affected
    assert (finding.advisory.source, finding.result.reason) == ("nvd", "nvd_cpe")
    assert finding.result.evidence[1] == "vendor and product vendor:lib named by 3 of 3 CVEs of the package"


def test_an_nvd_cve_that_an_osv_record_names_for_the_package_is_not_repeated():
    """The OSV record answers for the component; its NVD record adds no second finding."""
    readable = _readable_record(fixed="2.0")
    cpe = CpeMatch(criteria="cpe:2.3:a:vendor:lib:*:*:*:*:*:*:*:*", end="2.0")
    evaluation = _evaluate([readable, _nvd_record(cpe)])

    assert [(f.advisory.source, f.result.reason) for f in evaluation.affected] == [("osv:PyPI", "in_range")]
