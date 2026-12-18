"""The package-to-product map and the NVD product index, over a real mirror store (ADR 0030)."""

from pathlib import Path

import pytest

from mosa.matcher.advisory import (
    Advisory,
    Affected,
    CpeMatch,
    Event,
    Package,
    VersionRange,
)
from mosa.matcher.mirror import MirrorStore
from mosa.matcher.product_map import (
    CPE_PRODUCTS_SQL,
    PACKAGE_PRODUCT_MAP_SQL,
    cpe_vendor_product,
)

MODIFIED = "2026-12-01T00:00:00Z"


@pytest.fixture
def store(tmp_path):
    return MirrorStore(str(tmp_path / "index.sqlite3"))


def cpe(vendor, product, version="*"):
    return CpeMatch(criteria=f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*")


def osv(cve, name, advisory_id=None):
    """An OSV record of PyPI package ``name`` that names ``cve`` as an alias."""
    return Advisory(
        source="osv:PyPI", advisory_id=advisory_id or f"PYSEC-{cve}-{name}", aliases=(cve,), modified=MODIFIED,
        affected=(Affected(package=Package("PyPI", name), purl=None, ranges=(
            VersionRange(kind="ECOSYSTEM", events=(Event("introduced", "0"),)),)),),
    )


def nvd(cve, *cpes, withdrawn=None):
    return Advisory(source="nvd", advisory_id=cve, cpes=tuple(cpes), modified=MODIFIED, withdrawn=withdrawn)


def write_pairs(store, cve_list, vendor="vendor", product="lib", name="lib"):
    store.write("osv:PyPI", [osv(cve, name) for cve in cve_list])
    store.write("nvd", [nvd(cve, cpe(vendor, product)) for cve in cve_list])


def mapped(store, name="lib"):
    """The map as a sync pass leaves it: the map is derived again after the writes."""
    store.rebuild_product_map()
    return store.mapped_products([("PyPI", name)]).get(("PyPI", name), {})


def test_three_cves_that_name_one_product_map_the_package_to_it(store):
    write_pairs(store, ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"])
    assert mapped(store) == {("vendor", "lib"): (3, 3)}


def test_two_supporting_cves_are_below_the_support_threshold(store):
    write_pairs(store, ["CVE-2026-1", "CVE-2026-2"])
    assert mapped(store) == {}


def test_a_share_below_four_fifths_is_not_mapped(store):
    store.write("osv:PyPI", [osv(f"CVE-2026-{n}", "lib") for n in range(5)])
    store.write("nvd", [
        nvd("CVE-2026-0", cpe("vendor", "lib")), nvd("CVE-2026-1", cpe("vendor", "lib")),
        nvd("CVE-2026-2", cpe("vendor", "lib")), nvd("CVE-2026-3", cpe("other", "lib")),
        nvd("CVE-2026-4", cpe("other", "lib")),
    ])
    assert mapped(store) == {}


def test_four_fifths_of_the_cves_is_mapped_with_its_counts(store):
    store.write("osv:PyPI", [osv(f"CVE-2026-{n}", "lib") for n in range(5)])
    store.write("nvd", [
        nvd("CVE-2026-0", cpe("vendor", "lib")), nvd("CVE-2026-1", cpe("vendor", "lib")),
        nvd("CVE-2026-2", cpe("vendor", "lib")), nvd("CVE-2026-3", cpe("vendor", "lib")),
        nvd("CVE-2026-4", cpe("other", "lib")),
    ])
    assert mapped(store) == {("vendor", "lib"): (4, 5)}


def test_a_cve_that_names_two_products_is_left_out_of_the_counts(store):
    """Several products in one NVD record say nothing about which one the package is: with three
    single-product CVEs the map gets (3, 3), and the fourth CVE neither adds to it nor widens the total."""
    cves = [f"CVE-2026-{n}" for n in range(4)]
    store.write("osv:PyPI", [osv(cve, "lib") for cve in cves])
    store.write("nvd", [nvd(cve, cpe("vendor", "lib")) for cve in cves[:3]]
                + [nvd(cves[3], cpe("vendor", "lib"), cpe("other", "lib"))])
    assert mapped(store) == {("vendor", "lib"): (3, 3)}


def test_a_withdrawn_nvd_record_is_not_indexed(store):
    store.write("osv:PyPI", [osv(f"CVE-2026-{n}", "lib") for n in range(3)])
    store.write("nvd", [nvd("CVE-2026-0", cpe("vendor", "lib")), nvd("CVE-2026-1", cpe("vendor", "lib")),
                        nvd("CVE-2026-2", cpe("vendor", "lib"), withdrawn="2026-12-02T00:00:00Z")])
    assert mapped(store) == {}
    assert sorted(a.advisory_id for a in store.nvd_records_for([("vendor", "lib")])) == ["CVE-2026-0", "CVE-2026-1"]


def test_an_escaped_criteria_is_not_indexed(store):
    store.write("osv:PyPI", [osv(f"CVE-2026-{n}", "lib") for n in range(3)])
    escaped = CpeMatch(criteria="cpe:2.3:a:ven\\:dor:lib:*:*:*:*:*:*:*:*")
    store.write("nvd", [nvd(f"CVE-2026-{n}", escaped) for n in range(3)])
    assert mapped(store) == {}
    assert cpe_vendor_product(escaped.criteria) is None


def test_the_nvd_records_of_a_pair_are_found_by_vendor_and_product(store):
    store.write("nvd", [nvd("CVE-2026-1", cpe("vendor", "lib")), nvd("CVE-2026-2", cpe("other", "lib")),
                        nvd("CVE-2026-3", cpe("vendor", "other"))])
    assert [a.advisory_id for a in store.nvd_records_for([("vendor", "lib")])] == ["CVE-2026-1"]


def test_a_rewritten_nvd_record_replaces_its_index_rows(store):
    store.write("nvd", [nvd("CVE-2026-1", cpe("vendor", "lib"))])
    store.write("nvd", [Advisory(source="nvd", advisory_id="CVE-2026-1", modified="2026-12-02T00:00:00Z",
                                 cpes=(cpe("vendor", "other"),))])
    assert store.nvd_records_for([("vendor", "lib")]) == []
    assert [a.advisory_id for a in store.nvd_records_for([("vendor", "other")])] == ["CVE-2026-1"]


def test_the_map_is_rebuilt_from_the_stored_records(store):
    """Two of three CVEs move to another product: neither pair keeps four fifths, so nothing is mapped,
    and the rebuild stores the two pairs with their counts."""
    write_pairs(store, ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"])
    assert mapped(store) == {("vendor", "lib"): (3, 3)}
    store.write("nvd", [nvd("CVE-2026-1", cpe("vendor", "other")), nvd("CVE-2026-2", cpe("vendor", "other"))])
    assert store.rebuild_product_map() == 2
    assert mapped(store) == {}


def test_the_migration_carries_the_runtime_sql():
    """The migration backfills the index with the same SQL the runtime uses. A change to one must change both."""
    migration = (Path(__file__).resolve().parents[1] / "mosa" / "migrations" / "advisory_index"
                 / "0011_package_product_map.sql").read_text()
    assert CPE_PRODUCTS_SQL.strip() in migration
    assert PACKAGE_PRODUCT_MAP_SQL.strip() in migration


@pytest.mark.parametrize(("criteria", "pair"), [
    ("cpe:2.3:a:vendor:lib:1.0:*:*:*:*:*:*:*", ("vendor", "lib")),
    ("cpe:2.3:a:vendor:*:*:*:*:*:*:*:*:*", None),
    ("cpe:2.3:a:-:lib:*:*:*:*:*:*:*:*", None),
    ("cpe:2.3:a:vendor:lib", None),
    ("cpe:2.3:a:vendor", None),
    ("cpe:/a:vendor:lib", None),
])
def test_only_a_full_criteria_with_a_vendor_and_a_product_is_mapped(criteria, pair):
    assert cpe_vendor_product(criteria) == pair
