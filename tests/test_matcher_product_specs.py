"""Product specifications that EUVD and CSAF give for each record (ADR 0029)."""

from mosa.matcher.advisory import Advisory, ProductSpec, Rejection
from mosa.matcher.source_csaf import CsafFeedSource
from mosa.matcher.source_euvd import _euvd_product_specs


def test_euvd_keeps_vendor_product_and_version_as_written():
    item = {
        "enisaIdVendor": [{"vendor": {"name": "Red Hat"}}],
        "enisaIdProduct": [
            {"product": {"name": "Red Hat Hardened Images", "vendor": {"name": "Red Hat"}},
             "product_version": "patch: 1.16.6-1.hum1"},
            {"product": {"name": "Maccms10", "vendor": {"name": "n/a"}}, "product_version": "0 <d02a182b"},
            {"product": {"name": "Lib", "vendor": {"name": "Acme"}}, "product_version": "< 7.1.0"},
            {"product": {"name": "", "vendor": {"name": "Nobody"}}},  # neither a name nor a version
        ],
    }
    assert _euvd_product_specs(item) == (
        ProductSpec("Red Hat", "Red Hat Hardened Images", None, "patch: 1.16.6-1.hum1", "affected"),
        ProductSpec(None, "Maccms10", None, "0 <d02a182b", "affected"),
        ProductSpec("Acme", "Lib", None, "< 7.1.0", "affected"),
    )


def test_euvd_without_products_gives_no_specifications():
    assert _euvd_product_specs({}) == ()
    assert _euvd_product_specs({"enisaIdProduct": ["not an object"]}) == ()


def _csaf_document(tree, product_status):
    return {
        "document": {"tracking": {"id": "WID-SEC-W-2026-9", "current_release_date": "2026-12-10T23:00:00.000Z"}},
        "product_tree": tree,
        "vulnerabilities": [{"cve": "CVE-2026-9", "product_status": product_status}],
    }


TREE = {
    "branches": [
        {"category": "vendor", "name": "Microsoft", "branches": [
            {"category": "product_name", "name": "Azure Linux", "branches": [
                {"category": "product_version", "name": "azl3", "product": {
                    "name": "Microsoft Azure Linux azl3", "product_id": "T049210",
                    "product_identification_helper": {"cpe": "cpe:/o:microsoft:azure_linux:azl3"}}},
            ]},
        ]},
        {"category": "vendor", "name": "Securepoint", "branches": [
            {"category": "product_name", "name": "UTM", "branches": [
                {"category": "product_version_range", "name": "<14.2.2.1", "product": {
                    "name": "Securepoint UTM <14.2.2.1", "product_id": "T064853"}},
            ]},
        ]},
        {"category": "vendor", "name": "Debian", "branches": [
            {"category": "product_name", "name": "Linux", "product": {
                "name": "Debian Linux", "product_id": "2951",
                "product_identification_helper": {"cpe": "cpe:/o:debian:debian_linux:-"}}},
        ]},
    ],
    "relationships": [{
        "category": "default_component_of",
        "full_product_name": {
            "name": "Kernel as component of Box", "product_id": "CSAFPID-1",
            "product_identification_helper": {"cpe": "cpe:/a:acme:kernel:1.0"},
        },
    }],
}


def test_csaf_resolves_affected_product_ids_through_the_tree():
    document = _csaf_document(TREE, {
        "known_affected": ["T049210", "T064853", "2951", "MISSING"],
        "last_affected": ["T064853", "CSAFPID-1"],
        "fixed": ["T049210"],  # not an affected status: not kept
    })
    results = list(CsafFeedSource()._advisories(document, "WID-SEC-W-2026-9"))
    advisory = next(r for r in results if isinstance(r, Advisory))
    assert advisory.product_specs == (
        ProductSpec("Microsoft", "Azure Linux", "cpe:2.3:o:microsoft:azure_linux:azl3:*:*:*:*:*:*:*", "azl3",
                    "known_affected"),
        ProductSpec("Securepoint", "UTM", None, "<14.2.2.1", "known_affected"),
        ProductSpec("Debian", "Linux", "cpe:2.3:o:debian:debian_linux:-:*:*:*:*:*:*:*", None, "known_affected"),
        ProductSpec("Securepoint", "UTM", None, "<14.2.2.1", "last_affected"),
        ProductSpec(None, "Kernel as component of Box", "cpe:2.3:a:acme:kernel:1.0:*:*:*:*:*:*:*", None,
                    "last_affected"),
    )
    rejections = [r for r in results if isinstance(r, Rejection)]
    assert rejections == [Rejection("WID-SEC-W-2026-9",
                                    "1 affected products of CVE-2026-9 have no product entry")]


def test_csaf_vulnerability_without_product_status_has_no_specifications():
    results = list(CsafFeedSource()._advisories(_csaf_document(TREE, {}), "WID-SEC-W-2026-9"))
    advisory = next(r for r in results if isinstance(r, Advisory))
    assert advisory.product_specs == ()
    assert not [r for r in results if isinstance(r, Rejection)]


def test_csaf_document_without_a_product_tree_names_each_id_as_unresolved():
    document = _csaf_document(None, {"known_affected": ["T049210"]})
    results = list(CsafFeedSource()._advisories(document, "WID-SEC-W-2026-9"))
    advisory = next(r for r in results if isinstance(r, Advisory))
    assert advisory.product_specs == ()
    assert Rejection("WID-SEC-W-2026-9", "1 affected products of CVE-2026-9 have no product entry") in results
