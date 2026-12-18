"""What each feed says about a vulnerability beyond its verdict: descriptions, CWEs, CPEs, products,
references and mitigations."""

from mosa.matcher.osv import parse_osv
from mosa.matcher.source_csaf import (
    _csaf_description,
    _csaf_mitigations,
    _csaf_weaknesses,
)
from mosa.matcher.source_euvd import _euvd_products, _euvd_references
from mosa.matcher.source_nvd import (
    _nvd_references,
    nvd_cpes,
    nvd_description,
    nvd_weaknesses,
)


def test_osv_gives_its_details_and_cwe_ids_and_references():
    advisory = parse_osv({
        "id": "GHSA-x", "summary": "short", "details": "the long text",
        "database_specific": {"cwe_ids": ["CWE-89", "CWE-89"]},
        "references": [{"type": "ADVISORY", "url": "https://example.org/a"}, {"type": "WEB"}],
        "affected": [],
    }, source="osv:PyPI")
    assert advisory.description == "the long text"
    assert advisory.weaknesses == ("CWE-89",)
    assert advisory.references == ("https://example.org/a",)


def test_nvd_gives_its_english_description_cwes_cpes_and_mitigation_references():
    descriptions = [{"lang": "es", "value": "hola"}, {"lang": "en", "value": " the text "}]
    assert nvd_description(descriptions) == "the text"
    weaknesses = [{"description": [{"lang": "en", "value": "CWE-89"}]},
                  {"description": [{"lang": "en", "value": "NVD-CWE-Other"}]}]
    assert nvd_weaknesses(weaknesses) == ("CWE-89",)
    configurations = [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:django:django:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "2.2", "versionEndExcluding": "2.2.28"},
        {"vulnerable": False, "criteria": "cpe:2.3:o:debian:debian_linux:9.0:*:*:*:*:*:*:*:*"},
    ]}]}]
    [cpe] = nvd_cpes(configurations)
    assert (cpe.criteria, cpe.start, cpe.start_inclusive, cpe.end, cpe.end_inclusive) == (
        "cpe:2.3:a:django:django:*:*:*:*:*:*:*:*", "2.2", True, "2.2.28", False)
    urls, mitigations = _nvd_references([
        {"url": "https://a.example/fix", "tags": ["Mitigation", "Vendor Advisory"]},
        {"url": "https://b.example/", "tags": ["Patch"]},
    ])
    assert urls == ("https://a.example/fix", "https://b.example/")
    assert [(m.kind, m.url) for m in mitigations] == [("mitigation", "https://a.example/fix")]


def test_nvd_keeps_cpe_matches_beyond_the_first_hundred():
    matches = [
        {"vulnerable": True, "criteria": f"cpe:2.3:a:vendor:product-{index}:*:*:*:*:*:*:*:*"}
        for index in range(101)
    ]

    cpes = nvd_cpes([{"nodes": [{"cpeMatch": matches}]}])

    assert len(cpes) == 101
    assert cpes[-1].criteria == matches[-1]["criteria"]


def test_only_http_links_are_kept():
    from mosa.matcher.advisory import safe_url

    assert safe_url(" https://a.example/x ") == "https://a.example/x"
    assert safe_url("HTTP://a.example") == "HTTP://a.example"
    assert safe_url("javascript:alert(1)") is None
    assert safe_url("data:text/html,x") is None
    assert safe_url(None) is None
    assert _euvd_references(["javascript:alert(1)", "https://ok.example"]) == ("https://ok.example",)


def test_euvd_gives_its_description_products_and_references():
    item = {
        "enisaIdVendor": [{"vendor": {"name": "Magicblack"}}],
        "enisaIdProduct": [{"product": {"name": "Maccms10", "vendor": {"name": "n/a"}}},
                           {"product": {"name": "Maccms10", "vendor": {"name": "n/a"}}}],
    }
    assert _euvd_products(item) == ("Magicblack", "Maccms10")
    assert _euvd_references("https://a.example\n\nhttps://a.example\n") == ("https://a.example",)


def test_wid_gives_its_description_cwe_and_remediations():
    vulnerability = {
        "notes": [{"category": "summary", "text": " the summary "}],
        "cwe": {"id": "CWE-79", "name": "XSS"},
        "remediations": [
            {"category": "workaround", "details": "disable the feature"},
            {"category": "vendor_fix", "details": "update", "url": "https://vendor.example/fix"},
        ],
    }
    assert _csaf_description(vulnerability) == "the summary"
    assert _csaf_weaknesses(vulnerability) == ("CWE-79",)
    assert [(m.kind, m.text, m.url) for m in _csaf_mitigations(vulnerability)] == [
        ("workaround", "disable the feature", None),
        ("vendor_fix", "update", "https://vendor.example/fix"),
    ]
