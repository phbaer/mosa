"""CPE 2.2 URIs (CSAF) converted to CPE 2.3 formatted strings (ADR 0029)."""

import pytest

from mosa.matcher.cpe_names import as_cpe_23, cpe_23_from_22


@pytest.mark.parametrize(("uri", "formatted"), [
    # The shape CSAF gives: three components, the rest ANY.
    ("cpe:/o:amazon:linux_2:-", "cpe:2.3:o:amazon:linux_2:-:*:*:*:*:*:*:*"),
    # A full 2.2 URI: seven components, then four ANY.
    ("cpe:/a:vendor:product:1.0:up1:edition:en", "cpe:2.3:a:vendor:product:1.0:up1:edition:en:*:*:*:*"),
    # An empty component is ANY.
    ("cpe:/a:vendor::1.0", "cpe:2.3:a:vendor:*:1.0:*:*:*:*:*:*:*"),
    # Percent-encoded characters are decoded and then escaped for 2.3.
    ("cpe:/a:foo%3Abar:baz:1.0%2Bbeta", "cpe:2.3:a:foo\\:bar:baz:1.0\\+beta:*:*:*:*:*:*:*"),
])
def test_a_2_2_uri_becomes_the_same_names_in_a_2_3_string(uri, formatted):
    assert cpe_23_from_22(uri) == formatted


@pytest.mark.parametrize("value", [
    "cpe:/x:vendor:product",        # not a part the CPE 2.2 binding names
    "cpe:/o:a:b:c:d:e:f:g",         # more components than a 2.2 URI has
    "cpe:2.2:o:a:b",                # the wrong prefix
    "https://example.test/cpe",
    "",
    None,
])
def test_anything_else_is_not_a_cpe_name(value):
    assert cpe_23_from_22(value) is None


def test_as_cpe_23_keeps_a_2_3_name_and_converts_a_2_2_uri():
    name = "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"
    assert as_cpe_23(name) == name
    assert as_cpe_23(" cpe:/a:vendor:product ") == "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"
    assert as_cpe_23(42) is None
