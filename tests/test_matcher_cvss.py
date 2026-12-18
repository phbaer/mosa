"""CVSS vectors and scores: the one reader the matcher, the CycloneDX export and the
original-severity rule share."""

import pytest

from mosa.matcher.cvss import band, base_score, severity_of, valid_score, version_of

V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V2 = "AV:N/AC:L/Au:N/C:P/I:P/A:P"


@pytest.mark.parametrize(
    ("vector", "version", "score"),
    [
        (V4, "4.0", 9.3),
        (V31, "3.1", 9.8),
        (f" {V31} ", "3.1", 9.8),
        (V30, "3.0", 9.8),
        (V2, "2.0", 7.5),
        # CVSS v2 as some sources write it: in brackets, or with a version prefix.
        (f"({V2})", "2.0", 7.5),
        (f"CVSS:2.0/{V2}", "2.0", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "3.1", 0.0),
    ],
)
def test_a_vector_gives_its_version_and_base_score(vector, version, score):
    assert version_of(vector) == version
    assert base_score(vector) == score


@pytest.mark.parametrize("vector", ["", "HIGH", "AV:X/AC:L", "cvss:3.1/AV:N", f"({V31})"])
def test_text_that_is_no_vector_has_no_version_and_no_score(vector):
    assert version_of(vector) is None
    assert base_score(vector) is None


@pytest.mark.parametrize("vector", ["CVSS:4.0/AV:N/garbage", "CVSS:3.1", "CVSS:3.1/AV:N", "AV:N"])
def test_a_broken_vector_has_a_version_by_its_prefix_but_no_score(vector):
    assert version_of(vector) is not None
    assert base_score(vector) is None


@pytest.mark.parametrize(
    ("score", "cvss_name", "severity"),
    [
        (0.0, "NONE", "INFO"), (0.1, "LOW", "LOW"), (3.9, "LOW", "LOW"), (4.0, "MEDIUM", "MEDIUM"),
        (6.9, "MEDIUM", "MEDIUM"), (7.0, "HIGH", "HIGH"), (8.9, "HIGH", "HIGH"), (9.0, "CRITICAL", "CRITICAL"),
        (10.0, "CRITICAL", "CRITICAL"),
    ],
)
def test_the_bands_and_the_name_mosa_gives_them(score, cvss_name, severity):
    assert band(score) == cvss_name
    assert severity_of(score) == severity
    assert severity_of(score, "3.1") == severity


@pytest.mark.parametrize(("score", "severity"), [(0.0, "LOW"), (3.9, "LOW"), (4.0, "MEDIUM"), (7.0, "HIGH"), (10.0, "HIGH")])
def test_cvss_v2_has_three_bands(score, severity):
    assert severity_of(score, "2.0") == severity


def test_no_score_has_no_band():
    assert band(None) is None and severity_of(None) is None and severity_of(None, "2.0") is None


@pytest.mark.parametrize(("value", "score"), [(0, 0.0), (9.8, 9.8), (10, 10.0), ("7.5", 7.5)])
def test_a_score_from_zero_to_ten_is_valid(value, score):
    assert valid_score(value) == score


@pytest.mark.parametrize("value", [None, True, False, -0.1, 10.1, float("nan"), float("inf"), "high", "", [9.8]])
def test_anything_else_is_no_score(value):
    assert valid_score(value) is None
