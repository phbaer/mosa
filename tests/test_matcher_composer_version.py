"""Composer versions order as Composer orders them (VersionParser::normalize, then version_compare)."""

import random

import pytest

from mosa.matcher.composer_version import ComposerVersion, InvalidComposerVersion

# Each row is strictly ascending.
ASCENDING = [
    # A fourth segment counts (Shopware).
    ["6.5.0.0", "6.5.8.2", "6.5.8.9", "6.5.8.12", "6.5.8.13", "6.5.8.14", "6.5.9"],
    # A patch level comes after its release (Magento).
    ["2.4.3", "2.4.3-p1", "2.4.3-p2", "2.4.4"],
    # Stability tags are compared without regard to case (Symfony).
    ["5.0.0-alpha1", "5.0.0-BETA2", "5.0.0-beta3", "5.0.0-RC1", "5.0.0", "5.0.1"],
    # The number of a tag is a number: beta2 is before beta10.
    ["1.0.0-beta", "1.0.0-beta1", "1.0.0-beta2", "1.0.0-beta10", "1.0.0-beta10.1"],
    # The whole stability order within one release.
    ["1.0.0-dev", "1.0.0-alpha", "1.0.0-beta", "1.0.0-RC", "1.0.0", "1.0.0-patch", "1.0.1-dev"],
    # A "-dev" build of a tagged pre-release comes just before it.
    ["1.0.0-beta1-dev", "1.0.0-beta1", "1.0.0-beta2-dev", "1.0.0-beta2"],
    # Segments are numbers, not text.
    ["1.9", "1.10", "1.10.1", "2"],
]

# Every version of a row is the same version.
EQUAL = [
    ["1.2", "1.2.0", "1.2.0.0", "v1.2", "V1.2.0", " 1.2.0 ", "1.2.0-stable", "1.2.0+build.5"],
    ["1.0.0-RC1", "1.0.0-rc1", "1.0.0rc1", "1.0.0-rc.1", "1.0.0.RC-1", "1.0.0_RC1"],
    ["1.0.0-alpha2", "1.0.0-a2", "1.0.0a2", "1.0.0-ALPHA2"],
    ["1.0.0-beta2", "1.0.0-b2", "1.0.0-beta.2"],
    ["1.0.0-p1", "1.0.0-pl1", "1.0.0-patch1", "1.0.0.p1"],
    ["1.0.0-dev", "1.0.0.dev", "1.0-dev"],
]

# Not versions Composer orders by number: branches, wildcards, dates, text.
INVALID = [
    "", "  ", "dev-master", "dev-feature/login", "1.x-dev", "1.0.x-dev", "master", "latest", "*",
    "1.0.0-foo", "1.2.3.4.5", "1.0-1", "1.0+", "20100102", "abc", "1.0 beta",
]


def _pairs(rows):
    return [(lower, higher) for row in rows for lower, higher in zip(row, row[1:])]


@pytest.mark.parametrize(("lower", "higher"), _pairs(ASCENDING))
def test_the_lower_version_is_before_the_higher(lower, higher):
    assert ComposerVersion(lower) < ComposerVersion(higher)
    assert ComposerVersion(higher) > ComposerVersion(lower)
    assert ComposerVersion(lower) != ComposerVersion(higher)
    assert not ComposerVersion(higher) <= ComposerVersion(lower)


@pytest.mark.parametrize(("first", "second"), _pairs(EQUAL))
def test_different_spellings_of_one_version_are_equal(first, second):
    assert ComposerVersion(first) == ComposerVersion(second)
    assert hash(ComposerVersion(first)) == hash(ComposerVersion(second))
    assert ComposerVersion(first) <= ComposerVersion(second) <= ComposerVersion(first)
    assert not ComposerVersion(first) < ComposerVersion(second)


@pytest.mark.parametrize("text", INVALID)
def test_what_is_not_a_numbered_version_is_refused(text):
    with pytest.raises(InvalidComposerVersion):
        ComposerVersion(text)


@pytest.mark.parametrize("row", ASCENDING)
def test_sorting_restores_the_order(row):
    shuffled = row[:]
    random.Random(7).shuffle(shuffled)
    assert [version.text for version in sorted(ComposerVersion(text) for text in shuffled)] == row


def test_a_version_compares_only_with_another_composer_version():
    assert ComposerVersion("1.0") != "1.0"
    with pytest.raises(TypeError):
        _ = ComposerVersion("1.0") < "2.0"


@pytest.mark.parametrize("text", ["1.0a" + "1" * 60 + "x", "1.0-beta" + ".1" * 60 + "~"])
def test_a_long_number_is_refused_at_once(text):
    """Each further digit doubled the time: 60 digits never came to an end."""
    with pytest.raises(InvalidComposerVersion):
        ComposerVersion(text)
