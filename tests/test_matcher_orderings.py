"""The version order of every ecosystem the matcher compares, pinned.

ADR 0009 asks that the orderings are pinned and tested: a wrong order turns a
vulnerable version into "not affected" without any error. Each case states
what the ecosystem's own tool says (PEP 440, semver.org, Go modules, Maven's
ComparableVersion, NuGet.Versioning, Composer); a row that reads a spelling
more leniently than the tool says so. The cases run against ``ORDERINGS``, so
they cover univers and the corrections in ``mosa/matcher/versions.py`` alike.

No case is known to be ordered wrongly today. When one is found and cannot be
corrected at once, add it with ``pytest.param(..., marks=pytest.mark.xfail(reason=...))``
so that it stays visible.
"""

import pytest

from mosa.matcher.versions import MAX_VERSION_LENGTH, ORDERINGS, comparable

# Per ecosystem: rows of versions, each row strictly ascending.
ASCENDING = {
    "PyPI": [
        ["1.0.dev1", "1.0a1", "1.0b1", "1.0rc1", "1.0", "1.0+local", "1.0.post1", "1.1"],
        ["1.9", "1.10"],
        # An epoch outranks every version without one.
        ["2.0", "1!0.5"],
    ],
    "npm": [
        # The example of semver.org, item 11.
        ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
         "1.0.0-rc.1", "1.0.0", "1.0.1"],
        ["1.9.0", "1.10.0"],
        # Build metadata does not move a version.
        ["1.2.3+build.9", "1.2.4+build.1"],
    ],
    "crates.io": [
        ["0.1.0-alpha", "0.1.0", "0.1.1", "0.10.0"],
    ],
    "Go": [
        ["v1.2.3", "v1.2.4", "v1.10.0"],
        # A pseudo-version sorts by its time stamp, before the next tagged version.
        ["v0.0.0-20210101000000-abcdef123456", "v0.0.0-20220101000000-abcdef123456", "v0.1.0"],
        ["v1.2.3", "v1.2.4-0.20220722155237-a158d28d115b", "v1.2.4"],
        ["v1.2.3-pre", "v1.2.3-pre.0.20220722155237-a158d28d115b", "v1.2.3"],
        ["v1.21.0-rc.1", "v1.21.0"],
        ["v20.10.7+incompatible", "v20.10.9", "v20.10.10+incompatible"],
    ],
    "Maven": [
        ["1.0-alpha-1", "1.0-beta-1", "1.0-milestone-1", "1.0-rc-1", "1.0-SNAPSHOT", "1.0", "1.0-sp1", "1.0.1"],
        ["1.0-M1", "1.0-RC1", "1.0"],
        ["1.9", "1.10"],
        ["2.9.10", "2.9.10.8", "2.9.11"],
        ["5.2.0.RELEASE", "5.2.1.RELEASE", "5.3.0"],
        ["31.1-android", "31.1-jre", "32.0.0-android"],
    ],
    "NuGet": [
        ["1.0.0-alpha", "1.0.0-alpha.9", "1.0.0-alpha.10", "1.0.0-beta", "1.0.0-rc.1", "1.0.0", "1.0.0.1",
         "1.0.0.2", "1.0.1"],
        ["1.9.0", "1.10.0"],
    ],
    "Packagist": [
        ["6.5.0.0", "6.5.8.9", "6.5.8.13"],
        ["2.4.3", "2.4.3-p2"],
        ["5.0.0-beta3", "5.0.0-RC1", "5.0.1"],
        ["1.0.0-beta2", "1.0.0-beta10", "1.0.0"],
    ],
}

# Per ecosystem: rows of versions that are one version.
EQUAL = {
    "PyPI": [
        ["1.0", "1.0.0", "v1.0"],
        ["1.0rc1", "1.0RC1", "1.0-rc1", "1.0.0c1"],
        ["1.0.post1", "1.0-1"],
    ],
    "npm": [
        ["1.2.3", "v1.2.3", "1.2.3+build.5", "1.2.3+other"],
        ["1.0.0-rc.1", "1.0.0-rc.1+build"],
        # Not semver, read as the version it abbreviates.
        ["1.2", "1.2.0"],
    ],
    "crates.io": [
        ["1.0.0", "1.0.0+meta"],
    ],
    "Go": [
        ["v1.2.3", "1.2.3"],
        ["v2.0.0+incompatible", "v2.0.0", "2.0.0"],
    ],
    "Maven": [
        ["1", "1.0", "1.0.0"],
        ["1.0", "1.0.GA", "1.0.Final", "1.0.RELEASE", "1.0-ga", "1.0-final", "1.0-release"],
        ["5.2.0.RELEASE", "5.2.0"],
        ["1.0-alpha1", "1.0-a1", "1.0-alpha-1"],
        ["1.0-rc1", "1.0-cr1", "1.0-RC1"],
        ["1.0-milestone1", "1.0-m1"],
        # A tag-style spelling. Maven itself reads the "v" as a qualifier; the matcher reads the number.
        ["v1.0", "1.0"],
    ],
    "NuGet": [
        ["1", "1.0", "1.0.0", "1.0.0.0"],
        ["1.0.0-beta", "1.0.0-BETA", "1.0.0-beta+meta"],
        ["1.0.0", "1.0.0+meta"],
        # A tag-style spelling, which NuGet itself refuses; the matcher reads the number.
        ["v1.0.0", "1.0.0"],
    ],
    "Packagist": [
        ["1.2", "1.2.0", "v1.2.0.0"],
        ["1.0.0-RC1", "1.0.0-rc1"],
    ],
}

# Per ecosystem: strings its ordering must refuse, so the verdict is unknown.
UNREADABLE = {
    "PyPI": ["", "latest", "2004d", "1.0-SNAPSHOT"],
    "npm": ["", "latest", "=1.2.3", "1.2.3.4"],
    "crates.io": ["", "1.2.3.4"],
    "Go": ["", "latest", "go1.21.0"],
    "NuGet": ["", "*", "latest", "1.0.0.0.0"],
    "Packagist": ["", "dev-master", "1.x-dev"],
}

def _pairs(table):
    return [
        pytest.param(ecosystem, first, second, id=f"{ecosystem}:{first}:{second}")
        for ecosystem, rows in table.items()
        for row in rows
        for first, second in zip(row, row[1:])
    ]


def _read(ecosystem, text):
    version = comparable(ORDERINGS[ecosystem], text)
    assert version is not None, f"{ecosystem} cannot read {text!r}"
    return version


@pytest.mark.parametrize(("ecosystem", "lower", "higher"), _pairs(ASCENDING))
def test_the_lower_version_is_before_the_higher(ecosystem, lower, higher):
    low, high = _read(ecosystem, lower), _read(ecosystem, higher)
    assert low < high
    assert low <= high
    assert not high < low
    assert not high <= low
    assert low != high


@pytest.mark.parametrize(("ecosystem", "first", "second"), _pairs(EQUAL))
def test_spellings_of_one_version_are_equal(ecosystem, first, second):
    one, other = _read(ecosystem, first), _read(ecosystem, second)
    assert one == other
    assert one <= other
    assert other <= one
    assert not one < other
    assert not other < one


@pytest.mark.parametrize(
    ("ecosystem", "text"),
    [(ecosystem, text) for ecosystem, texts in UNREADABLE.items() for text in texts],
)
def test_a_string_the_ecosystem_does_not_order_is_refused(ecosystem, text):
    assert comparable(ORDERINGS[ecosystem], text) is None


def test_every_ecosystem_has_pinned_orderings():
    assert set(ASCENDING) == set(EQUAL) == set(ORDERINGS)


def test_a_version_longer_than_any_release_is_not_compared():
    for ordering in ORDERINGS.values():
        assert comparable(ordering, "1." + "0" * MAX_VERSION_LENGTH) is None
