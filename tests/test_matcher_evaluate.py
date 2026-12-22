"""T1 matching (ADR 0009, phase 1c): ordering, verdicts and the rule that an
unreadable range never becomes "not affected"."""

import pytest

from mosa.matcher.advisory import Advisory, Affected, Event, Package, VersionRange
from mosa.matcher.evaluate import (
    Component,
    Verdict,
    component_from_purl,
    match_component,
    read_purl,
)
from mosa.matcher.versions import ORDERINGS, PLACEHOLDER_VERSIONS, is_placeholder


def _advisory(*affected: Affected) -> Advisory:
    return Advisory(source="test", advisory_id="TEST-1", affected=tuple(affected))


def _entry(ecosystem, name, *ranges, versions=()):
    return Affected(
        package=Package(ecosystem=ecosystem, name=name),
        purl=None,
        ranges=tuple(ranges),
        versions=tuple(versions),
    )


def _range(kind, *events):
    return VersionRange(kind=kind, events=tuple(Event(kind=k, version=v) for k, v in events))


def _component(ecosystem, name, version):
    return Component(ecosystem=ecosystem, name=name, version=version)


def test_fixed_version_ends_the_range_and_is_reported():
    advisory = _advisory(
        _entry("PyPI", "requests", _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "2.32.0")))
    )
    affected = match_component(advisory, _component("PyPI", "requests", "2.31.0"))
    assert affected.verdict is Verdict.AFFECTED
    assert affected.fixed_in == "2.32.0"
    fixed = match_component(advisory, _component("PyPI", "requests", "2.32.0"))
    assert fixed.verdict is Verdict.NOT_AFFECTED
    assert fixed.reason == "outside_ranges"


def test_versions_compare_numerically_not_as_text():
    # "1.10" is after "1.9"; a text comparison would put it before.
    advisory = _advisory(
        _entry("PyPI", "lib", _range("ECOSYSTEM", ("introduced", "1.0"), ("fixed", "1.9")))
    )
    assert match_component(advisory, _component("PyPI", "lib", "1.10")).verdict is Verdict.NOT_AFFECTED
    assert match_component(advisory, _component("PyPI", "lib", "1.8")).verdict is Verdict.AFFECTED


def test_last_affected_includes_its_own_version():
    advisory = _advisory(
        _entry("npm", "left-pad", _range("SEMVER", ("introduced", "0"), ("last_affected", "1.2.3")))
    )
    assert match_component(advisory, _component("npm", "left-pad", "1.2.3")).verdict is Verdict.AFFECTED
    assert match_component(advisory, _component("npm", "left-pad", "1.2.4")).verdict is Verdict.NOT_AFFECTED


def test_several_intervals_in_one_range():
    advisory = _advisory(
        _entry(
            "Go",
            "example.com/m",
            _range(
                "ECOSYSTEM",
                ("introduced", "1.0.0"),
                ("fixed", "1.0.5"),
                ("introduced", "2.0.0"),
                ("fixed", "2.1.0"),
            ),
        )
    )
    assert match_component(advisory, _component("Go", "example.com/m", "1.0.3")).verdict is Verdict.AFFECTED
    assert match_component(advisory, _component("Go", "example.com/m", "1.5.0")).verdict is Verdict.NOT_AFFECTED
    assert match_component(advisory, _component("Go", "example.com/m", "2.0.1")).verdict is Verdict.AFFECTED


def test_listed_versions_match_by_ordering():
    advisory = _advisory(_entry("Maven", "org.x:lib", versions=("1.0",)))
    assert match_component(advisory, _component("Maven", "org.x:lib", "1.0.0")).verdict is Verdict.AFFECTED


def test_package_must_match_and_no_entry_is_no_verdict():
    advisory = _advisory(
        _entry("PyPI", "requests", _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "2.0")))
    )
    # The advisory names no entry for this package: no verdict, not "not affected".
    assert match_component(advisory, _component("PyPI", "flask", "1.0")) is None


def test_package_names_follow_the_ecosystem_rules():
    advisory = _advisory(
        _entry("PyPI", "foo-bar", _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "2.0")))
    )
    component = component_from_purl("pkg:pypi/Foo_Bar@1.0")
    assert component is not None
    assert match_component(advisory, component).verdict is Verdict.AFFECTED


def test_git_range_only_is_unknown_not_not_affected():
    advisory = _advisory(
        _entry("PyPI", "lib", _range("GIT", ("introduced", "abc123"), ("fixed", "def456")))
    )
    result = match_component(advisory, _component("PyPI", "lib", "1.0"))
    assert result.verdict is Verdict.UNKNOWN
    assert result.reason == "git_range_only"


def test_git_range_beside_a_non_matching_version_range_stays_unknown():
    """ADR 0031: a commit range is still a range. Version ranges that do not cover the version do not
    clear it, so the verdict stays unknown with the commit evidence."""
    advisory = _advisory(
        _entry(
            "PyPI",
            "lib",
            _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "1.0")),
            _range("GIT", ("introduced", "abc123"), ("fixed", "def456")),
        )
    )
    result = match_component(advisory, _component("PyPI", "lib", "2.0"))
    assert result.verdict is Verdict.UNKNOWN
    assert result.reason == "git_range_only"


def test_unreadable_version_is_unknown():
    advisory = _advisory(
        _entry("PyPI", "lib", _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "2.0")))
    )
    result = match_component(advisory, _component("PyPI", "lib", "n/a"))
    assert result.verdict is Verdict.UNKNOWN
    assert result.reason == "version_not_comparable"


@pytest.mark.parametrize("version", ["*", "latest", "x", "v", "$(Version)"])
def test_a_nuget_version_the_ordering_refuses_is_unknown_not_an_error(version):
    """NuGet's ordering raises its own error type, or builds a version that fails when compared.
    Either way the component cannot be judged; the other findings of the version must not fail with it."""
    advisory = _advisory(
        _entry("NuGet", "newtonsoft.json", _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "13.0.1")))
    )
    result = match_component(advisory, _component("NuGet", "newtonsoft.json", version))
    assert result.verdict is Verdict.UNKNOWN
    assert result.reason == "version_not_comparable"

    unreadable_event = _advisory(
        _entry("NuGet", "newtonsoft.json", _range("ECOSYSTEM", ("introduced", "0"), ("fixed", version)))
    )
    assert match_component(unreadable_event, _component("NuGet", "newtonsoft.json", "12.0.0")).verdict is Verdict.UNKNOWN


def test_unreadable_event_is_unknown():
    advisory = _advisory(
        _entry("PyPI", "lib", _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "latest")))
    )
    result = match_component(advisory, _component("PyPI", "lib", "1.0"))
    assert result.verdict is Verdict.UNKNOWN
    assert result.reason == "invalid_event_version"


def test_entry_without_version_data_is_unknown():
    advisory = _advisory(_entry("PyPI", "lib"))
    result = match_component(advisory, _component("PyPI", "lib", "1.0"))
    assert result.verdict is Verdict.UNKNOWN
    assert result.reason == "no_version_data"


def test_ecosystem_without_an_ordering_is_unknown():
    advisory = _advisory(
        _entry("Debian:12", "openssl", _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "3.0")))
    )
    result = match_component(advisory, _component("Debian:12", "openssl", "1.0"))
    assert result.verdict is Verdict.UNKNOWN
    assert result.reason == "ecosystem_not_ordered"


def test_one_affected_entry_wins_over_an_unknown_one():
    advisory = _advisory(
        _entry("PyPI", "lib", _range("GIT", ("introduced", "abc"))),
        _entry("PyPI", "lib", _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "2.0"))),
    )
    assert match_component(advisory, _component("PyPI", "lib", "1.0")).verdict is Verdict.AFFECTED


def test_an_unknown_entry_keeps_an_otherwise_clean_answer_unknown():
    advisory = _advisory(
        _entry("PyPI", "lib", _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "1.0"))),
        _entry("PyPI", "lib", _range("GIT", ("introduced", "abc"))),
    )
    assert match_component(advisory, _component("PyPI", "lib", "2.0")).verdict is Verdict.UNKNOWN


@pytest.mark.parametrize(
    ("purl", "expected"),
    [
        ("pkg:pypi/requests@2.31.0", ("PyPI", "requests", "2.31.0")),
        ("pkg:npm/%40scope/pkg@1.0.0", ("npm", "@scope/pkg", "1.0.0")),
        ("pkg:maven/org.x/lib@1.2", ("Maven", "org.x:lib", "1.2")),
        ("pkg:golang/github.com/x/y@v1.2.3", ("Go", "github.com/x/y", "v1.2.3")),
        # The package URL specification lowercases Go module paths, so Go names compare in lower case.
        ("pkg:golang/github.com/Masterminds/goutils@v1.1.0", ("Go", "github.com/masterminds/goutils", "v1.1.0")),
        ("pkg:cargo/serde@1.0.0", ("crates.io", "serde", "1.0.0")),
    ],
)
def test_component_from_purl_builds_the_osv_name(purl, expected):
    component = component_from_purl(purl)
    assert component is not None
    assert (component.ecosystem, component.name, component.version) == expected


@pytest.mark.parametrize(
    "purl",
    [
        "pkg:deb/debian/openssl@3.0.0",  # distribution packages are T2, not T1
        "pkg:pypi/requests",  # no version
        "not a purl",
    ],
)
def test_component_from_purl_refuses_what_it_cannot_rank(purl):
    assert component_from_purl(purl) is None


def test_a_listed_version_reports_the_fix_its_range_names():
    """A listed version proves the match; the fixed version comes from the range that contains it."""
    advisory = _advisory(_entry(
        "PyPI", "django",
        _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "3.2.13")),
        versions=("3.2.0",),
    ))
    result = match_component(advisory, _component("PyPI", "django", "3.2.0"))
    assert result.verdict is Verdict.AFFECTED and result.reason == "listed_version"
    assert result.fixed_in == "3.2.13"


def test_a_listed_version_without_a_fixing_range_has_no_fixed_version():
    advisory = _advisory(_entry("PyPI", "lib", versions=("1.0",)))
    result = match_component(advisory, _component("PyPI", "lib", "1.0"))
    assert result.verdict is Verdict.AFFECTED and result.fixed_in is None


@pytest.mark.parametrize(
    ("purl", "reason"),
    [
        (None, "no_purl"),
        ("", "no_purl"),
        ("not a purl", "no_purl"),
        ("pkg:deb/debian/openssl@3.0.0", "unsupported_ecosystem"),
        ("pkg:pypi/requests", "no_version"),
    ],
)
def test_a_package_url_that_cannot_be_compared_has_a_reason(purl, reason):
    assert read_purl(purl) == (None, reason)


def test_a_comparable_package_url_has_no_reason():
    component, reason = read_purl("pkg:pypi/requests@2.31.0")
    assert component == Component("PyPI", "requests", "2.31.0") and reason is None


# -- strings that are no version (ADR 0009, decision 1) -------------------------

NOT_VERSIONS = [
    "", "0", "0.0.0", "v0.0.0", "n/a", "N/A", "unspecified", "unknown", "latest", "HEAD", "*", "master",
    "1.0-SNAPSHOT", "1.0-snapshot", "1.x", "1.*", "1.2.X",
    # Digits of another script: NuGet's ordering would read the first as 1.2.
    "\u0661.\u0662", "\u0660.\u0660",
]


@pytest.mark.parametrize("ecosystem", sorted(ORDERINGS))
@pytest.mark.parametrize("version", NOT_VERSIONS)
def test_a_string_that_is_no_version_is_unknown_in_every_ecosystem(ecosystem, version):
    """Maven's ordering accepts any text and would place it somewhere; the verdict must not depend on that."""
    advisory = _advisory(_entry(ecosystem, "lib", _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "2.0.0"))))
    result = match_component(advisory, _component(ecosystem, "lib", version))
    assert (result.verdict, result.reason) == (Verdict.UNKNOWN, "version_not_comparable")


def test_every_placeholder_word_is_no_version():
    assert all(is_placeholder(word) and is_placeholder(word.upper()) for word in PLACEHOLDER_VERSIONS)


@pytest.mark.parametrize("version", ["1.0", "0.0.1", "0.1.0", "10", "v0.0.0-20220722155237-a158d28d115b", "1.0.0-rc.1"])
def test_a_real_version_is_not_taken_for_a_placeholder(version):
    assert not is_placeholder(version)


def test_the_rule_is_for_component_versions_not_for_feed_events():
    """``introduced 0`` and ``0.0.0`` are meaningful in a range."""
    for introduced in ("0", "0.0.0"):
        advisory = _advisory(_entry("npm", "p", _range("SEMVER", ("introduced", introduced), ("fixed", "2.0.0"))))
        assert match_component(advisory, _component("npm", "p", "1.0.0")).verdict is Verdict.AFFECTED


# -- listed versions -------------------------------------------------------------

def test_a_version_listed_verbatim_is_affected_even_when_the_ordering_cannot_read_it():
    advisory = _advisory(_entry("PyPI", "pytz", versions=("2004d", "2005a")))
    result = match_component(advisory, _component("PyPI", "pytz", "2004d"))
    assert (result.verdict, result.reason, result.evidence) == (Verdict.AFFECTED, "listed_version", ("listed 2004d",))
    # A version of the same kind that is not listed cannot be judged.
    other = match_component(advisory, _component("PyPI", "pytz", "2003g"))
    assert (other.verdict, other.reason) == (Verdict.UNKNOWN, "version_not_comparable")


def test_a_verbatim_listing_wins_over_the_placeholder_rule():
    advisory = _advisory(_entry("npm", "p", versions=("0.0.0",)))
    assert match_component(advisory, _component("npm", "p", "0.0.0")).verdict is Verdict.AFFECTED


def test_a_version_that_is_not_listed_has_its_own_reason():
    advisory = _advisory(_entry("PyPI", "lib", versions=("1.0", "1.1")))
    result = match_component(advisory, _component("PyPI", "lib", "2.0"))
    assert (result.verdict, result.reason) == (Verdict.NOT_AFFECTED, "not_listed")


# -- range events, by the evaluation algorithm of the OSV schema ------------------

def _verdict(version, *events):
    advisory = _advisory(_entry("npm", "p", _range("SEMVER", *events)))
    return match_component(advisory, _component("npm", "p", version))


def test_an_end_without_an_open_start_changes_nothing():
    events = (("introduced", "0"), ("fixed", "1.0.0"), ("fixed", "2.0.0"))
    assert _verdict("0.5.0", *events).fixed_in == "1.0.0"
    assert _verdict("1.5.0", *events).verdict is Verdict.NOT_AFFECTED


def test_adjacent_intervals_do_not_reach_below_the_first_start():
    events = (("introduced", "1.0.0"), ("fixed", "2.0.0"), ("introduced", "2.0.0"), ("last_affected", "3.0.0"))
    assert _verdict("0.5.0", *events).verdict is Verdict.NOT_AFFECTED
    assert _verdict("1.5.0", *events).evidence == ("SEMVER 1.0.0 to 2.0.0",)
    assert _verdict("2.0.0", *events).evidence == ("SEMVER 2.0.0 to 3.0.0",)
    assert _verdict("3.0.0", *events).verdict is Verdict.AFFECTED
    assert _verdict("3.0.1", *events).verdict is Verdict.NOT_AFFECTED


def test_a_start_and_an_inclusive_end_at_one_version_are_that_version():
    events = (("introduced", "1.2.3"), ("last_affected", "1.2.3"))
    assert _verdict("1.2.3", *events).verdict is Verdict.AFFECTED
    assert _verdict("1.2.4", *events).verdict is Verdict.NOT_AFFECTED


def test_events_are_taken_in_version_order_whatever_order_the_feed_writes():
    events = (("fixed", "2.0.0"), ("introduced", "3.0.0"), ("introduced", "1.0.0"))
    assert _verdict("0.5.0", *events).verdict is Verdict.NOT_AFFECTED
    assert _verdict("1.5.0", *events).fixed_in == "2.0.0"
    assert _verdict("2.5.0", *events).verdict is Verdict.NOT_AFFECTED
    assert _verdict("3.5.0", *events).evidence == ("SEMVER 3.0.0 to open",)


@pytest.mark.parametrize("events", [(("fixed", "1.0.0"),), (("last_affected", "1.0.0"),), (("limit", "1.0.0"),)])
def test_a_range_without_an_introduced_event_is_unknown(events):
    result = _verdict("0.5.0", *events)
    assert (result.verdict, result.reason) == (Verdict.UNKNOWN, "no_introduced_event")


def test_limit_is_an_exclusive_upper_bound_of_every_interval():
    events = (("introduced", "1.0.0"), ("fixed", "2.0.0"), ("introduced", "3.0.0"), ("limit", "4.0.0"))
    assert _verdict("1.5.0", *events).evidence == ("SEMVER 1.0.0 to 2.0.0", "limit 4.0.0")
    assert _verdict("3.5.0", *events).verdict is Verdict.AFFECTED
    assert _verdict("4.0.0", *events).verdict is Verdict.NOT_AFFECTED
    assert _verdict("4.5.0", *events).verdict is Verdict.NOT_AFFECTED


def test_a_limit_of_a_star_is_no_limit():
    assert _verdict("9.0.0", ("introduced", "1.0.0"), ("limit", "*")).verdict is Verdict.AFFECTED


def test_an_unreadable_limit_is_unknown():
    result = _verdict("1.5.0", ("introduced", "1.0.0"), ("limit", "soon"))
    assert (result.verdict, result.reason) == (Verdict.UNKNOWN, "invalid_event_version")


def test_the_result_names_the_entry_that_gave_the_verdict():
    first = _entry("PyPI", "lib", _range("ECOSYSTEM", ("introduced", "0"), ("fixed", "1.0.5")))
    second = _entry("PyPI", "lib", _range("ECOSYSTEM", ("introduced", "2.0"), ("fixed", "2.5")))
    result = match_component(_advisory(first, second), _component("PyPI", "lib", "2.1"))
    assert result.verdict is Verdict.AFFECTED and result.entry is second
    assert match_component(_advisory(first, second), _component("PyPI", "lib", "1.9")).entry is first
