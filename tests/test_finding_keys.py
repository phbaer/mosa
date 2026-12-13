"""mosa's finding key: Dependency-Track's matrix, else the same composite."""

from mosa.finding_keys import (
    composite_finding_key,
    finding_key,
    instance_finding_key,
    stored_finding_key,
)


def test_the_key_of_a_source_finding():
    shaped = {"component": {"uuid": "c1"}, "vulnerability": {"uuid": "v1"}}
    assert finding_key("p1", {**shaped, "matrix": "p1:c1:v1"}) == "p1:c1:v1"
    # Without the matrix, the same composite.
    assert finding_key("p1", shaped) == "p1:c1:v1"
    # A source with its own finding UUIDs keeps them.
    assert finding_key("p1", {**shaped, "uuid": "f-1"}) == "f-1"
    assert finding_key("p1", {"component": {"uuid": "c1"}}) is None
    assert finding_key("p1", None) is None


def test_the_key_of_a_grouped_finding_fills_old_snapshots():
    old = {"finding_uuid": None, "project_uuid": "p1", "component_uuid": "c1", "vulnerability_uuid": "v1"}
    assert instance_finding_key(old) == "p1:c1:v1"
    assert instance_finding_key({**old, "finding_uuid": "p1:c1:v1"}) == "p1:c1:v1"
    assert instance_finding_key({"project_uuid": "p1"}) is None
    assert composite_finding_key("p1", "", "v1") is None


def test_keys_stored_by_older_versions_read_in_todays_form():
    assert stored_finding_key("finding:p1:c1:v1") == "p1:c1:v1"
    assert stored_finding_key("p1:c1:v1") == "p1:c1:v1"

