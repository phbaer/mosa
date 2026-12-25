"""The local stack's seed of the mock sign-in's users (test_setup/README.md)."""

import json

from test_setup import seed_user_roles


def test_a_fresh_directory_grants_analyst_and_reviewer_but_not_the_new_user(tmp_path):
    path = tmp_path / "data" / "user_roles.json"

    assert seed_user_roles.seed(str(path)) == ["analyst", "reviewer"]
    directory = json.loads(path.read_text())
    assert directory == {"analyst": "ANALYST", "reviewer": "REVIEWER"}
    assert "newcomer" not in directory


def test_existing_entries_and_other_users_are_kept(tmp_path):
    path = tmp_path / "user_roles.json"
    path.write_text(json.dumps({"analyst": {"role": "REVIEWER", "teams": ["TeamA"]}, "newcomer": "ANALYST"}))

    assert seed_user_roles.seed(str(path)) == ["reviewer"]
    assert json.loads(path.read_text()) == {
        "analyst": {"role": "REVIEWER", "teams": ["TeamA"]},
        "newcomer": "ANALYST",
        "reviewer": "REVIEWER",
    }
    before = path.read_bytes()
    assert seed_user_roles.seed(str(path)) == []
    assert path.read_bytes() == before


def test_a_directory_that_is_not_an_object_is_left_alone(tmp_path):
    path = tmp_path / "user_roles.json"
    path.write_text("[not json")

    assert seed_user_roles.seed(str(path)) is None
    assert path.read_text() == "[not json"


def test_the_example_team_mapping_never_replaces_one(tmp_path):
    path = tmp_path / "data" / "team_mapping.json"

    assert seed_user_roles.seed_team_mapping(str(path)) is True
    assert json.loads(path.read_text())["internal-lib-b"] == "InventoryTeam"
    path.write_text("{}")
    assert seed_user_roles.seed_team_mapping(str(path)) is False
    assert path.read_text() == "{}"
