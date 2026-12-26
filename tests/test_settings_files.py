"""Settings files are validated first and written atomically."""

import json
import os
import stat

import pytest

from mosa import file_io_services
from mosa.settings_files import (
    SETTINGS_FILE_NAMES,
    SETTINGS_FILES,
    SettingsValidationError,
    UnreadableSettingsError,
    validate_settings_document,
    write_settings_file,
)

VALID_RESCORE_RULES = {
    "metric_rules": {
        "3.1": {
            "undefined_values": ["X"],
            "base_metrics": ["AV"],
            "metric_order": ["AV", "MAV"],
            "relationships": [{"base": "AV", "modified": "MAV"}],
        }
    },
    "transitions": [],
}


@pytest.fixture
def settings_paths(tmp_path, monkeypatch):
    directory = tmp_path / "settings"
    directory.mkdir()
    paths = {
        "team_mapping": ("TEAM_MAPPING_PATH", directory / "team_mapping.json"),
        "team_groups": ("TEAM_GROUPS_PATH", directory / "team_groups.json"),
        "user_roles": ("USER_ROLES_PATH", directory / "user_roles.json"),
        "rescore_rules": ("RESCORE_RULES_PATH", directory / "rescore_rules.json"),
    }
    for variable, path in paths.values():
        monkeypatch.setenv(variable, str(path))
    return {"ticket_required_states": directory / "ticket_required_states.json", "assessment_emails": directory / "assessment_emails.json", "managed_feed_findings": directory / "managed_feed_findings.json", **{name: path for name, (_variable, path) in paths.items()}}


def test_registry_lists_every_settings_file_in_order(settings_paths):
    assert SETTINGS_FILE_NAMES == (
        "team_mapping",
        "team_groups",
        "user_roles",
        "rescore_rules",
        "assessment_emails",
        "ticket_required_states",
        "managed_feed_findings",
    )
    for item in SETTINGS_FILES:
        assert item.path() == str(settings_paths[item.name])


@pytest.mark.parametrize(
    "name, valid, invalid, message",
    [
        ("team_mapping", {"lib": "Core"}, ["lib"], "Team mapping must be a JSON object"),
        (
            "team_groups",
            {"Core": {"teams": ["Core"], "groups": []}},
            {"Core": {"teams": ["Unknown"], "groups": []}},
            "unknown configured team Unknown",
        ),
        ("user_roles", {"alice": "REVIEWER"}, {"alice": ["REVIEWER"]}, "must be a string"),
        ("user_roles", {"ci": {"automation": True}}, {"ci": {"automation": "yes"}}, "automation for 'ci' must be a boolean"),
        ("user_roles", {"ci": {"automation": False, "sysadmin": True}}, {"ci": {"automation": True, "sysadmin": True}},
         "cannot be a reviewer or sysadmin"),
        ("user_roles", {"ci": {"automation": True, "role": "ANALYST", "teams": []}},
         {"ci": {"automation": True, "role": "reviewer"}}, "cannot be a reviewer or sysadmin"),
        ("user_roles", {"ci": {"automation": True}}, {"ci": {"automation": True, "teams": ["Core"]}}, "has no teams"),
        ("rescore_rules", VALID_RESCORE_RULES, {"transitions": []}, "metric_rules"),
    ],
)
def test_each_validator(settings_paths, name, valid, invalid, message):
    context = {"team_mapping": {"core": "Core"}}
    assert validate_settings_document(name, valid, context) == []
    errors = validate_settings_document(name, invalid, context)
    assert any(message in error for error in errors), errors

    target = settings_paths[name]
    target.write_bytes(b'{"previous": "x"}')
    with pytest.raises(SettingsValidationError) as raised:
        write_settings_file(name, payload=invalid, context=context)
    assert message in str(raised.value)
    assert target.read_bytes() == b'{"previous": "x"}'

    assert write_settings_file(name, payload=valid, context=context) == str(target)
    assert target.read_bytes() == json.dumps(valid, indent=2).encode()


def test_content_is_kept_byte_for_byte(settings_paths):
    content = b'{\n    "alice":   "REVIEWER"\n}\n'
    write_settings_file("user_roles", content=content)
    assert settings_paths["user_roles"].read_bytes() == content


def test_invalid_json_is_rejected_before_any_write(settings_paths):
    target = settings_paths["team_mapping"]
    target.write_bytes(b"{}")
    with pytest.raises(SettingsValidationError, match="Invalid JSON"):
        write_settings_file("team_mapping", content=b"{nope")
    assert target.read_bytes() == b"{}"


def test_failed_write_leaves_old_file_and_no_temp_file(settings_paths, monkeypatch):
    target = settings_paths["user_roles"]
    target.write_bytes(b'{"alice": "REVIEWER"}')
    before = target.read_bytes()

    def broken_replace(*_args, **_kwargs):
        raise OSError("disk gone")

    monkeypatch.setattr(os, "replace", broken_replace)
    with pytest.raises(OSError, match="disk gone"):
        write_settings_file("user_roles", payload={"bob": "ANALYST"})
    assert target.read_bytes() == before
    assert sorted(path.name for path in target.parent.iterdir()) == ["user_roles.json"]


def test_atomic_write_keeps_mode_of_existing_file_and_sets_given_mode(tmp_path):
    target = tmp_path / "file.json"
    target.write_bytes(b"old")
    os.chmod(target, 0o640)
    file_io_services.atomic_write_bytes(str(target), b"new")
    assert target.read_bytes() == b"new"
    assert stat.S_IMODE(target.stat().st_mode) == 0o640

    file_io_services.atomic_write_bytes(str(target), b"newer", mode=0o600)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600

    fresh = tmp_path / "sub" / "fresh.json"
    file_io_services.atomic_write_bytes(str(fresh), b"x")
    assert stat.S_IMODE(fresh.stat().st_mode) == file_io_services.DEFAULT_FILE_MODE


def test_write_and_validate_json_bytes_validates_first(tmp_path):
    target = tmp_path / "file.json"
    with pytest.raises(ValueError):
        file_io_services.write_and_validate_json_bytes(str(target), b"{nope")
    assert not target.exists()
    file_io_services.write_and_validate_json_bytes(str(target), b'{"a": 1}')
    assert target.read_bytes() == b'{"a": 1}'


def test_write_json_format_is_unchanged(tmp_path):
    target = tmp_path / "file.json"
    file_io_services.write_json(str(target), {"b": 1, "a": "ü"})
    assert target.read_text() == json.dumps({"b": 1, "a": "ü"}, indent=2)


@pytest.mark.parametrize("stored", ['{"rita": "REVIEWER",}', "[]", "", "null"])
@pytest.mark.parametrize("name", ["team_mapping", "team_groups", "user_roles", "rescore_rules"])
def test_an_edit_does_not_replace_a_file_that_cannot_be_read(settings_paths, name, stored):
    path = settings_paths[name]
    path.write_text(stored)
    payload = VALID_RESCORE_RULES if name == "rescore_rules" else {}
    with pytest.raises(UnreadableSettingsError, match="cannot be read") as caught:
        write_settings_file(name, payload=payload)
    assert str(path) not in str(caught.value)
    assert path.read_text() == stored
    # A complete replacement repairs it.
    write_settings_file(name, payload=payload, replace_unreadable=True)
    assert json.loads(path.read_text()) == payload


def test_a_file_without_read_permission_is_not_replaced(settings_paths, monkeypatch):
    path = settings_paths["user_roles"]
    path.write_text('{"rita": "REVIEWER"}')
    real_open = open

    def refuse(file, *args, **kwargs):
        if str(file) == str(path):
            raise PermissionError(13, "Permission denied")
        return real_open(file, *args, **kwargs)

    with monkeypatch.context() as patched:
        patched.setattr("builtins.open", refuse)
        with pytest.raises(UnreadableSettingsError, match="Permission denied"):
            write_settings_file("user_roles", payload={})
    assert path.read_text() == '{"rita": "REVIEWER"}'


def test_a_single_switch_is_repaired_by_saving_it(settings_paths):
    path = settings_paths["managed_feed_findings"]
    path.write_text("{nope")
    write_settings_file("managed_feed_findings", payload={"enabled": True})
    assert json.loads(path.read_text()) == {"enabled": True}
