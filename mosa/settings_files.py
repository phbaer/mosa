"""The settings files mosa reads, with the rules a new version must meet.

Every write of a settings file goes through ``write_settings_file``: the
document is validated first and then written atomically, so a rejected or
interrupted write leaves the previous file as it was. A file that cannot be
read is not replaced by an edit: the edit started from nothing and would drop
what the file still holds. Only a complete upload replaces it. The instance dump
(``mosa.backup``) uses the same registry to find the files.
"""

import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from . import assessment_emails, logic, managed_feed_findings
from .behaviour_settings import ticket_required_states
from .file_io_services import atomic_write_bytes, json_document_bytes
from .rescore_rule_services import validate_rescore_rule_config
from .team_config import is_team_format, team_config_errors
from .team_group_services import validate_team_group_config
from .team_mapping import team_mapping_key_errors

Validator = Callable[[Any, Mapping[str, Any]], list[str]]


class SettingsValidationError(ValueError):
    """A settings document violates the rules of its file."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


class UnreadableSettingsError(ValueError):
    """The stored settings file cannot be read, so an edit must not replace it."""


@dataclass(frozen=True)
class SettingsFile:
    name: str
    path_provider: Callable[[], str]
    validate: Validator
    # What the file is called in an error message.
    label: str = ""
    # Whether an edit may replace the file when it cannot be read. True for a
    # file that holds one switch: a save writes all of it.
    edit_replaces_unreadable: bool = False

    def path(self) -> str:
        return self.path_provider()


def _object(message: str) -> Validator:
    def validate(parsed: Any, _context: Mapping[str, Any]) -> list[str]:
        return [] if isinstance(parsed, dict) else [message]

    return validate


def validate_user_roles_config(config: Any) -> list[str]:
    if not isinstance(config, dict):
        return ["User roles must be a JSON object"]
    errors = []
    for key, entry in config.items():
        if not isinstance(key, str) or not key or key.strip() != key:
            errors.append("Enter a non-empty user identifier without surrounding whitespace")
        if isinstance(entry, str):
            entry = {"role": entry}
        if not isinstance(entry, dict):
            errors.append(f"Role of {key!r} must be a string or a user profile")
            continue
        if entry.keys() - {"role", "sysadmin", "teams", "automation"}:
            errors.append(f"Unknown user profile field for {key!r}")
        if not isinstance(entry.get("automation", False), bool):
            errors.append(f"automation for {key!r} must be a boolean")
        elif entry.get("automation") and (
            str(entry.get("role", "ANALYST")).upper() == "REVIEWER" or entry.get("sysadmin") or entry.get("teams")
        ):
            # An automation user only uploads SBOMs with a token (ADR 0025).
            errors.append(f"Automation user {key!r} cannot be a reviewer or sysadmin and has no teams")
        if str(entry.get("role", "ANALYST")).upper() not in ("ANALYST", "REVIEWER"):
            errors.append(f"Invalid assessment role for {key!r}")
        if not isinstance(entry.get("sysadmin", False), bool):
            errors.append(f"sysadmin for {key!r} must be a boolean")
        teams = entry.get("teams", [])
        if not isinstance(teams, list) or not all(
            isinstance(team, str) and team and team.strip() == team for team in teams
        ):
            errors.append(f"teams for {key!r} must be a list of team names")
    return errors


def _team_mapping(parsed: Any, _context: Mapping[str, Any]) -> list[str]:
    """Organised by team (``mosa.team_config.team_config_errors``), or the
    older selector format whose keys must be valid selectors: unknown or
    contradicting modifiers are rejected, not read as names."""
    if not isinstance(parsed, dict):
        return ["Team mapping must be a JSON object"]
    if is_team_format(parsed):
        return team_config_errors(parsed)
    return team_mapping_key_errors(parsed)


def _team_groups(parsed: Any, context: Mapping[str, Any]) -> list[str]:
    return validate_team_group_config(parsed, context.get("team_mapping") or {})


def _user_roles(parsed: Any, _context: Mapping[str, Any]) -> list[str]:
    return validate_user_roles_config(parsed)


def _rescore_rules(parsed: Any, _context: Mapping[str, Any]) -> list[str]:
    return validate_rescore_rule_config(parsed)


# Ordered; the dump lists the files in this order. Path providers look the
# function up on each call so that tests and configuration changes apply.
SETTINGS_FILES: tuple[SettingsFile, ...] = (
    SettingsFile(
        "team_mapping",
        lambda: logic.get_team_mapping_path(),
        _team_mapping,
        "team mapping",
    ),
    SettingsFile(
        "team_groups",
        lambda: logic.get_team_groups_path(),
        _team_groups,
        "team groups file",
    ),
    SettingsFile(
        "user_roles",
        lambda: logic.get_user_roles_path(),
        _user_roles,
        "user directory",
    ),
    SettingsFile(
        "rescore_rules",
        lambda: logic.get_rescore_rules_path(),
        _rescore_rules,
        "rescore rules file",
    ),
    SettingsFile("assessment_emails", assessment_emails.settings_path, assessment_emails.settings_errors,
                 edit_replaces_unreadable=True),
    SettingsFile(ticket_required_states.name, ticket_required_states.settings_path, ticket_required_states.settings_errors,
                 edit_replaces_unreadable=True),
    SettingsFile("managed_feed_findings", managed_feed_findings.settings_path, managed_feed_findings.settings_errors,
                 edit_replaces_unreadable=True),
)

SETTINGS_FILE_NAMES = tuple(item.name for item in SETTINGS_FILES)


def get_settings_file(name: str) -> SettingsFile:
    for item in SETTINGS_FILES:
        if item.name == name:
            return item
    raise KeyError(f"Unknown settings file: {name}")


def validate_settings_document(
    name: str,
    parsed: Any,
    context: Mapping[str, Any] | None = None,
) -> list[str]:
    return get_settings_file(name).validate(parsed, context or {})


def require_readable(name: str, path: str | None = None) -> None:
    """Raise ``UnreadableSettingsError`` when the stored file exists but does
    not hold a JSON object. The readers treat such a file as empty, which must
    neither be shown to an editor nor saved. The message names no path."""
    settings_file = get_settings_file(name)
    target = path or settings_file.path()
    if not os.path.lexists(target):
        return
    try:
        with open(target, encoding="utf-8") as handle:
            document = json.load(handle)
        problem = "" if isinstance(document, dict) else "it is not a JSON object"
    except json.JSONDecodeError as exc:
        problem = f"{exc.msg}, line {exc.lineno}, column {exc.colno}"
    except (OSError, ValueError) as exc:
        problem = getattr(exc, "strerror", None) or type(exc).__name__
    if problem:
        raise UnreadableSettingsError(
            f"The {settings_file.label or name} on the server cannot be read ({problem}). "
            "It was not changed. Fix or replace the file, then reload."
        )


_UNSET: Any = object()


def write_settings_file(
    name: str,
    *,
    payload: Any = _UNSET,
    content: bytes | None = None,
    path: str | None = None,
    context: Mapping[str, Any] | None = None,
    replace_unreadable: bool = False,
) -> str:
    """Validate a settings document, then write it atomically.

    ``content`` is an uploaded file, kept byte for byte; ``payload`` is a
    parsed document, written as JSON with an indent of 2. ``path`` overrides
    the configured location. Raises ``SettingsValidationError`` before
    anything is written, and ``UnreadableSettingsError`` when the stored file
    cannot be read, unless ``replace_unreadable`` says that the document is a
    complete replacement and not an edit. Returns the path written.
    """
    settings_file = get_settings_file(name)
    if content is not None:
        try:
            parsed = json.loads(content)
        except (TypeError, ValueError):
            raise SettingsValidationError(["Invalid JSON"]) from None
        data = bytes(content)
    elif payload is not _UNSET:
        parsed = payload
        data = json_document_bytes(payload)
    else:
        raise ValueError("write_settings_file needs a payload or content")
    errors = settings_file.validate(parsed, context or {})
    if errors:
        raise SettingsValidationError(errors)
    target = path or settings_file.path()
    if not replace_unreadable and not settings_file.edit_replaces_unreadable:
        require_readable(name, target)
    atomic_write_bytes(target, data)
    return target
