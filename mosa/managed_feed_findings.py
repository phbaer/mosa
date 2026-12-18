"""Whether the vulnerability feeds add findings to managed projects (ADR 0023, decision 15).

Off by default. When an administrator turns it on, a Dependency-Track project
also shows the findings only the feeds give, marked with the source that gives
them. Direct projects always have the feeds and never read this setting.

The setting is a sysadmin setting file (``data/managed_feed_findings.json``)
that overrides the deployment default ``MOSA_MANAGED_FEED_FINDINGS``.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from .access_token_services import ENABLED_VALUES

ENV = "MOSA_MANAGED_FEED_FINDINGS"
KEY = "enabled"


def settings_path() -> str:
    return str(Path(os.getenv("USER_ROLES_PATH") or "data/user_roles.json").with_name("managed_feed_findings.json"))


def settings_errors(value, _context=None):
    if not isinstance(value, dict) or set(value) != {KEY} or type(value[KEY]) is not bool:
        return ["Expected a boolean enabled setting"]
    return []


def settings() -> dict[str, bool]:
    default = os.getenv(ENV, "").strip().lower() in ENABLED_VALUES
    try:
        value = json.loads(Path(settings_path()).read_bytes())
        if settings_errors(value):
            raise ValueError("Invalid managed feed findings settings")
    except FileNotFoundError:
        return {KEY: default}
    except (OSError, ValueError):
        # Unreadable settings must not switch extra findings on.
        logging.getLogger(__name__).exception("Cannot read managed feed findings settings; feed findings are off")
        return {KEY: False}
    return {KEY: value[KEY]}


def enabled() -> bool:
    """Whether managed projects show the findings only the feeds give."""
    return settings()[KEY]
