"""Instance-local system settings: timer overrides and the database maintenance policy.

Kept in ``system_settings.json`` next to the local databases, not in the
settings documents that backups carry. A restore therefore keeps the
settings on this instance; the defaults apply where none are saved.
"""

import json
import logging
import os
import threading
from copy import deepcopy
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)
_lock = threading.RLock()

DEFAULT_VACUUM_POLICY: dict[str, Any] = {
    "enabled": True,
    "interval_hours": 168,
    "min_free_ratio": 0.2,
    "max_size_mb": 1024,
}
VACUUM_LIMITS = {
    "interval_hours": (1, 8760),
    "min_free_ratio": (0.0, 0.95),
    "max_size_mb": (1, 1_000_000),
}


class SystemSettingsError(ValueError):
    """A submitted value is outside what the server accepts."""


def settings_path() -> Path:
    configured = os.getenv("MOSA_SYSTEM_SETTINGS_PATH", "").strip()
    if configured:
        return Path(configured)
    return (
        Path(os.getenv("MOSA_DT_CACHE_PATH", "data/dt_cache")) / "system_settings.json"
    )


def _read() -> dict[str, Any]:
    try:
        parsed = json.loads(settings_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except OSError, ValueError:
        logger.warning("System settings file is unreadable; defaults apply")
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _write(document: dict[str, Any]) -> None:
    path = settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, path)


def timer_overrides() -> dict[str, int]:
    with _lock:
        raw = _read().get("timers", {})
    return {
        name: int(value)
        for name, value in raw.items()
        if isinstance(value, int) and not isinstance(value, bool)
    }


def set_timer_override(name: str, seconds: int | None) -> None:
    with _lock:
        document = _read()
        timers = dict(document.get("timers", {}))
        if seconds is None:
            timers.pop(name, None)
        else:
            timers[name] = int(seconds)
        document["timers"] = timers
        _write(document)


def vacuum_policy() -> dict[str, Any]:
    with _lock:
        saved = _read().get("vacuum", {})
    policy = deepcopy(DEFAULT_VACUUM_POLICY)
    if isinstance(saved, dict):
        policy.update(
            {key: saved[key] for key in DEFAULT_VACUUM_POLICY if key in saved}
        )
    return policy


def validate_vacuum_policy(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != set(DEFAULT_VACUUM_POLICY):
        raise SystemSettingsError(
            "Maintenance settings need enabled, interval_hours, min_free_ratio and max_size_mb"
        )
    if not isinstance(value["enabled"], bool):
        raise SystemSettingsError("enabled must be true or false")
    checked: dict[str, Any] = {"enabled": value["enabled"]}
    for key, (low, high) in VACUUM_LIMITS.items():
        number = value[key]
        if isinstance(number, bool) or not isinstance(number, (int, float)):
            raise SystemSettingsError(f"{key} must be a number")
        if not low <= number <= high:
            raise SystemSettingsError(f"{key} must be between {low} and {high}")
        checked[key] = float(number) if key == "min_free_ratio" else int(number)
    return checked


def save_vacuum_policy(value: dict[str, Any]) -> dict[str, Any]:
    checked = validate_vacuum_policy(value)
    with _lock:
        document = _read()
        document["vacuum"] = checked
        _write(document)
    return checked
