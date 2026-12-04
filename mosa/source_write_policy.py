"""Outbound write policy for finding sources and assessment sinks."""

import os

EXPORT_MODE_AUTO = "auto"
EXPORT_MODE_MANUAL = "manual"
EXPORT_MODE_DISABLED = "disabled"
SOURCE_READ_ONLY_REASON = "Export is disabled. The source is read-only."


def get_export_mode() -> str:
    """Read the deployment-wide export policy, defaulting to automatic export."""
    mode = os.getenv("MOSA_EXPORT_MODE", EXPORT_MODE_AUTO).strip().lower()
    if mode in {EXPORT_MODE_MANUAL, EXPORT_MODE_DISABLED}:
        return mode
    return EXPORT_MODE_AUTO


class SourceWritesDisabled(RuntimeError):
    def __init__(self) -> None:
        super().__init__(SOURCE_READ_ONLY_REASON)


def require_source_writes() -> None:
    if get_export_mode() == EXPORT_MODE_DISABLED:
        raise SourceWritesDisabled()
