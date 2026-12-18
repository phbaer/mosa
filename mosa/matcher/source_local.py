"""Test advisories read from a directory, for test stacks only.

A test stack has no feed that names its made-up packages, so the matcher would
find nothing in them. ``MOSA_ADVISORY_TEST_DATA`` names a directory of OSV
records (one JSON file each); they are read with the OSV reader like the
records of the OSV feed and stored under ``test:local``. The repository ships
such records in ``test_setup/advisories``.

This is not a feed: nothing is fetched, and nothing checks where the records
come from. A packaged image refuses to start with the variable set.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path

from .. import production_security
from .advisory import Advisory, Rejection, SourceDescription
from .feeds import MAX_RECORD_BYTES
from .osv import OsvRecordError, parse_osv

TEST_DATA_VARIABLE = "MOSA_ADVISORY_TEST_DATA"
SOURCE_NAME = "test:local"
# More files than this in the directory are not test data.
MAX_RECORDS = 1000


def local_advisories_from_env() -> str | None:
    """MOSA_ADVISORY_TEST_DATA: the directory of test advisories, or None.
    Raises in a packaged image: test advisories would be shown as findings."""
    directory = os.getenv(TEST_DATA_VARIABLE, "").strip()
    if not directory:
        return None
    if production_security.PACKAGED:
        raise ValueError(f"{TEST_DATA_VARIABLE} is forbidden in packaged images")
    return directory


class LocalOsvSource:
    """The OSV records of one directory. Every sync reads all of them."""

    description = SourceDescription(
        name=SOURCE_NAME,
        licence="Test data, not for export",
        attribution=f"Local test advisories ({TEST_DATA_VARIABLE})",
        role="matching",
    )

    def __init__(self, directory: str) -> None:
        self.directory = Path(directory)

    def sync(self, cursor: str | None) -> tuple[str | None, Iterator[Advisory | Rejection]]:
        """Raises when the directory cannot be listed, so the feed status
        shows the failure and not an empty, successful sync."""
        files = sorted(path for path in self.directory.iterdir() if path.suffix == ".json")
        if len(files) > MAX_RECORDS:
            raise ValueError(f"more than {MAX_RECORDS} files in the test advisory directory")
        return None, self._records(files)

    def _records(self, files: list[Path]) -> Iterator[Advisory | Rejection]:
        for path in files:
            if not path.is_file():
                yield Rejection(path.name, "not a file")
                continue
            if path.stat().st_size > MAX_RECORD_BYTES:
                yield Rejection(path.name, "record above the size limit")
                continue
            try:
                record = json.loads(path.read_bytes())
            except (json.JSONDecodeError, UnicodeDecodeError):
                yield Rejection(path.name, "not JSON")
                continue
            try:
                yield parse_osv(record, source=SOURCE_NAME)
            except OsvRecordError as exc:
                yield Rejection(path.name, str(exc))
