"""The OSV bulk feed, one ecosystem per source (ADR 0009, phase 1b).

OSV publishes ``<ecosystem>/all.zip``: one JSON record per file. Each record is
read with the OSV reader; a record that does not match the expected shape is
reported as a rejection, never stored.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from collections.abc import Iterator

from .advisory import Advisory, Rejection, SourceDescription
from .feeds import MAX_RECORD_BYTES, DeltaUnavailable, FeedSource
from .osv import OsvRecordError, parse_osv

OSV_HOST = "osv-vulnerabilities.storage.googleapis.com"
# A delta with more changed records than this is read in bulk instead.
MAX_DELTA_RECORDS = 5000
ID_PATTERN = re.compile(r"[A-Za-z0-9._:+-]{1,200}")


def read_modified_index(body: bytes) -> list[tuple[str, str]]:
    """``modified_id.csv``: (modified time, record id), newest first as published."""
    rows = []
    for line in body.decode("utf-8", errors="strict").splitlines():
        stamp, _, advisory_id = line.partition(",")
        if stamp.strip() and advisory_id.strip():
            rows.append((stamp.strip(), advisory_id.strip()))
    return rows


class OsvBulkSource(FeedSource):
    hosts = frozenset({OSV_HOST})

    def __init__(self, ecosystem: str, fetch=None) -> None:
        super().__init__(fetch)
        self.ecosystem = ecosystem
        self.description = SourceDescription(
            name=f"osv:{ecosystem}",
            # OSV records carry their own licence; most are CC-BY 4.0. Checked per record source before export.
            licence="CC-BY-4.0 (per record source; verify before export)",
            attribution="Open Source Vulnerabilities (OSV), https://osv.dev",
            role="matching",
        )

    def url(self) -> str:
        return f"https://{OSV_HOST}/{self.ecosystem}/all.zip"

    def modified_url(self) -> str:
        return f"https://{OSV_HOST}/{self.ecosystem}/modified_id.csv"

    def record_url(self, advisory_id: str) -> str:
        return f"https://{OSV_HOST}/{self.ecosystem}/{advisory_id}.json"

    def head(self) -> str:
        """The newest modification the index lists. A full read is current as of it."""
        rows = read_modified_index(self._get(self.modified_url())[0])
        if not rows:
            raise DeltaUnavailable("the modified index lists no records")
        return rows[0][0]

    def delta(self, cursor: str | None) -> tuple[str, list[Advisory | Rejection]]:
        """The records modified after ``cursor``, read one by one. Raises
        DeltaUnavailable when there is no cursor or too many records changed."""
        if not cursor:
            raise DeltaUnavailable("no earlier sync to take changes from")
        rows = read_modified_index(self._get(self.modified_url())[0])
        if not rows:
            raise DeltaUnavailable("the modified index lists no records")
        changed: list[str] = []
        for stamp, advisory_id in rows:
            if stamp <= cursor:
                break
            changed.append(advisory_id)
        if len(changed) > MAX_DELTA_RECORDS:
            raise DeltaUnavailable(f"{len(changed)} changed records is above the delta limit")
        return rows[0][0], [self._changed_record(advisory_id) for advisory_id in dict.fromkeys(changed)]

    def _changed_record(self, advisory_id: str) -> Advisory | Rejection:
        if not ID_PATTERN.fullmatch(advisory_id):
            return Rejection(advisory_id, "record id has unexpected characters")
        body, _ = self._get(self.record_url(advisory_id))
        if len(body) > MAX_RECORD_BYTES:
            return Rejection(advisory_id, "record above the size limit")
        try:
            record = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return Rejection(advisory_id, "not JSON")
        try:
            return parse_osv(record, source=self.description.name)
        except OsvRecordError as exc:
            return Rejection(advisory_id, str(exc))

    def sync(self, cursor: str | None) -> tuple[str | None, Iterator[Advisory | Rejection]]:
        body, validator = self._get(self.url())
        if validator is not None and validator == cursor:
            return cursor, iter(())
        return validator, self._records(body)

    def _records(self, body: bytes) -> Iterator[Advisory | Rejection]:
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            for info in archive.infolist():
                if not info.filename.endswith(".json"):
                    continue
                if info.file_size > MAX_RECORD_BYTES:
                    yield Rejection(info.filename, "record above the size limit")
                    continue
                try:
                    record = json.loads(archive.read(info))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    yield Rejection(info.filename, "not JSON")
                    continue
                try:
                    yield parse_osv(record, source=self.description.name)
                except OsvRecordError as exc:
                    yield Rejection(info.filename, str(exc))
