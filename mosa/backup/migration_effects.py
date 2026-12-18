"""What each data-changing migration means for dumped records.

A restore builds the target schema with the target's own migrations and
writes the records through the current code. A migration that changes rows
(INSERT, UPDATE or DELETE) could change what a record means; each one is
listed here, and tests/test_backup_coverage.py fails on a migration that is
missing or names an upcaster that does not exist.

- ``Baseline``: applied before dump/1 existed; every dump is written from a
  fully migrated database, so no dump holds data from before it.
- ``NoRecordEffect``: changes only data that is not dumped, or nothing a
  record means.
- ``Upcaster``: records of an older entity schema need the named upcaster.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Baseline:
    pass


@dataclass(frozen=True)
class NoRecordEffect:
    reason: str


@dataclass(frozen=True)
class Upcaster:
    entity: str
    from_version: int


Effect = Baseline | NoRecordEffect | Upcaster

MIGRATION_RECORD_EFFECTS: dict[tuple[str, int], Effect] = {
    ("assessment_outbox", 10): NoRecordEffect("Rebuild derived assessment fields; canonical text and history are unchanged"),
    ("assessment_outbox", 12): NoRecordEffect("Rebuild derived assessment fields; the decides-versions column is read from the canonical text"),
    ("local_store", 2): Baseline(),
    ("assessment_outbox", 3): Baseline(),
    ("assessment_outbox", 4): Baseline(),
    ("assessment_outbox", 6): Baseline(),
    ("assessment_outbox", 7): Baseline(),
    ("assessment_outbox", 8): Baseline(),
    ("assessment_outbox", 9): NoRecordEffect("derived fields tables only"),
    ("local_store", 6): NoRecordEffect("sync_versions only, which is not dumped"),
    ("local_store", 7): NoRecordEffect("sync_versions only, which is not dumped"),
    ("local_store", 8): NoRecordEffect("sync_versions only, which is not dumped"),
    ("code_analysis_results", 5): NoRecordEffect("preserves existing applications; optional material and attribution fields default to empty or unknown"),
    ("code_analysis_results", 6): NoRecordEffect("drops the retired code-analysis result tables, whose rows are not dumped"),
    ("local_store", 13): NoRecordEffect("derived inventory tokens and indexed matcher outputs"),
    ("local_store", 12): NoRecordEffect("derived match results and component identities"),
    ("local_store", 9): NoRecordEffect("sync_versions only, which is not dumped"),
    ("sbom_uploads", 5): NoRecordEffect("version UUID derived from project and version"),
    ("sbom_uploads", 4): NoRecordEffect("ran before uploads were dumped (format minor 7); every dump is written from a fully migrated database, so every upload has its root_key"),
    ("access_tokens", 5): NoRecordEffect("how the scopes column stores its list; the dump keeps scopes as a list of strings"),
}
