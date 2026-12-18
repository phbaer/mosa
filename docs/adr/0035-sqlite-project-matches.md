# ADR 0035 — Store project matches in SQLite

Decision accepted during branch review on 2026-12-18. Implemented on the branch.
Revises [0023](0023-project-sbom-modes.md) decisions 9 and 15 and
[0024](0024-managed-backend-abstraction.md) decision 5.

## Context and decision

mosa owns the inventory imports, matching and assessment record.
File snapshots and decoded copies required separate invalidation and
allowed old matches to survive a withdrawal. Matching on every review
would move that cost to interactive requests.

Synchronization publishes the latest result per project version in SQLite.
The [runtime](../runtime.md#matching-capacity) defines freshness and concurrency.
Readers use typed document keys. Source documents and revision metadata
commit together. A second pending document queue would duplicate SQLite’s
transaction state and make failed writes visible to readers.
The named-project query limit and bounded grouped views remain independent.

Native assessment changes commit with history. Remote changes commit with
their delivery intent. The exporter checks stored ownership and source rows
before delivery. An unresolved legacy entry waits for evidence. A failed
acknowledgement leaves the current revision queued.

## Consequences and confirmation

Local migration 12 creates derived tables. Migration 13 splits report data
from findings, adds inventory tokens and deletion generations, and discards
old results without lookup dependencies. Historical ownership remains.
Advisory migration 14 tracks changes by input. This adds write and storage
cost in exchange for skipping scans after unrelated advisory updates.
A restore rebuilds matches during sync.
Old feed JSON files are ignored and left untouched. Historical matcher keys
occupy space until the version is forgotten. Reports and managed reviews can be unavailable
during a rebuild. The database holds only the latest match, so comparisons
have no historical timeline.

Verify [restart, withdrawal and identity](../../tests/test_feed_findings.py),
[bulk writes and legacy delivery](../../tests/test_feed_only_export.py)
and [direct imports](../../tests/test_direct_bom_cache.py).
