---
type: Reference
title: Architecture decision records
description: Decision and implementation status for mosa's architecture records.
---

# Architecture Decision Records

[Project overview](../../README.md) · [Documentation index](../../README.md#documentation)

Decision status and implementation status are tracked separately in each record.

The product began as DTVP, transitioned to River under ADR 0013, and now uses mosa under ADR 0017. Earlier records keep the names used when written.

| ADR | Decision | Implementation |
| :--- | :--- | :--- |
| [0001: AI access through MCP and personal access tokens](0001-ai-access-through-mcp-and-access-tokens.md) | Accepted | Implemented |
| [0002: Local-first database with import and export](0002-local-first-database-with-import-and-export.md) | Accepted; merge and conflict handling superseded by 0003 | Implemented, with listed limits |
| [0003: DTVP is the record for assessments](0003-dtvp-is-the-record-for-assessments.md) | Accepted | Partly implemented |
| [0004: Backend I/O runs in the background; clients follow an event stream](0004-background-sync-and-event-stream.md) | Accepted | In progress |
| [0005: Logical dump format for backup, restore and migration](0005-logical-dump-format.md) | Accepted | Implemented |
| [0006: Agent code evidence is applied by a person](0006-agent-code-evidence-is-applied-by-a-person.md) | Proposed | Implemented |
| [0007: The VDR recommendation comes from the ranges Dependency-Track holds](0007-recommendation-from-dependency-track-ranges.md) | Proposed | Implemented |
| [0008: Expiring, revocable session tokens](0008-expiring-revocable-session-tokens.md) | Accepted | Implemented |
| [0009: DTVP matches vulnerabilities itself from mirrored advisories](0009-native-vulnerability-matcher.md) | Accepted | Not started |
| [0010: Version overrides of an assessment](0010-version-overrides.md) | Accepted; amends decisions 2 and 6 of 0003 | In progress (steps 0-6) |
| [0011: Check the sink before writing; edits made there go to an inbox](0011-check-the-sink-before-writing.md) | Accepted; amends decision 3 of 0003 | Not started (planned for 2.1.0) |
| [0012: The team mapping is organised by team](0012-team-centric-mapping.md) | Accepted | Implemented |
| [0013: The product is called mosa](0013-the-product-is-called-river.md) | Superseded by 0017 | Historical |
| [0014: One lifecycle decision table; a pending Global decision is ready for approval](0014-lifecycle-decision-table.md) | Accepted | Implemented |
| [0015: A cutoff on the published or first-attributed date, and saved views with short links](0015-saved-views-cutoff-and-short-links.md) | Accepted | Implemented ([PR #360](https://git.baer.one/phbaer/dtvp/pulls/360)) |
| [0016: Changes requested for a team assessment](0016-team-assessment-changes-requested.md) | Proposed | Implemented |
| [0017: mosa identity and identifier rename](0017-mosa-identity-and-identifier-rename.md) | Accepted | Implemented |
| [0018: Standalone assessments with supporting evidence](0018-standalone-assessments-and-supporting-evidence.md) | Accepted; amends decision 3 and export consequences of 0006 | Implemented on feature branch, not deployed |
| [0019: Inclusive cutoff date ranges](0019-inclusive-cutoff-date-ranges.md) | Accepted; amends 0015 | Implemented, verification pending |
| [0020: False positive is the least concerning completed assessment](0020-completed-assessment-priority.md) | Accepted; amends ordering in 0014 | Implemented |
| [0021: Independent administration and assessment review permissions](0021-user-management.md) | Accepted | Implemented on feature branch |
| [0022: Recover evidence links from the saved revision](0022-evidence-recovery.md) | Proposed | Implemented on working branch |
| [0023: Dependency-Track transport](0023-dependency-track-transport.md) | Proposed | Implemented in working tree |
| [0036: Order vulnerabilities by exploitation evidence and EPSS](0036-exploitation-order.md) | Accepted | Implemented on feature branch |
| [0037: System statistics, configurable timers and scheduled database rebuilds](0037-system-statistics-and-maintenance.md) | Accepted | Implemented on feature branch |
