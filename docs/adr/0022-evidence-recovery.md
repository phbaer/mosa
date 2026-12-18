---
type: Decision
title: 'ADR 0022: Evidence link recovery'
description: Recovering incomplete evidence links from the saved assessment revision.
---

# ADR 0022 – Recover evidence links from the saved revision

| Item | Status |
| --- | --- |
| Decision | Proposed implementation detail of the agreed recovery work, 2026-12-12 |
| Implementation | Implemented on the working branch. Deployment and site acceptance pending. |
| Scope | REST and MCP assessment saves under [ADR 0018](0018-standalone-assessments-and-supporting-evidence.md) |

## Context and decision

An assessment can commit before the evidence database records its links.
A process exit can prevent even the warning from reaching the caller.
The Dependency-Track queue coalesces later edits and can disappear on
export, so it cannot retain the evidence decision for every revision.

Store pending selections alongside the revision in the same SQLite transaction.
Keep the original finding, team choices, actor, origin, revision and time.
Apply links in finding order, using earlier revisions for inherited selections.
Acknowledge delivery only after the evidence store commits. A repeated delivery
accepts matching records and leaves conflicting records untouched. Only the
delivery marker changes on acknowledgement. Review text and attribution stay
unchanged.

## Alternatives and consequences

A single database transaction would require moving the evidence store or
changing how separately configured SQLite files are managed. Reconstructing
intent from the latest assessment would lose explicit removals and intervening
edits. The chosen design keeps the existing files, with a period when links
may be incomplete. [Recovery](../runtime.md#evidence-link-recovery) runs
locally and independently of remote exports. [Instance dumps](../backup-and-restore.md#pending-evidence-links-dump-minor-6)
preserve pending work. There is no reliable backfill for gaps before migration.

## Confirmation

A rejected write must leave no work. A restart after either commit must yield
one link per intended finding, team, evidence ID and revision, with the original
author and time. A later deselection must survive recovery and export. Verify
the same behavior after an instance restore and repeat the [site handoff
checks](../validation.md#w2-and-w5-evidence-handoff) before relying on it.
