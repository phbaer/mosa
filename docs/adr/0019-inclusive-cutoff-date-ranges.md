---
type: Decision
title: 'ADR 0019: Inclusive cutoff date ranges'
description: Using inclusive dates to filter vulnerabilities by publication or first attribution.
---

# 0019: Inclusive cutoff date ranges

- **Status:** Accepted
- **Implementation:** Implemented, verification pending
- **Date:** 2026-12-02
- **Amends:** [0015: Saved views, cutoff and short links](0015-saved-views-cutoff-and-short-links.md)

## Context

The cutoff filter can select findings before or after one date. Reviewers also
need to scope a review to a bounded period, for example findings published
between two release dates. Two independent date controls must retain the
cutoff's published or first-attributed basis and work consistently in the
browser, API, saved views, bulk actions, and MCP search.

## Decision

1. Add `cutoff_start` and `cutoff_end` as ISO calendar dates, used together
   with `cutoff_mode=between`. Both boundary dates are inclusive in UTC.
2. A vulnerability matches when at least one in-scope finding has a date on
   the selected basis within the interval. Version filters constrain which
   findings are considered. If no dated finding matches but an in-scope
   finding has no date, retain the established unknown-date behavior and list
   the vulnerability as unknown.
3. Require both endpoints, reject an end before the start, and reject combining
   a range with the single-date `cutoff` parameter. Saved views and URL state
   preserve both endpoints and the basis.
4. Single-date before/after behavior is unchanged.

## Alternatives

- Add separate start and end operators while retaining a single date field.
  Rejected because the UI would not clearly represent a bounded interval.
- Treat the end as exclusive. Rejected because the calendar UI selects whole
  dates and reviewers expect both selected boundary dates to be included.

## Consequences

The range is available to project filters, query APIs, bulk list scope, saved
views, and MCP search. Date metadata preserves exact finding dates so range
matching does not infer a match merely from a gap between a version's minimum
and maximum dates. Existing unknown-date handling remains visible and counted.

## Confirmation

Confirm with the frontend build, backend syntax validation, and review of the
URL/API/saved-view/MCP paths. Unit and browser tests remain separate checks.
