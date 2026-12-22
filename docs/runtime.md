---
type: Reference
title: Runtime and capacity
description: Background work, caching, diagnostics, request limits, and performance measurements.
---

# Runtime and Capacity

[Project overview](../README.md) · [Documentation index](../README.md#documentation)

Paths and commands refer to the repository root unless stated otherwise.

- [Request diagnostics](#request-diagnostics)
- [Runtime Shape](#runtime-shape)
- [Runtime Behaviour](#runtime-behaviour)
- [Event Channel](#event-channel)
- [Capacity Planning](#capacity-planning)

## Request diagnostics

A single HTTP middleware checks startup readiness, applies any session
renewal to the response and records API and authentication diagnostics.
Startup refusals carry the same timing and correlation headers as other
API responses. Streaming responses are timed through headers only.

The running FastAPI app assigns a fresh `X-Request-ID` to API and auth responses
that reach its timing middleware. Copy it from the browser network panel and
look for `request_id` in the container output. With Compose, use
`docker compose logs --since 10m mosa nginx`. For Podman, use
`podman logs --since 10m CONTAINER` with the relevant container name.

The backend writes diagnostic events to stderr. The [logging settings](configuration.md#authentication-runtime-and-frontend)
apply only to these events. The default `INFO` includes startup and HTTP 409
conflicts. `WARNING` includes throttling (429) and requests taking at least
one second to produce response headers. Group query throttling includes active,
queued and capacity counts. `ERROR` covers 5xx responses and exceptions before
headers. Enable `DEBUG` temporarily to include ordinary requests. Invalid
levels or formats prevent application startup.

For HTTP events, `duration_ms` measures time to headers. Operation events
measure the local outbox save (`assessment_save`) and each remote write
(`assessment_export`) separately. They include item count and the request ID
when run in a request context. Background exports may have no request ID.
Slow operations (at least one second) log at WARNING, conflicts at INFO,
and failures at ERROR with the exception class. An export attempt can fail
and later succeed on retry. Enable DEBUG to see successful attempts.

Tracked archive and bulk jobs log the initiating request ID, job ID,
operation and elapsed time on completion. Look for `review_job_failed`
(with the error class) and `review_job_slow` (at least one second).
DEBUG includes ordinary completions. HTTPX and HTTP Core log at WARNING
or above so routine upstream URLs stay out of container logs.

Packaged nginx writes total
request time in seconds, status and upstream request ID to stdout. Long-lived
streams can have a large total time even when headers arrived promptly.
Packaged Uvicorn access logging is disabled. Other application, server and
proxy error logs keep their existing formats. Restrict access to all container
output and configure retention in the runtime. mosa writes no diagnostic files.

## Runtime Shape

```text
Browser
  -> Vue SPA (Vite in development, FastAPI/nginx in production)
  -> FastAPI backend
  -> Dependency-Track API + local database
```

Important backend components:

| Component | Role |
| :--- | :--- |
| `mosa/boot.py` | Binds early, serves startup status, then loads the real ASGI app |
| `mosa/main.py` and `app_wiring.py` | App lifecycle, middleware, dependency construction, routers, and task stores |
| `mosa/bulk_workflow_routes.py` | Bulk HTTP requests, preview checks and task results. [Task access](../mosa/task_access.py) checks ownership for grouped and bulk routes. |
| `mosa/general_api_routes.py` | Projects, grouped tasks, task windows, statistics, assessments, and dependency chains |
| `mosa/grouped_vuln_services.py` | Concurrent finding, vulnerability, and BOM collection before grouping |
| `mosa/task_group_query_services.py` | Backend filtering, sorting, facets, pagination, and task-window queries |
| `mosa/logic.py` | Grouping, ownership, assessment parsing, CVSS, statistics, and dependency analysis |
| `mosa/assessment_*` and `rescore_rule_services.py` | Assessment writes, conflict handling, metadata recovery, and CVSS rules |
| `mosa/assessment_use_cases.py` | Assessment save rules and review scope validation. HTTP routes resolve the authorized task before passing its group to `assessment_save_scope`. |
| `mosa/assessment_snapshot_services.py` | Finding identity indexes and related full groups used to include sibling findings in approval checks |
| `mosa/auth.py` and `session_services.py` | OIDC login, session tokens (expiry, sliding renewal, per-user revocation) and the signing-key check |
| `mosa/access_token_*` and `mcp_server.py` | Personal access tokens, their audit log, per-user browser session versions, and the MCP endpoint for AI agents |
| [Finding composition](../mosa/finding_composition.py) | Match package identity and vulnerability aliases, preserve provenance and place feed findings on source components |
| [Assessment routing](../mosa/assessment_routing.py) | Resolve per-revision delivery using the version’s findings and hold unknown destinations |
| [Assessment export](../mosa/assessment_export.py) | Coordinate delivery with reads, acknowledge the current revision, reconcile missing findings and retry failed writes |
| `mosa/assessment_outbox_services.py` | Local assessments with their base value and history, the export queue, the merge with source values, and conflict resolution |
| `mosa/bulk_workflows/` | Registry-backed bulk-change plug-ins |
| `mosa/dt_client.py` | Dependency-Track access |
| [Project repository](../mosa/dt_cache.py) | Commit source documents with their revisions and coordinate review reads |
| [Finding import](../mosa/finding_import.py) | Resolve missing components, retire findings and carry assessments forward |
| [Assessment reader](../mosa/assessment_reader.py) | Read history and overlay current assessments and delivery status |
| [Source assessments](../mosa/source_assessments.py) | Interpret imported analysis fields and detect changed scores |
| [Match store](../mosa/match_store.py) | Publish report, finding rows, lookup dependencies and ownership together |
| [Project runtime](../mosa/project_runtime.py) | Connect the repository, advisory mirror and matching service |
| `mosa/local_store.py` | SQLite database for imported data and one-time legacy imports |
| `mosa/finding_lifecycle_services.py` | What happened to findings: the analysis gate of a read, gone findings with reasons, carry-over from the record (`finding_lifecycle` migrations, same database file as the assessments) |
| `mosa/backup/` | The instance dump `mosa.dump/1`: online export from database snapshots, inspect, verify, and the offline restore with staged files and a journaled swap (`python -m mosa.backup`); the published JSON Schemas are in `mosa/resources/dump-schemas/1/` |
| `mosa/instance_stores.py` | The registry of every file an instance persists (records, settings, caches, legacy inputs) and the instance lock |
| `mosa/ports.py` | The source and sink interfaces the project repository uses; Dependency-Track implements both |
| `mosa/project_archive_*` | Project archive export/import and scheduled snapshots |
| `mosa/bundle_io.py` | ZIP container helpers shared by the project archive and the instance dump: stable JSON and JSONL encodings, a deterministic streaming writer, a reader that checks names, member count and declared sizes before reading, and atomic output files |
| `mosa/settings_files.py` and `file_io_services.py` | The settings files with their validation rules; every write validates first and then replaces the file atomically (temporary file, fsync, rename) |
| `mosa/event_hub.py`, `event_routes.py`, `event_producers.py` | The app-wide live-update stream: sequence, replay buffer, `/api/events`, and the producers fed by cache-manager listeners |
| `mosa/shutdown_signals.py` | Runs a callback (closing the event hub) on SIGINT/SIGTERM before uvicorn waits for open connections |

Important frontend components:

| Component | Role |
| :--- | :--- |
| `frontend/src/main.ts`, `App.vue`, `router.ts` | App shell, routing, authentication, and startup handling |
| `frontend/src/lib/api.ts` and `types.ts` | Backend client and shared integration/domain types |
| `frontend/src/pages/` | Dashboard, project review, statistics, settings and user accounts |
| `frontend/src/components/` | Vulnerability rows/details, filters, dialogs, queue UI, CVSS, and dependency paths |
| `frontend/src/lib/` | Filter/task-window models, composables, caching, updates, and project state |

Project check reports are cached by version UUID for the lifetime of the
project view. Up to four reports load concurrently. A sync event refreshes
the affected version. Repeated events in one turn share a queued read.
Removing a version or leaving the project cancels its pending requests.

## Matching capacity

Direct and managed projects share a [matching service](../mosa/matching_service.py).
Four slots bound concurrent scans. Requests for the same in-flight revision
share either the result or the failure. SQLite holds one result per version.
A revision covers the inventory, matcher release, advisory database identity,
advisory counter and feed statuses. SQLite changes a managed BOM’s token
with the document. Direct versions use the revision of their uploads.
Publication checks the revision again and retries once on change. Forgetting
a version advances its deletion generation together with removing its results
and ownership keys. A scan started earlier cannot republish them.

A scan records package, identifier and CPE product lookups, including misses.
The advisory database tracks the latest change to each key, including removed
keys and changed package-to-product mappings. When only the counter moves,
synchronization checks dependencies in batches of 250. Unaffected results
advance to the new revision without decoding the BOM or running the matcher.
Direct versions keep their original scheduler hint in this case. This still
visits each version and costs storage per distinct key. A change to coverage,
database identity or matcher release requires fresh scans.

Managed scans run on BOM import and after startup, settings changes and
advisory synchronization when comparison or managed findings are enabled.
Background requests coalesce. A missing or stale match leaves the check
report unavailable. With managed findings enabled, a review requiring that
match fails explicitly. HTTP requests propagate 503 with `Retry-After: 5`
and grouped tasks report the error. Retry after synchronization.

Direct reports read only the report columns. Comparison reads one BOM
and the current source rows, including severity. Workers decode the rows,
compose findings and apply assessments. SQLite readers see committed snapshots.
An export acknowledgement changes the delivery status in the outbox without
rewriting the finding snapshot.
The [storage decision](adr/0035-sqlite-project-matches.md) describes recovery
and assessment routing.

<a id="runtime-behavior"></a>

## Runtime Behaviour

- Grouped-vulnerability tasks use `response_mode=summary` for compact list
  rows. `/api/tasks/{task_id}/events` streams progress,
  `/api/tasks/{task_id}/groups` serves filtered windows and facets, and
  `/api/tasks/{task_id}/groups/{group_id}` hydrates full details. Both
  group pages and full windows (`/api/tasks/{task_id}/group-details`)
  declare JSON object responses so FastAPI can serialize the nested data
  directly through Pydantic. Task mutations wake all event-stream clients
  through one shared event hub instead of one polling loop per client.
  Serialized status is reused across clients,
  progress streams carry only the latest 20 log entries, and a 15-second blank
  heartbeat keeps idle streams open. The backend also emits
  `X-Accel-Buffering: no`; if an outer proxy still buffers or leaves the stream
  idle for 35 seconds, the browser cancels it and resumes through status
  polling.
- Every minute, cleanup evicts least recently used finished snapshots above
  `MOSA_GROUPED_VULN_TASK_MAX_ROWS` (500,000 BOM components plus findings
  across versions). One recent snapshot can exceed that budget until expiry.
  This count excludes builds in progress during eviction and does not
  measure bytes. Performance status reports the row limit, published snapshot
  rows including partial results, and memory pressure.
- Where the container exposes a finite cgroup v2 limit at `/sys/fs/cgroup`,
  new project builds and statistics requests return 429 at 90% usage after
  subtracting inactive file cache. Reuse and reads remain available. This
  check cannot reserve memory for jobs already admitted. For constrained
  deployments start with one build worker and zero pending builds and
  measure headroom during backup and refresh. Group, summary and index
  operations log slow phases at one second with counts and duration.
- Owner resolution memoizes unbranched dependency chains. Bounded detail
  requests walk paths iteratively and report truncation when more work
  remains at the requested path limit or after the larger of 10,000 visits
  and four times the number of child refs. This limits work in cycles and
  branching graphs. Only requested paths are cached as rendered strings.
  The dependency-chains endpoint keeps the list body and sets
  `X-Mosa-Paths-Truncated: true` for partial lists. The viewer warns on
  either that header or the embedded `dependency_chains_truncated` flag.
  A viewer fetches missing chains for at most two versions at a time.
- Partial version results appear while grouping continues. Summary tasks
  publish at the first version, roughly one-third milestones, and completion
  instead of rebuilding cumulative snapshots after every tenth of the project.
  Version fetching continues while a partial window is being built; pending
  milestones coalesce to the newest snapshot instead of blocking progress or
  queuing stale builds. CPU-heavy grouping, indexing, and filtering run outside
  the async event loop. When the final partial publish already contains every
  version, it becomes the completed snapshot without repeating construction.
- Grouped-task searches use thread-safe per-task query caches, share identical
  in-flight queries, and reuse sort orders across filter changes. They run in a
  dedicated bounded executor so cold searches cannot exhaust the default
  application thread pool; queued browser searches are discarded when a newer
  accepted generation supersedes them. A rejected search leaves the previous
  generation intact. Simultaneous first queries share one evidence service
  so they see the same snapshot revision and network limits. Distinct filters
  share unchanged row fields after assessment edits. A single reader rebuilds
  the index per task. If a save overlaps the rebuild, the current reader can
  finish its captured snapshot without publishing stale rows to later readers.
  Filters on the same index also share the index-wide flag and evidence counts for that revision. Filtered
  counts still use the matching rows. Cached result indexes use packed integers and
  are evicted against both entry-count and approximate byte budgets. Exact
  Team filters start from a per-task inverted index instead of scanning every
  vulnerability, and a count-less cached result reuses its filtered order when
  the corresponding facet-count request arrives.
- For a project opened with `response_mode=summary&include_completed=true`, the task-start response includes a compact `completed` status object alongside the task ID when mosa reuses a finished snapshot. The browser requests the first filtered window directly and refreshes cache status independently. Source revision and team mapping reads for task submission run on worker threads.
- Each browser view uses a random `view_id` for grouped list and facet
  requests. Both `groups` and `group-details` accept up to 64 ASCII letters,
  digits, hyphens or underscores. A newer generation supersedes only work for
  the same user, task, operation and view. Omitting the ID preserves the
  previous shared scope. It grants no permissions or extra capacity.
- Each authenticated identity may hold up to half of each pool, rounded
  up. Grouped list and detail queries share one per-user allowance, including
  callers waiting for admission. Snapshot builds and standalone statistics
  share another. Joining existing work takes no additional build slot. See
  `group_queries.per_user` and `project_jobs.per_user` on
  `/api/performance-status`. A one-slot pool still permits one caller.
- Reviewer archive export, import preview and apply share `review_jobs`
  with bulk source uploads, history reads, previews, applies and documents.
  This includes inline requests. Busy callers receive HTTP 429 with a
  one-second retry hint. Polling, event streams and the single scheduled
  snapshot loop remain independent. A history job uses at most six readers.
  See [configuration](configuration.md) and `/api/performance-status`.
- When grouped query workers and their pending slots are full, up to one
  additional caller per worker can wait in arrival order for up to 200 ms
  before submission. Zero pending slots disables waiting. Excess or timed-out
  callers receive HTTP 429 with a one-second retry hint. A waiter holds no
  worker or generation reservation. See `group_queries.waiting` on
  `/api/performance-status`. Queue timing includes admission for accepted work.
- Under contention one extra thread checks for complete cached group pages.
  It uses the same index, configuration digest, evidence revision and filter
  key as the normal query. Missing indexes, stale contexts, in-flight filters
  and missing counts go to the regular workers. Both stages share a single
  admission slot and browser generation. In `group_queries`, `active` includes
  that thread and `cache_probe_hits` counts only pages served by it.
- A snapshot build or standalone statistics request holds one project job
  slot across version loading and CPU work. The default is six slots.
  Matching builds can still be joined when all slots are occupied. Excess
  new jobs and full detail queues return 429 with a one-second retry hint.
  MCP project tools report a busy error. See `project_jobs` in
  `/api/performance-status` for active, capacity and rejected counts.
  Each build uses at most `MOSA_VERSION_FETCH_CONCURRENCY` version workers.
  A worker reads the source revision outside the registry lock at completion
  and checks that the original task and key still match before publication.
- Grouped snapshot construction runs in a separate bounded worker pool from
  foreground filters and vulnerability-detail hydration. This prevents several
  simultaneous project builds from filling the application thread pool; two
  build workers allow independent users to make progress on the required
  free-threaded Python runtime. Detail hydration has its own reserved pool, so project
  builds and cold searches do not consume every slot needed to open a
  vulnerability.
- The global analysis indicator polls one compact queue-and-sweep status
  response: every five seconds while work is active and every 30 seconds while
  idle, with per-client jitter. Hidden browser tabs pause polling, and detailed
  queue payloads load only while the queue panel is opened.
- Project smart search waits 400 ms for continued typing and aborts superseded
  result-window requests. Deactivated keep-alive project views stop their cache
  freshness timers. Cache-status filesystem counts are reused for up to five
  seconds and invalidated when mosa changes cached content.
- Queue submission and deduplication use in-memory FIFO and target indexes
  rather than rescanning and reindexing the complete queue. Detailed queue
  reads are newest-first and limited to 100 items by default (200 maximum);
  automatic and manual submissions share a configurable pending-item limit.
- The frontend viewport-windows list rows, coalesces partial refreshes, and
  hydrates dependency paths and full assessment details only when needed.
  Refreshed full-detail groups remain distinguishable from lightweight list
  summaries even when both carry current list metadata.
  Follow-up pages and full-result drains omit facet counts they do not consume;
  a Team-filter request renders its card window without facet counts, then
  refreshes complete task-wide and filtered counts in the background.
- Scheduled instance dumps (`mosa/backup/schedule.py`) run daily by default in packaged deployments.
  When enabled, a background task exports in a
  worker thread after each interval, verifies and prunes, and reports the
  outcome in the `backup` block of `/api/performance-status`. It takes the
  export lock only, so the backend keeps serving requests.
- The project repository takes the instance locks (`flock` on
  `<MOSA_DT_CACHE_PATH>/.mosa-instance.lock` and on `.mosa-instance.lock`
  in every other directory holding a record database or a cache; settings directories are not locked) before it opens or migrates
  a database, at import time, and holds them until it is closed. Opening
  stores on the same directories again in one process shares the locks;
  another process fails with `InstanceBusyError`, and an unfinished restore journal
  raises `RestoreInProgressError`. Both show on the startup failure page.
- The local database (`MOSA_DATABASE_PATH`, by default
  `<MOSA_DT_CACHE_PATH>/mosa.sqlite3`) stores projects, findings,
  vulnerability details, BOMs, and the last known source assessment of each
  finding in typed SQLite tables; every source document is kept losslessly
  beside its lookup columns. Local assessments, the export queue, and access
  tokens are tables in the same file; a former stand-alone outbox file is
  copied in once. Projects are remembered after Dependency-Track stops
  listing them, so stored findings and queued exports keep their product and
  version. Stored data remains readable while Dependency-Track is
  unavailable. An existing JSON cache in `MOSA_DT_CACHE_PATH` is imported once
  on first start, in one transaction; its files are left in place, are no
  longer read, and can be deleted after the database has been verified. Concurrent
  misses for the same resource share one Dependency-Track request, the
  stored project list is served once it was read (the
  [sync scheduler](#sync-scheduler) keeps it current), and API-key requests
  reuse one application-lifetime HTTP connection pool. The sync scheduler
  also retains its client between passes. A version not yet imported in the
  background is imported when it is opened and served from the database
  afterwards. Each caller still receives an
  isolated mutable snapshot. The last step of a project refresh reads the
  affected version ranges of the project's vulnerabilities that have no
  recommendation and are missing or stale in the table
  `source_vulnerability_ranges` (rebuildable source data, shared by all
  projects): at most `MOSA_FIXED_VERSIONS_READS_PER_CYCLE` per scheduler
  pass, four at a time, one read per vulnerability across projects, and
  again after `MOSA_FIXED_VERSIONS_REFRESH_DAYS` or when the record changed.
  A failed read backs off, from one minute doubling to a day per failure in
  a row, and failed reads come after never-read and stale ones, so they
  cannot use up a cycle's reads.
  Its failure does not fail the refresh, and a CycloneDX export only reads
  what is stored ([Recommendation](cyclonedx-export.md#recommendation)).
  Cold finding loads use
  Dependency-Track's Finding Packaging Format export so assessment state and
  details arrive in one request instead of issuing one analysis request per
  finding. Older Dependency-Track versions fall back to the legacy endpoint.
  Documents are encoded and written by one ordered writer thread, each
  collection in one transaction; async operations await durability without
  holding the event loop or cache lock. Writes whose content did not change
  are skipped. Per-finding assessment lookups of a project load are answered
  by one query. Grouped
  snapshots use project-scoped revisions plus the selected version metadata,
  so a background refresh or activity in another project does not invalidate
  an otherwise reusable result. Summaries created during a cold fill are saved
  against the scoped revision after that fill.
  A project version has two counters. The project revision counts every
  stored change and keys the grouped summaries. The source revision counts
  every change except a local assessment write (a save, a deletion, a bulk
  apply, an MCP save, a discarded export, and the export of a local value),
  and keys the grouped snapshot: those writes are patched into the live
  snapshots instead. A patch reads the recorded value under the snapshot
  lock and shows that, so patches landing in any order leave the newest
  value. Until a patch has shown the recorded value of a written finding in
  the snapshots, the write is unapplied, and a snapshot whose build started
  before it is built again instead of reused; so is one that was still
  building when the patch came, and one that finished knowing project
  versions it did not know when it started, if anything was written in
  between. A request does not join a build in progress, or a finished build
  not yet finalized, that is already known to lack a write. A request
  between the write and its patch therefore builds a new snapshot and is
  never served the old one as current. An export changes only the sync
  status of a value already shown: it is not an unapplied write and does
  not mark a running build; the snapshots get the new sync status when the
  export batch ends. Imports, carry-overs, lifecycle changes, merges with the
  source and restored archives count in the source revision and always lead
  to a new build. The unapplied writes are kept in memory, like the
  snapshots. Each request for a grouped snapshot logs one INFO line: the
  task it reused, or that it builds a new one and why (`no snapshot yet`,
  `the stored source data changed`, `an assessment was saved that the
  snapshot does not show yet`, `an assessment change could not be patched
  into the snapshot`); a finished build logs its duration.
  Pending assessment writes and their local overlays live in a transactional
  SQLite outbox. Newer changes to the same finding replace older pending
  values, and one application-wide bounded dispatcher retries Dependency-Track
  synchronization without multiplying write concurrency per client. When a
  finding disappears before synchronization, a Dependency-Track 404 triggers
  a live findings-API check. Only a valid response confirming that the exact
  project/component/vulnerability tuple is absent removes the queued export.
  A deleted project counts as such a response when the project lookup answers
  404 too while the API's version endpoint answers normally;
  the assessment itself is kept and marked inactive, and the finding gone
  (`missing_at_export`). Failed checks and
  findings that still exist keep retrying. Assessments read from
  Dependency-Track are merged with local ones rather than replacing or being
  shadowed by them, and each export first reads the value it would replace;
  see [Import and export](import-export.md). Legacy
  `pending_updates.json` entries import once on first use. Interactive and bulk
  assessment requests return after the outbox transaction commits instead of
  waiting for Dependency-Track. Per-finding local revisions reject stale mosa
  edits atomically; optional strict conflict mode additionally performs live
  Dependency-Track reads before accepting a save. Grouped-task artefacts carry
  reverse finding indexes, so accepted changes copy and re-summarize only
  affected groups; their list-query index is rebuilt lazily on the next read
  instead of delaying the save.
- Grouped-vulnerability tasks are access-controlled to users who independently
  requested the exact project/CVE/mode/cache/mapping snapshot; those matching
  requests share one task and result allocation. Their bulk-workflow
  operations and uploaded or generated archive tasks
  remain private to the authenticated user who created them.
- Background sync (planned, [ADR 0004](adr/0004-background-sync-and-event-stream.md)):
  one scheduler will own every Dependency-Track read, keep all active versions
  current within a request budget, and announce changes on an app-wide event
  stream; readers will serve only the database. The design lives in the ADR.
- Live task registries are process-local; the supplied Uvicorn/PM2 launch uses
  one backend worker. A horizontally scaled deployment needs a shared task and
  result store before enabling multiple backend workers.
- Startup status exists at `/startup` and `/api/startup`, in the static first
  paint, and in the Vue initialization view.


## Evidence link recovery

REST and MCP saves record pending evidence choices with the assessment
revision. The save attempts delivery before notifying readers. On startup
and 60 seconds after each sweep, `mosa/evidence_recovery.py` retries in
pages of up to 100 revisions. A finding waits for its earlier revisions.
Other findings can proceed. Recovery does not repeat assessment saves,
approvals or Dependency-Track exports. See [ADR 0022](adr/0022-evidence-recovery.md).

For a warning, preserve the original save response. Check container logs
for `Evidence links pending` and `Evidence reconciliation`. Counts describe
each page. The logged `revision_id` is the database history row ID, distinct
from the per-finding revision. Check the mounted assessment and evidence
stores, permissions and available space. Restore access to the original
stores and let recovery retry. A missing evidence record or conflicting
historical link requires investigation. Preserve both stores and escalate
the discrepancy before handoff. Do not remove pending markers manually.

Assessment migration 0011 adds nullable delivery metadata and partial indexes.
Existing revisions start without markers. Earlier missing links cannot be
inferred. [Backup compatibility](backup-and-restore.md#pending-evidence-links-dump-minor-6)
applies to instance dumps.

## Sync state

Every read of a project version is recorded in
`sync_versions` (local store, migration `0005_source_sync.sql`;
[ADR 0004](adr/0004-background-sync-and-event-stream.md#sync-state)), by
`mosa/source_sync_state.py`. The column `backend` (migration
`0011_sync_version_backend.sql`) says which backend's project list named
the version; see [Versions of local backends](#versions-of-local-backends).
The rest of this section describes a Dependency-Track version.
The project list adds versions as
`never_synced` and marks inactive ones, and, from a complete list, missing
ones, `gone`; it stores the source's change hints (`mosaSourceMarks`, for
Dependency-Track its last BOM import and vulnerability analysis) in
`source_bom_hint` and `source_analysis_hint`. Hints are optional
(`ChangeHints` in `mosa/ports.py`): a source without them gets regular,
staggered re-reads instead ([Sync scheduler](#sync-scheduler)). A
findings, vulnerability, or BOM read stores a sha256 digest over the raw
response (before mosa's overlay), the attempt and success times, and resets
the failures; a failed read records its error class and counts failures.
A version changes (`last_change_at`, `generation` + 1) only when a known
digest differs; an unknown one (after the upgrade) is stored without
counting a change. Only analyses changed in Dependency-Track change the
version (see below); the counts of the last read are kept. `lastRiskScore` is not
part of the grouped snapshot's revision: every export changes it.

An analysis that differs from the previous read is an `export_echo` when
Dependency-Track now holds the value mosa last exported for it (the record's
base, set by `mark_synced` and `note_exported`), even while a newer local
value waits for export; otherwise it is a change in Dependency-Track.

`GET /api/sync/versions?product=&changed_since=` lists the rows (with
`changed_since`, only versions changed after that time); `GET
/api/sync/status` counts them by status and adds the scheduler's state
(`scheduler_state`: breaker, queue, running versions, watched products). The
table is not in the dump: the next reads rebuild it.

**An unchanged read writes no data.** A read of a version whose findings say
what the stored ones say writes nothing but its read-time bookkeeping: the
`sync_versions` row, the read time in `finding_reads`, and the project
list's refresh time. The stored findings, the assessments, the revisions and
the grouped snapshots built from them stay as they are. "The same" means the
same findings in any order, ignoring the risk scores DT moves on its own
(`lastRiskScore`, `lastInheritedRiskScore`; `same_findings` in
`mosa/dt_cache.py`). A real change in any other field is written and counts
as a change. Before this, a reordered or re-scored read rewrote the findings
and bumped `source_revisions`, which rebuilt the grouped snapshots and
reordered their instances.

**Sync status fields** (`GET /api/sync/status`):

- `versions`, `by_status`: the counts of the rows and their statuses.
- `last_success_at`: the newest successful read of any version (the Sync
  menu shows it as "Last successful sync"); a version's own time is in
  `GET /api/sync/versions`.
- `last_change_at`: the newest change of any version.
- `scheduler_state.queue`: `{total, items}`, the waiting versions in the order
  they run (at most 200 listed). Each item has `uuid`, `product`, `version`,
  `priority` (after ageing), `kinds`, `reason` (why it is queued: `request`,
  `first import, watched|backfill`, `findings missing from the store`,
  `change hint: bom|analysis`, `opened, last read older than the safety
  interval`, `unhinted findings|vulns|BOM interval`, `safety re-read`; the reason is also
  in the version's row as `queued_reason` and in its sync's log line) and
  `requested`.
- `scheduler_state.progress`: what runs now (see below), with `paused` and
  `active`.
- `scheduler_state.activity`: whether mosa is in use (`active`), the live
  interest `leases`, `last_request_seconds_ago`, `ttl_seconds` and
  `active_since`.
- `scheduler_state.recent_syncs` and `last_portfolio_pass`: the timings.
- `scheduler_state.running`: the versions being read.

A version is never left in `syncing` with a staged generation: an error that
is not the source's (a failed commit, say) drops the staged reads, the
version settles and is planned again as due; it is not counted as a failure.

### Sync scheduler

Status: implemented 2026-11-21 (ADR 0004 step 5; checked against
`tests/test_source_sync.py`, `tests/test_source_sync_state.py` and
`tests/test_dt_cache.py`).

`SourceSync` (`mosa/source_sync.py`) is the background loop of the
backend. It reads the source only while mosa is in use (amended
2026-11-23): while an interest lease lives (an open tab, see
[Product interest](#product-interest)) or an authenticated API or MCP request
came within `MOSA_SYNC_WATCH_TTL_SECONDS`. **Idle without users**, it reads
no project list, plans no reads, runs no portfolio pass, no version-range
reads and no safety re-reads; the export of saved assessments (and its echo
handling) and explicit requests still run, and the breaker is probed only for
them. When use starts again, the project list is read at once, then only the
versions that the rules below make due; the safety and unhinted intervals
count only time in use (from the later of the last read and the start of
use), so coming back after a quiet night is no re-read of everything. The
Sync menu shows "Idle (no users)" or "Active". Each pass (at least once a
second, and at once after a save) it:

1. runs the automatic export, then, while in use, reads the project list
   when `MOSA_DT_CACHE_REFRESH_SECONDS` have passed;
2. plans every row of `sync_versions` when something changed (the list, a
   finished sync, the watched products, the breaker closing) or 15 seconds
   have passed:

   | Priority | Due |
   | :--- | :--- |
   | P0 | a pending user request (`requested_at`); also while idle |
   | P1 | the first import of a version of a watched product; a watched (opened) version whose last read is older than the safety interval |
   | P2 | a changed change hint, for a source with hints (BOM: all kinds; analysis: findings and vulnerability records); stored findings missing. A watched product is not polled |
   | P3 | the first import of any other active version (backfill); and, for a source without change hints (one that does not declare `ChangeHints`), every active version's findings after `MOSA_SYNC_UNHINTED_FINDINGS_SECONDS` (1 h), vulnerability records after 6 h, the BOM after 24 h or after changed findings, each interval staggered per version between 75 % and 100 % |
   | P4 | the safety re-read, 12 h in use after the last success |

   Gone and inactive versions are skipped; a failed one, requested or
   not, waits for its backoff (60 s doubling per failure in a row, at most
   1 h). An item rises one priority level per 10 minutes of waiting. A
   queued version that is no longer due returns to its settled status. The
   queued statuses are written in one transaction per plan.
3. starts syncs in the free slots of `MOSA_SYNC_CONCURRENCY` (2): the kinds
   of one version in order (findings, vulnerability records, BOM), then the
   version ranges of the recommendation within one budget per pass. A sync
   holds only its own slot: the next passes, the export and a save's wakeup
   do not wait for it.

A sync is staged: its reads keep their digests, counts and read times beside
the committed ones and note which kinds changed; the version is committed
once, in one transaction that applies them, moves the generation (on a
change or the first import) and settles the status. The list signals seen
when the sync started count as read only for the kinds it read (the BOM
import signal for the BOM, the analysis signal for the findings), and only a
request made before it started is answered. A failed sync, or a restart,
drops the stage: the committed digests are untouched, so the next sync sees
the change again, and versions interrupted by a restart are queued again
first. A failed read on the request path counts as a failure but leaves a
running sync's stage alone. A sync that fails outside a recorded read (a
cache write, a merge, a busy database) is recorded as a failure too, so it
backs off like any other. A call the open breaker refused is no failure of
the version. Until the store-only readers of step 6, views read the stored
documents as soon as each kind is written. Migration `0006_sync_schedule.sql`
counts versions read before the upgrade as read as of their last success,
so an upgrade does not re-read the whole portfolio at once.

Watched products are the union of the browsers' leases
([Product interest](#product-interest)) and short 15-minute leases from a
user's own reads: starting a project's grouped view, polling its task, and
the MCP project tools (`ProductInterest.touch`, renewed at most once a
minute, at most 50 per user, apart from the browsers' 20). Sync work never renews interest. The cache status's
`active_projects` counts the versions of watched products.

Every HTTP request of the scheduler and the export to Dependency-Track takes
a token from one bucket (`MOSA_DT_REQUESTS_PER_SECOND` 4, burst 8): the
client runs the budget as a request hook, so each page of a paginated list
and each per-finding read pays (`BudgetedTransport` in `mosa/ports.py`; a
source without the hook pays per call). Each call reports to a circuit
breaker, once: five transport, 5xx, or 429 failures in a row open it as
`down`, a 401 or 403 at once as `misconfigured`; while it is open no call is
made (the export waits too) and a probe every 30 s, one `GET /api/version`
within the budget, closes it again; a failed probe waits another 30 s. A
`misconfigured` breaker is closed only by the scheduler's own calls: a
user's read with other credentials succeeding says nothing about the
scheduler's key.

Per project, export writes share a [gate](../mosa/project_exchange.py) and a findings read holds it alone
(a waiting read goes before new writes), so mosa's own export, including
the record of an export a newer save overtook, cannot land between a read
and its classification and count as a change in Dependency-Track. A batch
skips the keys of a project being read; they go with the next batch. Gates
of idle projects are dropped. Cancelling a waiting read wakes queued writers. The automatic export runs as a task of its
own, one at a time, so an export waiting on a read never holds up the list
reads, the planning or new syncs.

When the loop stops, it cancels its running syncs and the shared reads they
wait on, and waits up to 5 s for them, before its client closes. The
breaker sets `source.state`; a first successful read turns an `unknown`
state to `ok`.

At startup, `queued` and `syncing` rows return to their settled status,
staged syncs are dropped and their versions queued again first; the rest of
the queue is rebuilt from the rows on the first pass.

Events: `version.sync_state` `{uuid, product, status, position}` (queued,
syncing, and the settled result; at most one every 5 s per version unless
the status settles; when a plan queues more than 20 versions at once, as on
a first start, only the backlog in `source.state` tells), `version.synced` on a change or a first import (kinds
changed, findings added and removed, up to 20 new vulnerability ids),
`version.sync_failed` on the transition to failing, `source.state` with
`backlog` (versions queued or syncing; published when it turns empty or
not, or moves by ten), and `assessments.changed` with origin `dt` (the
source changed an assessment) or `export_echo` (the source now holds
mosa's export; open views are not refreshed for it).

### Versions of local backends

Direct version routing uses an indexed, deterministic UUID on each upload.
Migration 0005 adds the index. The first lookup fills missing values for
existing uploads. New uploads and instance restores derive the UUID from the
project and version. Deleting the last upload removes the index entry.
Assessment batches classify finding destinations once per version and retain
the sync record for deleted versions when selecting a backend.


Status: implemented 2026-12-14 (checked against
`tests/test_source_sync_local.py`, `tests/test_direct_bom_cache.py` and
`tests/test_source_sync_state.py`).

The scheduler follows the versions of every project backend
([ADR 0024](adr/0024-managed-backend-abstraction.md), decisions 11 and 12).
A local backend is one that mosa reads without asking another system; today
that is the direct projects. What differs from a Dependency-Track version:

| | Dependency-Track version | Version of a local backend |
| :--- | :--- | :--- |
| Row in `sync_versions` | `backend` is `dependency-track` | `backend` is the backend's key (`direct`) |
| Project list | read every refresh interval, while mosa is in use | recorded at the start, every refresh interval, after an upload, a deletion or a root edit, and after an advisory sync; also without users |
| Read | through the request budget and the circuit breaker | from the backend object; no budget, no breaker, also while Dependency-Track is down |
| Read again when | a change hint moved, a request, the safety interval | the same rules; the hints follow uploads, relevant advisory changes, coverage and matcher releases (see [matching capacity](#matching-capacity)). A system administrator requests all versions at once with **Check all projects again** (`POST /api/settings/advisory-feeds/recheck`) |
| Portfolio pass, version ranges, analysis request | yes | left out; a requested analysis is a plain read |
| Export of an assessment | as `MOSA_EXPORT_MODE` says | at once with the save, in every mode |

A row that a read created before a project list named its version has an
empty `backend`. The scheduler does not read such a version in the
background, because it cannot tell yet whose it is and must not ask
Dependency-Track about a direct version. This lasts until the next complete
project list of Dependency-Track: a version the list names becomes a
Dependency-Track row and is followed, and one it does not name is marked
`gone`, like every version Dependency-Track stops listing. A `gone` version
is not read any more; what was stored of it and its assessments stay.

`GET /api/sync/versions` lists the rows of every backend; each carries
`backend`. A deleted direct version stays as a `gone` row without digests.

### Manual requests

Status: implemented 2026-11-22 (ADR 0004 step 8, the request part; checked
against `tests/test_sync_requests.py`).

Reviewers can trigger work on the source by hand, from the project view's
**Sync** menu (shown to reviewers only) or the API. Each request takes one
project version (`project_uuid`) or every active version of a product
(`product`); other roles get 403. When export is disabled, reviewers can
still request a fresh read. Requests to export assessments or trigger source
analysis return HTTP 409. See [export modes](import-export.md#export).

- `POST /api/sync/requests` reads the versions again before anything else
  (P0) and wakes the loop, so the read of findings, vulnerability records
  and BOM starts within one planning interval while the source is
  reachable. The request is persisted (`requested_at`, `requested_by`,
  `request_id`). A repeat while it waits is the same request: the answer
  lists it under `already_requested` with the waiting `request_id`. A
  request made while the version syncs is kept, so it is read once more
  afterwards. Its progress is under `request` in `GET /api/sync/versions`:
  `requested`, `running`, `done` with `read_at`, or `failed` with `error`
  (a failed request stays and is tried again after the version's backoff). The read is the scheduler's own: it
  respects a failing version's backoff, the budget and the breaker, and its
  progress is in the usual `version.sync_state`, `version.synced` and
  `version.sync_failed` events.
- `POST /api/sync/analysis-requests` asks the source to analyse the
  versions again, for a source that offers it (`ports.AnalysisTrigger`;
  Dependency-Track: `POST /api/v1/finding/project/{uuid}/analyze`, followed
  with `GET /api/v1/event/token/{token}`; checked against Dependency-Track
  4.14.x `FindingResource` and `EventResource`: the analysis needs only the
  `VIEW_VULNERABILITY` permission on mosa's API key, the token check any
  authenticated key). Each version gets a
  `version.sync_state` event with status `analysing`; when the source
  reports the analysis finished (polled every 10 s within the budget, at
  most 30 min), the version is requested as above. One analysis per version
  at a time. 501 when the source cannot be asked, 503 while the breaker is
  open. `GET /api/sync/status` tells under `scheduler_state.source` the
  source's name and `can_request_analysis`; the menu hides the analysis then.
- **Export now** in the menu calls `POST /api/export` (all queued
  assessments), as **Settings → Export** does.
  Manual export reads the selected update IDs and revisions before sending.
  The outbox loads only selected payloads, then checks the revisions under its
  lock to separate successful, dropped, deferred and failed updates. A replacement
  edit stays queued. The manual action and discard count skip display labels and
  full queue previews.
- `POST /api/sync/cancel` (reviewers only; body `{"scope": [...]}` with
  `pass`, `requests`, `running`, all three when left out) stops the running
  portfolio pass, withdraws the waiting requests (their last request shows
  `cancelled`) and cancels the running version syncs together with their
  in-flight reads; their staged reads are dropped and each version keeps
  what it had. Nothing of it counts as a failure: no backoff, no breaker.
  Without a scope it also drops the waiting versions and **pauses** the
  sync: no list read, no planning of due versions, no pass and no range
  reads until `POST /api/sync/resume` (reviewers), or the safety-re-read
  interval (`MOSA_SYNC_SAFETY_SECONDS`, 12 h) has passed; a reviewer's
  request still runs. Otherwise the next tick would plan the same due
  versions again and start them at once. The response counts what was
  stopped (`pass`, `running`, `waiting`, `requests`); `progress.paused`
  says until when. **Cancel** in the menu calls it while something runs;
  the menu then shows "Sync paused after cancel" with **Resume**.

**Progress and timings.** `source.sync_progress` (at most two a second,
the last state always sent) and `scheduler_state.progress` in
`GET /api/sync/status` carry what runs now: the portfolio pass with its
pages, each running version with its phase (`preparing`, `findings`,
`vulns`, `bom`, `commit`, `events`) and seconds, how many wait and how many
of them are requests, the version-range reads and the pause. It is sent on
every change of the queue as well, and once more when a cancel has
settled (`source.sync_cancelled` with `settled`), on which the menu reads
the status again. The Sync button shows
the pass's pages or the number of versions waiting; the menu shows the
detail and the last pass's outcome. Every version sync logs one INFO line
with its time per phase, its requests, the time spent waiting for the
budget and in the source; the last 20 are under `recent_syncs`. A
portfolio pass logs its pages and their slowest, the budget wait, the time
to compare and to mark, and why versions are read one by one (`changed`,
`no_digest`, `not_in_list`); the last one is under `last_portfolio_pass`.
These lines show where a slow sync spends its time.

**Version ranges.** The version ranges of the recommendation
(`refresh_fixed_versions`) are read between syncs, when no version waits or
runs and no pass runs, at most every minute, and at low priority in the
budget: a range read takes a token only while no other request waits. They
used to run inside every version sync, each with a fresh allowance of
`MOSA_FIXED_VERSIONS_READS_PER_CYCLE` reads.

**Analysis details.** A version's findings read is one request: the
source lists each assessment's state and suppression (Dependency-Track:
`GET /api/v1/finding/project/{uuid}`, which has no details). Where those
equal the value mosa last read from the source or last exported for the
finding, the details come from that record. Only the other assessed
findings are read one by one (`get_analysis`): those mosa has no record of
(adoption, so a first import still reads every assessed finding) and those
whose state or suppression changed in the source. The 12-hour safety re-read
reads every assessment, so an edit of the details alone in the source shows
then. Each sync's log line counts these reads (`analysis_reads` in
`recent_syncs`). Before, every read of a version read each assessed
finding's analysis, about 900 requests in two hours on a production
instance.

**Portfolio pass.** "Read all versions again", and any moment when the due
versions' own reads would cost more requests than the last portfolio list
had pages (one request per kind a version is due for: findings, vulnerability
records, BOM; at least five versions, at most one pass a minute, a request
not waiting for that minute unless the last pass failed), use one portfolio-wide
findings list instead of a read per version, for a source that offers it
(`ports.BulkFindings`; Dependency-Track: `GET /api/v1/finding`, paged).
A version whose unsuppressed findings and their analysis states are as its
last own read left them (`portfolio_digest`) is marked checked and its
request answered as done; only the others are read one by one, and they are
not put into another pass before that read is done. First imports and the
12-hour safety re-read stay per version: the list has no details,
justification or response, so an edit of the details alone in
Dependency-Track shows with that re-read. While a pass runs, the versions it covers wait;
`source.portfolio_pass` events (`started`, `reading` with pages read and
total, `done` with unchanged and changed counts, or `failed`) and
`portfolio_pass` in `GET /api/sync/status` show its progress. A failed pass
leaves the versions to their own reads. See ADR 0004, "Portfolio pass".

Versions read again without a request: a version whose sync state says
read but which has no stored findings (more than five minutes after that
read, as documents are written in the background) is read again, once. A
restore with `python -m mosa.backup` brings back the stored documents but
not the sync state (it is not dumped), so after a restore every active
version counts as never read and is read once.

### Product interest

Status: implemented 2026-11-21 (ADR 0004 step 4a; checked against
`tests/test_product_interest.py`, `frontend/src/lib/__tests__/eventStream.spec.ts`
and `frontend/e2e/event-stream.spec.ts` in Chromium, Firefox and WebKit).

Each tab tells the browser's leader, over the live-update channel, which
product it shows (a project page shows its project), when its route changes
and every 60 seconds; the leader forgets a tab silent for 2 minutes or that
says goodbye on `pagehide`. The leader sends the union to
`PUT /api/events/interest` `{client_id, products}` when it changes and every
60 seconds while it is not empty. `client_id` is random per leader term; the
server (`mosa/product_interest.py`) keeps one lease per user and `client_id`
for `MOSA_SYNC_WATCH_TTL_SECONDS` (default 900) after its last renewal, at
most 20 per user; an empty list, or a leader tab that closes, ends it. The
leases are held in the process. The [sync scheduler](#sync-scheduler) reads
them; the self-renewal of recently opened versions is retired.
## Event Channel

Status: implemented for the producers listed below (2026-11-20, checked
against `tests/test_event_hub.py`, `tests/test_event_routes.py`,
`tests/test_event_producers.py`, `tests/test_shutdown_signals.py`,
`tests/test_dt_cache.py`, `frontend/src/lib/__tests__/eventStream.spec.ts`,
`frontend/src/lib/__tests__/useCacheStatus.spec.ts`,
`frontend/src/components/__tests__/ExportIssuesIndicator.spec.ts`, and
`frontend/e2e/event-stream.spec.ts` in Chromium, Firefox, and WebKit). The design and
the later producers are in [ADR 0004](adr/0004-background-sync-and-event-stream.md).

`GET /api/events` is one app-wide stream in the Server-Sent Events format
(`text/event-stream`), read by the browser with `fetch`. It accepts the
session cookie or a read-scoped access token. Each frame has an `id` of the
form `<boot id>:<seq>`, an `event` type, and one `data` line holding the
envelope `{seq, at, type, product, data}`. Events carry identifiers, counts,
and times, never data; clients fetch the data from the usual endpoints.

The session-only sysadmin directory includes the distinct usernames with open live-update or task progress streams on this instance. Settings → User roles refreshes that list every 15 seconds while visible. Multiple streams for one identity count once. Clients using only ordinary HTTP requests do not appear.

| Event | Data | Sent |
| :--- | :--- | :--- |
| `hello` | `{boot_id, seq, build, source}` | First frame of every connection |
| `resync` | `{seq, reason}`: `restart`, `gap`, or `invalid_cursor` | When the cursor sent cannot be served; refetch everything |
| `auth` | `{status}` | The heartbeat check failed; the stream ends |
| `projects.changed` | `{added, removed, changed, truncated, count}` with `{uuid, name, version}` entries (`changed` adds `fields`), or `{initial: true, count}` for the first list | After a stored project-list change. Risk score and metrics alone are no change |
| `assessments.changed` | `{product, project_uuids, keys_count, origin}` | After snapshot refresh, including HTTP, bulk and MCP saves. A detail read alone emits no local save event. The origin distinguishes local changes (`local`), source changes (`dt`) and confirmation of an export (`export_echo`) |
| `export.state` | `{pending, failed, oldest_pending_at}` | Reviewers only, when the export queue numbers change (checked at most every 2 s, and every 60 s) |
| `cache.refreshed` | `{last_refreshed_at}` | When the cache's refresh time moved, for example after the background refresh of active versions saved new data (checked at most every 2 s, and every 60 s) |
| `source.state` | `{dt: unknown\|ok\|down\|misconfigured, since, last_success_at, error_class}` | When a project-list read from Dependency-Track changes the state; 401/403 is `misconfigured` |

- **Heartbeat and authentication.** Every 15 seconds the server sends the
  comment `: hb` with the current cursor as `id:`, re-runs the authentication
  of the request that opened the stream, and re-reads the role. A failed check
  sends `auth` and closes the stream: a revoked or expired access token ends
  it, and a role change switches the reviewer filter in place. For browser sessions,
  authentication checks the original cookie's expiry and the user's persisted
  session version. Revocation therefore ends the stream at the next check.
  A new cookie takes effect when the browser reconnects.
  A logout in the browser itself stops the stream in every tab (see the
  browser client below). Streams end after 27 to 30 minutes (the lifetime is
  shortened by up to 10 % at random, so streams opened together do not
  rotate together) and the client reconnects.
- **Cursor of filtered clients.** Events a client may not see (reviewer-only
  `export.state` for analysts) send no frame, but the heartbeat `id:`, and a
  last one when the stream rotates, moves the client's cursor past them, so a
  reconnect replays from there instead of hitting a `gap`.
- **Resume.** A client reconnects with `?since=<boot id>:<seq>` or the
  `Last-Event-ID` header (the query wins) and receives every event after it.
  A cursor from another process start (`restart`), one older than the buffer
  (`gap`), or a malformed one (`invalid_cursor`) gets one `resync`.
- **Progress feeds.** Grouped task and archive NDJSON streams share the
  live connection limits and connected-user list. On the first update or
  keepalive at least 15 seconds after the last check, they recheck the
  original credentials and identity. Archive streams also require the
  reviewer role. A failed check ends the feed. They rotate after 30 minutes.
  Retrieve the task status with fresh credentials if the feed ends early.
- **Limits.** The last `MOSA_EVENT_BUFFER_SIZE` (2,000) events are kept for
  replay. Each connection is a cursor into that buffer, so a slow client only
  falls behind. Above `MOSA_EVENT_MAX_CONNECTIONS` (200) open streams the
  server answers `503` with `Retry-After: 30`. One user may hold at most
  `MOSA_EVENT_MAX_CONNECTIONS_PER_USER` (20) streams; more get `429` with
  `Retry-After: 30`, so one principal cannot take every slot.
- **Polling.** `GET /api/events/poll?since=` returns the same events as JSON
  `{boot_id, cursor, events, resync, more}`, at most 500 per call, for clients
  whose proxy cannot stream. Without `since` it returns the current cursor.
  The browser gives up a poll after 20 s and makes the next one, so a proxy
  that holds a poll does not end the fallback.
- **Scope.** The hub is process-local, like the task registries: one backend
  worker.
- **Shutdown.** Uvicorn runs the application's shutdown only after open
  connections have finished, and a stream never finishes on its own before it
  rotates. The application therefore chains its own handler in front of
  uvicorn's SIGINT and SIGTERM handlers (`mosa/shutdown_signals.py`): the
  signal closes the hub, every open stream ends at once, and uvicorn's
  graceful shutdown proceeds. The lifespan teardown closes the hub again as a
  backstop.
- **Browser client** (`frontend/src/lib/eventStream.ts`). One stream per
  browser and mosa instance: the tabs elect a leader with the Web Locks API
  (lock `mosa:events:leader:<API base>`) and share its events, cursor, and
  status over the BroadcastChannel `mosa:events:<API base>`. Both names carry
  the API base (for example `/mosa/api`), so two instances under different
  context paths on one origin keep separate leaders, events, and sign-outs.
  When the leader's tab closes, another tab takes the lock and resumes from
  the last cursor it saw. Without these APIs each tab holds its own stream.
  The leader reconnects with full-jitter backoff from 1 to 30 seconds, within
  5 seconds after a server rotation, and after a `503` or `429` at
  `Retry-After` plus up to the same time again at random, so refused browsers
  do not come back together. A connection whose response headers do not
  arrive within 35 seconds (a proxy that holds the response) and a stream
  silent for 35 seconds count as failed. After three failures in a row
  it also polls `/api/events/poll` every 15 seconds until a stream says
  `hello` again. A 401 or an `auth` frame signs every tab out, and a logout in
  one tab stops the stream in all of them. The task streams and the event
  stream share one line reader (`streamLines.ts`).
- **Consumers.** The cache status (`useCacheStatus`) refetches one second
  after `hello`, `resync`, `projects.changed`, `source.state`,
  `export.state`, `assessments.changed`, or `cache.refreshed`; it polls every
  30 seconds only while the stream is not live, and every 5 minutes as a
  safety net while it is. The reviewers' export warning takes its numbers
  from `export.state`, refetches when its tab becomes visible, and polls
  every 60 seconds only while the stream is not live.
- **Refresh scope.** `cache.refreshed` reports a change in refresh time.
  Use `assessments.changed` for product-specific assessment changes.

## Backend performance review

On 2026-12-18 a local comparison against `e31c1b91` used disposable SQLite
databases, CPython 3.15 and seven warm calls per operation. The fixture
had 5,000 distinct PyPI components with one source finding each, 300-byte
descriptions and an empty advisory mirror. Managed matching completed
before timing. These measurements exclude network and browser work and
do not estimate the cost of scanning a populated mirror.

| Operation | Previous median | Updated median |
| --- | ---: | ---: |
| Review with managed findings off | 43.6 ms | 26.1 ms |
| Review with managed findings on | 76.7 ms | 31.2 ms |
| Read vulnerability records | 17.1 ms | 8.6 ms |
| Generate comparison | 139.5 ms | 100.9 ms |
| Save 100 assessments with synthetic feed ownership | 35.8 ms | 29.0 ms |

A second isolated fixture matched 1,000 PyPI components with 1,000 advisories.
Across five warm runs, median synchronization after an unrelated advisory
write fell from 72.1 to 3.5 ms. A change to a matched package still requires
a full version scan. Its median rose from 74.0 to 104.8 ms, including
publication of finding rows and dependencies. Replacing the 1,000 advisory
records took 30.5 ms, up from 20.2 ms with the previous schema. Both versions
agreed on all 1,000 findings.

The [matching tests](../tests/test_feed_findings.py) check that unrelated
changes skip inventory decoding and that report reads skip finding rows.
The [comparison tests](../tests/test_feed_comparison.py) check BOM reads
and severity changes.

The December 2026 review checked backend request handling, background execution, cache reads and SQLite query patterns. Saved project summaries now build their filter index in the bounded group-build pool before publishing a usable window. Version BOM preparation also runs there. Standalone project statistics use that pool and skip dependency-path expansion. Explicit dependency-chain requests use the detail pool.

The export list reads queue state and latest attribution in one SQLite statement. Only the preview requests assessment text, by indexed update ID. Finding labels are looked up by the requested identities. Cache-status polling reads queue counters without copying pending payloads. When loading a project, each finding missing a stored assessment checks the pending changes by its project, component and vulnerability IDs.

The table reports local medians over three warm runs on disposable SQLite databases using CPython 3.15 with the GIL enabled.

| Operation | Fixture | Before | After |
| --- | --- | ---: | ---: |
| Apply local assessments to cached project findings | 5,000 findings, 500 unrelated queued exports | 155 ms | 36 ms |
| Export queue metadata | 500 queued findings, 3 KB assessment each | 154 ms | 4 ms |
| Read one export preview from storage | Same queue | 167 ms | 0.4 ms |
| Look up 10 finding labels | One version with 50,000 findings | 21 ms | 0.05 ms |

These measure backend storage work. Network, provider latency and browser rendering are outside the measurement. Indexing 10,000 synthetic summary rows took about 280 ms on the same host. Moving it to a worker frees the event loop during that interval.

Run the retained storage fixtures with `uv run pytest -q tests/test_backend_performance.py --junitxml=/tmp/mosa-performance.xml`. Each operation warms once and records its median over three runs as a `backend_perf.*.median_ms` JUnit property. The tests reject enumeration of unrelated queued exports and apply SQLite instruction budgets to individual preview and label lookups. The export API test also checks that listing the queue opens one outbox connection. These work limits apply on every runner; compare wall times on comparable hardware with the same coverage settings.

A separate concurrent filter run used `scripts/benchmark_group_queries.py --groups 10000 --concurrency 1 4 8 --queries-per-worker 8` on that GIL-enabled runtime. The p95 for a new filter was 120 ms with one searcher, 739 ms with four and 1,116 ms with eight. At eight searchers the cached p95 was 2.3 ms. Measure the deployed interpreter and real project mix before applying these numbers to production.

Backend CI shows the storage medians and the cold and cached filter p95s in the job summary. The `python-test-results` artifact retains the JUnit measurements and `group-queries.json` (runtime, parameters, index build time, memory, throughput and latency) for 30 days.

The [product size benchmark](#product-size-benchmark) measures cold builds
from decoded inputs and concurrent queries. The [container benchmark](#container-review-benchmark)
measures the HTTP path on a separate fixture. On the deployment host, check
cold and warm opens, single-version refresh with the configured source,
event-loop lag and container memory when several distinct products are open.
Cache-copy time and source response time are outside the build timer.

## Capacity Planning

The current single-process deployment should be planned for roughly 8-12
simultaneously active users on very large projects, or 30-50 active users on
medium projects. Mostly idle or dashboard users are substantially cheaper;
100-300 concurrent sessions is a reasonable starting estimate when they are
not all retaining large grouped-vulnerability tasks.

These are sizing estimates, not production guarantees. The reproducible
benchmark below was run on a 20-CPU, 15 GiB host with 20,000 groups, filtered
facet counts enabled, and ten cold searches per simulated user:

| Runtime | Simultaneous searches | Throughput | p95 search latency |
| :--- | ---: | ---: | ---: |
| CPython 3.14.4, GIL enabled | 1 | 19.6 queries/s | 78 ms |
| CPython 3.14.4, GIL enabled | 4 | 21.1 queries/s | 355 ms |
| CPython 3.14.4, GIL enabled | 8 | 22.0 queries/s | 523 ms |
| CPython 3.14.4, free-threaded | 1 | 18.1 queries/s | 71 ms |
| CPython 3.14.4, free-threaded | 4 | 57.2 queries/s | 91 ms |
| CPython 3.14.4, free-threaded | 8 | 67.8 queries/s | 155 ms |

For this CPU-heavy path, free threading provides real multi-core scaling: at
four simultaneous cold searches it delivered about 2.7x the throughput and
cut p95 latency by about three quarters. Moving from four to eight
free-threaded workers gave only about 19% more throughput while increasing p95
by about 71%. Four query workers therefore remains the balanced default.
Identical cached searches remained below 1 ms in every case; new search/filter
combinations and their
facet counts are the limiting query path.

The same 20,000-group query index retained about 65 MiB of traced Python
allocations with the GIL build and 69 MiB with the free-threaded build. Real
tasks also retain full vulnerability, component, dependency, and BOM details;
budget roughly 150-300 MB or more for each large retained task. Matching
project/CVE/mode/cache/mapping requests share one access-controlled task, and
completed tasks are retained for 15 minutes by default. Memory remains the
likely limit when many users open distinct large projects.

For conservative per-instance planning:

- large projects with active searching: 8-12 users comfortably; around 20 is
  likely to show latency or memory pressure;
- medium projects: 30-50 active users;
- mostly browsing or dashboard use: 100-300 sessions, assuming few retained
  large tasks;

Before increasing those ranges, use production-shaped load tests. The next
scaling steps are validating the free-threaded image with real project mixes,
tuning the grouped-task retention/count caps against available RAM, and
introducing a shared task/result store before multiple backend processes are
enabled. More Uvicorn workers are not safe while live task registries remain
process-local.

Reproduce the grouped-query measurements with:

```bash
uv run python scripts/benchmark_group_queries.py \
  --groups 1000 5000 10000 20000 \
  --concurrency 1 4 8 16
```

The benchmark generates deterministic groups, primes only the reusable sort
order, and then measures new search/filter contexts separately from identical
cached requests. It reports build time, retained Python allocations,
throughput, and p50/p95 latency in the `mosa.group-query-benchmark/v1` schema;
add `--json` for machine-readable output and `--no-counts` to model follow-up
pages. Compare the normal project runtime with a clean `3.14t` interpreter on
the same host (the benchmark itself has no third-party dependencies):

```bash
uv run python scripts/benchmark_group_queries.py
uv run --no-project --python 3.14t python scripts/benchmark_group_queries.py
```

### Product size benchmark

Run `uv run python scripts/benchmark_product.py --components 100000 --findings 50000 --versions 30 --groups 5000 --text-size 2000 --users 4 --rounds 10`.
Components and findings count occurrences across versions. Groups count
distinct vulnerabilities. Each finding has its own synthetic team text.
The dependency tree has five children per parent. The timer starts with
decoded inputs and covers BOM preparation, grouping, summary and search
index creation. Peak process memory includes those inputs and a second
index rebuilt after replacing one summary. The reindex duration excludes
saving and the source refresh. The fixture fixes the assessment policy at
its defaults and uses an empty temporary evidence cache. Search threads
measure query execution directly, outside the HTTP admission queue.
Use a fresh process for each size. This excludes storage, partial builds,
source I/O, evidence, and browser work.

Measured on 12 December 2026 with CPython 3.15.2, free threading enabled,
30 versions, 5,000 vulnerability groups, roughly 2 KB per assessment and
16 search threads making four distinct queries each.

| Component occurrences | Assessed findings | Build | Search p95 | Reindex after one change | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 3,000 | 5,000 | 0.78 s | 52 ms | 23 ms | 442 MiB |
| 90,000 | 150,000 | 9.62 s | 54 ms | 33 ms | 1,617 MiB |
| 100,000 | 50,000 | 3.80 s | 62 ms | 28 ms | 950 MiB |
| 100,000 | 200,000 | 12.06 s | 69 ms | 39 ms | 1,925 MiB |

A follow-up processing pass replaced distinct-date list scans with ordered
deduplication and reused restore metadata on the summary path. In a separate
one-version fixture with 40,000 distinct attribution dates, date indexing
took 38 ms, down from 5.98 seconds. The old and new date indexes matched.
Canonical alias selection now picks each group's preferred ID in one pass.
Global decision calculation only sorts the distinct teams tied at the worst state.

The follow-up run of the 200,000-finding fixture took 10.56 seconds to
build, with 69 ms search p95 and 1,923 MiB peak RSS. The build remains
above the 10-second cold-open target before source and HTTP work. For a container near this size, start sizing with
one active build and allow memory for the old snapshot, new build,
source cache and normal application traffic. The row budget applies to
retained snapshots and cannot reserve memory for in-flight work.

Use `uv run python scripts/benchmark_backup.py --assessments 5000 --revisions 5`
to exercise backup, verification and restore with an initial import
and subsequent local revisions. In the 5,000-assessment run, export took
6.4 seconds, verification 6.0 seconds and restore 14.7 seconds. The
verified dump had 25,000 revisions. Both benchmarks are opt-in. Larger
revision counts require additional temporary disk space.

### Mixed review benchmark

Run from the repository root on an otherwise idle host. Keep the interpreter,
query cache settings and temporary filesystem the same for comparisons.

```bash
uv run python scripts/benchmark_mixed_review.py --rounds 20 > review.json
uv run python scripts/benchmark_mixed_review.py --users 16 --rounds 20 --pending 12 > larger-queue.json
```

Each case starts with a fresh index of 5,000 synthetic groups and one
assessment per user in a temporary SQLite database. Users start together.
Each round attempts a new search with counts, a shared prewarmed query,
a read of the user's assessment fields and a revision-checked save. Queries
share the bounded executor. Reads and saves use the asyncio thread pool.
A refused query is counted separately and the user proceeds to the next
operation without retry or think time. Saves are independent of search
results. After timing, the script reopens the database and checks revisions.

The JSON report includes successful operation counts and p50/p95 times
including queue delays, refusals, executor counters and completed searches
per user. Compare refusals and per-user counts before comparing latency or
throughput. Fast refusals can shift the mix toward cheaper operations.
This is a backend stress test. It excludes HTTP, live streams, browser
retries, external services and changes to the search index after a save.

Baseline before admission changes at `cbcc3358` on 2026-12-12 with free-threaded CPython 3.15.2, 12 logical
CPUs available, four workers and 20 rounds per user. Times are p95 in ms.

| Users | Pending slots | Search | Shared query | Read | Save | Queries refused / attempted |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 8 | 45.0 | 0.6 | 0.8 | 1.7 | 0 / 40 |
| 4 | 8 | 89.1 | 1.5 | 1.9 | 3.0 | 0 / 160 |
| 8 | 8 | 151.2 | 64.7 | 3.4 | 6.4 | 0 / 320 |
| 16 | 8 | 187.3 | 97.7 | 4.6 | 6.5 | 319 / 640 |
| 16 | 12 | 242.9 | 181.4 | 8.1 | 13.2 | 0 / 640 |

Across three 16-user runs with eight pending slots, 183 to 319 of 640
queries were refused. Two or three users completed no new searches in
each run. With 12 pending slots the executor could admit all 16 users at
once, at the cost of longer waits in this sample. Verify queue behavior
with real client pacing and retry delays before changing deployment limits.

With the 200 ms admission wait and the original eight pending slots, a
repeat at 16 users completed all 640 queries. Search and shared query
p95 rose to 254 and 177 ms respectively. The queue still reached its
limit of 12 outstanding queries.

After adding the cache check, the same workload completed every query.
The shared query improved under contention. New searches at 16 users
took longer than in the admission-only run. These single-host measurements
include queue time and exclude API configuration loading and serialization.

| Users | Search p95 ms | Shared query p95 ms | Read p95 ms | Save p95 ms | Queries refused / attempted |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 48.5 | 0.6 | 0.8 | 1.3 | 0 / 40 |
| 4 | 88.0 | 2.0 | 1.6 | 2.9 | 0 / 160 |
| 8 | 170.4 | 2.4 | 1.9 | 3.3 | 0 / 320 |
| 16 | 299.2 | 71.0 | 3.6 | 6.1 | 0 / 640 |

Across three 16-user runs with the cache check, every user completed
all 20 new searches and all 20 shared queries. Search p95 ranged from
295 to 303 ms and shared query p95 from 70 to 72 ms. These runs used
the same four filtering workers and eight pending slots as the baseline.

### Container review benchmark

Use Linux with a uv-managed standalone Python and a locally cached
`debian:trixie` image. Run from the repository root. The script defaults
to Docker and also accepts `--engine podman`. The client and container
engine must see the same local paths. Run cases sequentially.

```bash
uv sync --frozen
mkdir -p test-results
for users in 1 4 8 16; do
  uv run python scripts/benchmark_container.py --users "$users" --rounds 10 \
    > "test-results/http-review-$users.json" || break
done
```

The runner uses a disposable container with external networking disabled,
no published ports and read-only mounts for application code, fixtures,
the interpreter and installed dependencies. It starts separate Uvicorn
processes for mosa and the repository's mock Dependency-Track service.
Sessions are signed inside the container with a fresh key. The database,
mock state and session files disappear with the container. The image ID,
server Python runtime and query executor counters are included in JSON.
Keep stderr separate from the report.

Each reviewer holds an HTTP event stream open while searching a shared
5,000-group synthetic task and editing a distinct mock finding. The mock
starts without the demonstration assessments. After an initial sync and a
warm query, each round issues a unique search, repeats the shared search,
reads assessment details and saves against the displayed revision. A second
sync runs concurrently. Export is manual and network enrichment is off.

The runner checks each save response, waits for the requested sync to finish
and compares the local update sequence numbers seen by every stream. With
two or more reviewers it then submits two edits against one revision,
requires one HTTP 200 and one HTTP 409, and reads back the winner. This
conflict check is outside the timings. HTTP 429 responses to searches are
counted separately. Other failed requests stop the run.

Add `--mixed` to run a bulk repair preview across the entire synthetic task
and export, download and preview a ZIP of one mock version while reviewers
edit. The runner checks the returned task and project selection. It stops
before applying either preview to preserve the editors' revision expectations.
The `mixed` result includes archive bytes, preview item count and wall time.
`review_jobs` reports final admission counters.

On 12 December 2026 the mixed run with 16 reviewers and 10 rounds delivered
all 160 updates to every stream and verified the concurrent edit conflict.
Search p95 was 92 ms and save p95 was 123 ms. No searches were refused.
The mock sync finished in 3.37 seconds during review.

This exercises HTTP over container loopback. It excludes the production
image launcher, gateway, TLS, browser, OIDC sign-in and external systems.
The search task is independent of the edited findings. Clients and both
servers share CPU resources. Use the results for comparisons on the same
host and filesystem, outside formal site acceptance.

Add `--profile` to collect server-side timings in the disposable process.
For example, run `uv run python scripts/benchmark_container.py --users 16 --profile`.
The JSON `phases` section reports completed samples and p50/p95 milliseconds
per operation. Compare runs with the same profiling setting. The wrappers
instrument the installed FastAPI and Starlette functions only in this runner.
Recheck phase sample counts when changing framework versions.

- `app` measures server time to response headers. Client operation times
  include receiving the body and exclude decoding the JSON.
- `session` includes the SQLite version check (`session_db`), signature
  verification and scheduling. The database timing includes its lock.
- `endpoint` includes the route's work and waits, including `persist` for
  assessment writes. `serialize` covers framework conversion and JSON rendering.

These timings overlap. Percentiles may come from different requests.
Use them to locate delays, without adding them or subtracting one from another.

Local Docker sample on 2026-12-12 with backend `d679b294`, free-threaded
CPython 3.15.2, 5,000 groups and ten rounds per reviewer. HTTP times are
p95 in ms. Sync time includes polling for the completed request. Each row
is a single run, so small differences have limited significance.

| Reviewers | New search | Shared query | Read | Save | Sync (s) | Updates per stream |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 108 | 36 | 24 | 47 | 3.20 | 10 |
| 4 | 96 | 60 | 54 | 46 | 3.34 | 40 |
| 8 | 175 | 114 | 122 | 104 | 3.30 | 80 |
| 16 | 303 | 233 | 217 | 201 | 3.39 | 160 |

All 580 timed searches and shared queries completed without refusal. All
290 timed saves advanced the expected revision. The streams agreed in
every run, and all three multi-user runs verified conflict handling.

Profiling the same 16-reviewer case before and after declaring object
responses reduced median serialization for new searches from 10.04 to
0.81 ms and for shared queries from 11.29 to 0.95 ms. The SQLite session
version lookup stayed below 2 ms at p95 in both runs. These are elapsed
times in the benchmark process. Every authenticated session still checks
the current revocation version.

After direct serialization and combining the startup, session renewal
and diagnostics middleware, the same Docker workload on 2026-12-12 gave
the following unprofiled results. Each row is a separate run. Review time
ends when the last editor finishes and excludes the final conflict check
and any remaining wait for sync.

| Reviewers | New search p95 ms | Shared query p95 ms | Read p95 ms | Save p95 ms | Review seconds |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 46 | 7 | 17 | 52 | 0.77 |
| 4 | 83 | 17 | 31 | 29 | 1.28 |
| 8 | 101 | 37 | 63 | 53 | 1.96 |
| 16 | 161 | 77 | 147 | 113 | 3.88 |
| 16 | 177 | 74 | 138 | 110 | 3.84 |

All five runs completed with zero query refusals, matching stream updates
and successful sync. Both 16-reviewer runs finished the edits about 41%
faster than the earlier 6.55 s sample. The single-reviewer save p95 was
higher than the earlier 47 ms. With only ten saves that percentile is the
slowest individual save. Repeat on the deployment hardware before sizing.

Two follow-up runs on 2026-12-12 used the same 16-reviewer workload,
per-user admission limits, outbox changes and operation diagnostics.
The backend was mounted from the checkout into the benchmark container.

| Backend | New search p95 ms | Shared query p95 ms | Read p95 ms | Save p95 ms | Review seconds | Sync seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `9a6dbdef` | 162 | 67 | 144 | 125 | 3.73 | 3.73 |
| `f035c9f0` | 182 | 62 | 127 | 108 | 3.67 | 3.24 |

Each run completed all 160 saves with zero query refusals, 160 matching
updates per stream and a verified same-revision conflict. The save p95
varied across runs. These samples cover the HTTP workload with a simulated
source and do not establish capacity for a particular deployment.

Two local Docker runs with `--mixed --users 16 --rounds 10` on 2026-12-12
returned 1,250 bulk preview items each. The single-version ZIP was about
9 KB. All streams saw 160 saves, both conflict checks passed, and neither
run refused queries or reviewer jobs. The archive and bulk jobs overlapped
only the first part of the review. Large uploads and remote writes require
separate sizing.

| Backend | New search p95 ms | Shared query p95 ms | Read p95 ms | Save p95 ms | Review seconds | Archive and bulk seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `4486b43f` | 169 | 69 | 130 | 106 | 3.57 | 0.61 |
| `39672829` | 176 | 69 | 135 | 108 | 3.75 | 0.59 |

### Assessment Record

mosa keeps a record of every assessed finding, held in memory and in the
database ([ADR 0003](adr/0003-dtvp-is-the-record-for-assessments.md)). The
numbers below are from 2026-11-18 on a 20-CPU development host with CPython
3.15 and synthetic assessments (three to four team blocks each):

```bash
uv run python scripts/benchmark_assessment_store.py --assessments 50000 200000
```

| | 50,000 assessments | 200,000 assessments |
| :--- | ---: | ---: |
| Adopting on import | 9.9 s (5,000 per second) | 40.8 s |
| Later import of a 1,000-finding project, nothing changed | 1.6 ms | 1.9 ms |
| Same, every assessment lost in Dependency-Track (all queued again) | 109 ms | 108 ms |
| Start with an existing database | 0.4 s | 2.4 s |
| One-off read of existing assessments into fields | 5.8 s | 27.7 s |
| Database, 2.3 KB texts | 368 MiB | 1,452 MiB |

Time does not grow with the number of records already stored; memory and disk
grow linearly with the number of assessments and the length of their texts.

- **Memory:** a record holds its text once plus about 1.2 KB. With 50,000
  assessments that is 174 MiB at 2.5 KB per text and 103 MiB at 1 KB
  (measured with `tracemalloc`). Process memory after a restart with 50,000
  assessments of 2.3 KB was 224 MiB above an empty process.
- **Disk:** the text is stored twice: in the record and split into the team
  fields. The value last agreed with Dependency-Track and the history entry
  of an adopted assessment refer to the record while they equal it; a
  database trigger writes the text out to them when the record changes. That
  brought the databases in the table down from 618 and 2,468 MiB.
  An existing database is converted at the first start; the file itself only
  shrinks after `VACUUM`. The imported finding adds one more copy.
- **Sizing example:** about 51,000 assessed findings with texts around 1 KB
  need roughly 110 MiB of memory for the records and 400 MiB of database
  (measured with 52,050 synthetic findings in 347 projects).
- **Through the application** (`CacheManager`, mock source): the first import
  of a 1,000-finding project took about 200 ms, a re-import without changes
  68 ms, a CycloneDX VDR of 1,000 findings 104 ms, and listing 1,000 queued
  exports 217 ms. That list carried both texts of every entry (5.4 MiB of
  JSON) when measured; it now leaves them out and the Export tab loads them
  per entry.

Not measured: the HTTP layer, grouping tasks, concurrent users, and a real
Dependency-Track. The sizing example above was measured before the text was
reduced to two copies; expect a smaller database.


### Instance Dump

The [instance dump](deployment.md) was measured on 2026-11-20 on the same
20-CPU host with CPython 3.15, using the synthetic assessments of the
benchmark above (about 2 KB of text each, adopted on import, so every record
has one history entry):

```bash
uv run python scripts/benchmark_backup.py --assessments 10000 50000
```

| | 10,000 assessments | 50,000 assessments |
| :--- | ---: | ---: |
| Database before the export | 72 MiB | 361 MiB |
| Export (snapshot, records, compression) | 5.1 s | 20.3 s |
| Dump file | 1.1 MiB | 5.7 MiB |
| Verify | 4.3 s | 19.7 s |
| Restore into an empty instance, in total | 10.4 s | 50.0 s |
| of which staging the records | 5.4 s | 27.3 s |
| of which reading them into fields | 1.0 s | 5.1 s |
| of which the round-trip proof | 0.3 s | 1.5 s |
| of which the swap | 0.01 s | 0.01 s |
| Database after the restore | 71 MiB | 358 MiB |

Export, verify and restore grow linearly with the number of records. The
synthetic texts repeat a great deal, so they compress far better than real
ones; plan the dump size of a real instance from a real export (`python -m
mosa.backup inspect` shows it). The swap, the only step during which the
instance is not consistent on disk, takes milliseconds whatever the size.
The restore writes its staged databases without fsync per statement
(`synchronous=OFF`) and syncs each file once when it is complete; a crash
before that discards the staged files, never the live ones.

### Approval provenance fields

The assessment text remains canonical. Assessment-outbox migration 0010 adds
`assessment_team_fields.reviewed_at_ms` and rebuilds only the derived field
index from the texts, without changing assessments, revisions or queued
exports. Approval writes `[Reviewed By]` and `[Reviewed At]` through the shared
assessment renderer, with revision origin `assessment-approval`. Old records
without these tags stay unknown; no backfill infers approval from a save.
Instance dumps retain the canonical text and revision records and rebuild
these fields on restore; the dump record format is unchanged.
