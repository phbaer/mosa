---
type: Reference
title: Configuration
description: Settings, environment variables, and defaults for mosa installations.
---

# Configuration Reference

[Project overview](../README.md) · [Documentation index](../README.md#documentation)

Paths and commands refer to the repository root unless stated otherwise.

- [Dependency-Track, Cache, And Rules](#dependency-track-cache-and-rules)
- [Authentication, Runtime, And Frontend](#authentication-runtime-and-frontend)
- [Project Archives](#project-archives)
- [Threat Model And Code Analysis](#threat-model-and-code-analysis)

Set values in `.env` for Compose or in the shell for local `uv` runs. `unset`
means the integration or override is disabled.

## Dependency-Track, Cache, And Rules

| Variable | Purpose | Default |
| :--- | :--- | :--- |
| `MOSA_DT_API_URL` | Dependency-Track API base URL | HTTPS origin of `MOSA_FRONTEND_URL`, otherwise `http://localhost:8081` for local development |
| `MOSA_DT_API_KEY` | Dependency-Track API key | `change_me` |
| `MOSA_DT_API_KEY_FILE` | API-key file used when the direct value is unset | unset |
| `DEPENDENCY_TRACK_URL` / `DEPENDENCY_TRACK_API_KEY` | Deployment aliases | unset |
| `MOSA_DT_CACHE_PATH` | Directory of the local database and the pending update queue. Persistent data, not a disposable cache | `data/dt_cache` |
| `MOSA_DATABASE_PATH` | The local SQLite database: imported projects, findings, vulnerability details, BOMs, last known source assessments, local assessments with their export queue, and access tokens | `<MOSA_DT_CACHE_PATH>/mosa.sqlite3` |
| `MOSA_DT_CACHE_REFRESH_SECONDS` | How often the sync scheduler reads the project list, in whole seconds, at least 1; an unusable value falls back to the default. See [Sync scheduler](runtime.md#sync-scheduler) | `60` |
| `MOSA_SSVC_ENRICHMENT_ENABLED` | Fetch exploitation evidence for SSVC from the sources listed in `mosa/resources/ssvc-sources.json` over the network. Off with anything but `true`, `1`, or `yes` | `true` |
| `MOSA_SSVC_CACHE_PATH` | Cache of that evidence | `<MOSA_DT_CACHE_PATH>/ssvc_enrichment.sqlite3` |
| `MOSA_DT_ALLOW_HTTP` | Allow plaintext Dependency-Track API URLs in packaged deployments | `false` |
| `MOSA_EPSS_ENABLED` | Download the FIRST EPSS bulk feed once a day for the default exploitation order and the statistics. Off with anything but `true`, `1`, or `yes` | `true` |
| `MOSA_EPSS_CACHE_PATH` | Cache of the EPSS scores | `<MOSA_DT_CACHE_PATH>/epss.sqlite3` |
| `MOSA_SYSTEM_SETTINGS_PATH` | Timer overrides and the scheduled rebuild policy set in **Settings → System**; not part of dumps. See [System statistics](#system-statistics-and-maintenance) | `<MOSA_DT_CACHE_PATH>/system_settings.json` |
| `MOSA_MAINTENANCE_STATE_PATH` | Result of the last rebuild of each database, shown in **Settings → System** | `<MOSA_DT_CACHE_PATH>/database_maintenance.json` |
| `MOSA_DT_MEMORY_CACHE_MAX_ENTRIES` | Process-local LRU of decoded documents; the database remains the persistent copy | `256` |
| `MOSA_DT_PROJECT_QUERY_CACHE_MAX_ENTRIES` | Process-local named-project query LRU entries | `128` |
| `MOSA_ASSESSMENT_OUTBOX_PATH` | Separate file for local assessments and the export queue. Leave unset to keep them in the database; a former `<MOSA_DT_CACHE_PATH>/assessment_outbox.sqlite` is copied in once | `MOSA_DATABASE_PATH` |
| `MOSA_EXPORT_MODE` | `auto` exports assessments in the background. `manual` waits for a reviewer. `disabled` makes Dependency-Track read-only and keeps assessment changes queued locally. See [Export](import-export.md#export). | `auto` |
| `MOSA_FIXED_VERSIONS_REFRESH_DAYS` | Days after which the background refresh reads a vulnerability's affected version ranges from Dependency-Track again, for the [derived VDR recommendation](cyclonedx-export.md#recommendation); a changed record is read at once. Whole number, at least 1; an unusable value falls back to the default | `7` |
| `MOSA_FIXED_VERSIONS_READS_PER_CYCLE` | Most vulnerabilities whose version ranges one round reads (four at a time, at low priority, only while no version waits or runs; see [Sync scheduler](runtime.md#sync-scheduler)); the rest follow in later rounds | `200` |
| `MOSA_CYCLONEDX_ASSESSMENT_SOURCE` | `source.name` of mosa's own rating in [CycloneDX VDR exports](cyclonedx-export.md); a request parameter overrides it | `MOSA` |
| `MOSA_CYCLONEDX_PROPERTY_PREFIX` | Namespace of the properties in CycloneDX VDR exports; a request parameter overrides it | `mosa` |
| `MOSA_CYCLONEDX_TICKET_PREFIXES` | Comma-separated project keys of ticket references (`EXP` for `EXP-123`) that CycloneDX VDR exports recognise in assessment texts; the request parameter `ticket_prefixes` overrides it | unset: only recorded ticket fields are exported |
| `MOSA_ASSESSMENT_SYNC_CONCURRENCY` | Global concurrent background assessment writes to Dependency-Track | `4` |
| `MOSA_FLAG_SELF_APPROVED_ASSESSMENTS` | Flag approved team decisions authored by the final reviewer, or their Global decision when no team has assessed. Set to `false` to disable. | `true` |
| `MOSA_SHOW_ASSESSMENT_EMAILS` | Allow signed-in UI users to resolve participant IDs to their recorded SSO email and display `ID (email)` in assessments. Applies to existing assessments. Unknown addresses display as ID only. | `false` |
| `MOSA_EXPORT_AGENT_LABEL` | Include the named agent in exported MCP attribution. When disabled, the header shows `username (via MCP)`. Local provenance retains the name. | `true` |
| `MOSA_EXPORT_ASSESSMENT_EMAILS` | Include recorded assessor and reviewer emails beside their IDs in future Dependency-Track analysis writes. Previously exported addresses can remain in Dependency-Track history. | `false` |
| `MOSA_NON_COMPLIANT_LIFECYCLE` | Lifecycle for flagged approvals. Accepts `incomplete` or `open`. | `incomplete` |
| `MOSA_ASSESSMENT_STRICT_DT_CONFLICTS` | Perform live Dependency-Track conflict reads before accepting assessment saves | `false` |
| `MOSA_VERSION_FETCH_CONCURRENCY` | Parallel version fetch limit | `4` |
| `MOSA_ASSESSMENT_IO_CONCURRENCY` | Concurrent Dependency-Track assessment reads per operation | `4` |
| `MOSA_GROUPED_VULN_TASK_TTL_SECONDS` | Completed/failed grouped and archive task retention | `900` |
| `MOSA_GROUPED_VULN_TASK_MAX_ROWS` | Combined BOM component and finding count across finished grouped loads. Cleanup keeps the newest unexpired load even if larger. | `500000` |
| `MOSA_GROUPED_VULN_TASK_MAX_RETAINED` | Maximum completed/failed tasks per registry (grouped and archive) | `24` |
| `MOSA_GROUPED_VULN_SUMMARY_INDEX_PATH` | Persisted summary-index SQLite path | sibling of cache path |
| `MOSA_GROUPED_VULN_SUMMARY_INDEX_MAX_ENTRIES` | Maximum persisted summary indexes | `64` |
| `MOSA_GROUP_QUERY_WORKERS` | Grouped filtering threads. One additional thread can serve cache hits under contention within the same admission limit. | `4` |
| `MOSA_GROUP_QUERY_MAX_PENDING` | Maximum submitted grouped searches queued behind active workers. Zero also disables the [brief admission wait](runtime.md#runtime-behaviour) | `8` |
| `MOSA_GROUP_QUERY_CACHE_ENTRIES` | Maximum cached filter combinations per grouped task | `32` |
| `MOSA_GROUP_QUERY_CACHE_BYTES` | Approximate per-task filtered-index and facet-cache budget | `8388608` |
| `MOSA_REVIEW_JOBS` | Concurrent reviewer archive and bulk operations, minimum 1. Each user gets at most half, rounded up. | `4` |
| `MOSA_GROUP_BUILD_WORKERS` | Dedicated CPU workers for grouped snapshot/index construction | `2` |
| `MOSA_GROUP_BUILD_MAX_PENDING` | Queued CPU jobs. Workers plus this value also bound concurrent [snapshot and statistics jobs](runtime.md#runtime-behaviour) | `4` |
| `MOSA_GROUP_DETAIL_WORKERS` | Reserved workers for full vulnerability detail hydration | `2` |
| `MOSA_GROUP_DETAIL_MAX_PENDING` | Queued detail hydration and dependency jobs. Further requests receive HTTP 429 | `8` |
| `TEAM_MAPPING_PATH` | Team mapping, organised by team ([format](assessment-model.md#team-mapping)) | `data/team_mapping.json` |
| `TEAM_GROUPS_PATH` | Nested team-group definitions | `data/team_groups.json` |
| `MOSA_BOOTSTRAP_SYSADMIN` | Operator-designated system administrator (exact OIDC subject) | unset |
| `USER_ROLES_PATH` | User directory keyed by OIDC subject | `data/user_roles.json` |
| `RESCORE_RULES_PATH` | CVSS transition rules | `data/rescore_rules.json` |

Sysadmins can override email and agent-label defaults under **Settings → User roles → Assessment emails**. Saving takes effect for subsequent requests and exports. Refresh an existing assessment view to pick up display changes. The overrides are saved in `assessment_emails.json` alongside the user roles file and included in instance backups.

### Assessment tickets

Under **Settings → Behaviour → Assessment tickets**, system administrators
choose which team and Global decisions require tickets. The defaults are
**Exploitable**, **Resolved** and **In Triage**. Clear all selections to make
tickets optional. Unchecked decisions accept a blank reference,
regardless of rescoring. The server checks new and edited decisions on save,
including approvals and [MCP submissions](ai-access.md). Existing assessments
remain readable. A team must supply its own required ticket. Global can use
any current team ticket that applies to the finding. Without a current team
ticket, a required Global decision needs its own reference.
References are free text. mosa does not contact a ticket tracker.

`GET` and `PUT /api/settings/ticket-required-states` require a sysadmin
session. Send `{"states": ["EXPLOITABLE", "RESOLVED", "IN_TRIAGE"]}` to restore the default selection
or `{"states": []}` to disable the rule and pass the current
ETag in `If-Match` to detect conflicting edits. The file
`ticket_required_states.json` beside `USER_ROLES_PATH` overrides the
deployment default. Signed-in clients read the effective flag as
`ticket_required_states` from `GET /api/version`. Refresh an open tab
after a policy change to see the new requirement immediately.


The settings screen and its upload routes validate a new version of these
files before writing it, then
replace the file atomically: a rejected or interrupted write leaves the
previous file unchanged. Role and rescore uploads retain the original bytes.
Mapping, role and rescore file uploads over 8 MiB return HTTP 413.
The ingress can impose a smaller request limit.

## Backup

See [Backup and restore](backup-and-restore.md).

| Variable | Purpose | Default |
| :--- | :--- | :--- |
### Dependency-Track transport

Use the API base URL, for example `https://dt.example.com:8443/track`.
mosa appends API paths. Configure the key separately in `MOSA_DT_API_KEY`.

For private CAs, install them in the mosa runtime or provide a PEM bundle
through `REQUESTS_CA_BUNDLE`. With Compose, mount the bundle read-only and set
the variable in `.env` to its path inside the container. Dependency-Track HTTPS
uses the system and HTTPX CA stores plus this optional bundle. Explicit HTTPX
settings override that lookup. `SSL_CERT_FILE` takes precedence over
`SSL_CERT_DIR`, which requires an OpenSSL-hashed certificate directory.
Restart mosa after changing trust settings.

Packaged mosa requires HTTPS by default. For an HTTP-only Dependency-Track
listener on an isolated trusted network, set `MOSA_DT_ALLOW_HTTP=true` and
`MOSA_DT_API_URL=http://dependency-track:8080`. The API key and assessments
travel in plaintext over that connection.

| `MOSA_BACKUP_PATH` | Directory for new instance dumps (`python -m mosa.backup export` without `--out`, and scheduled dumps); preferably on another disk | `data/backups` |
| `MOSA_BACKUP_INTERVAL_SECONDS` | Scheduled dumps in the backend: seconds between dumps; `0` turns them off, positive values below `3600` are raised to `3600` | `86400` packaged, `0` from source |
| `MOSA_BACKUP_RETENTION_COUNT` | Scheduled dumps of the label to keep (at least 1) | `7` |
| `MOSA_BACKUP_INCLUDE_ACCESS_TOKENS` | Include access-token digests in scheduled dumps (they then contain credentials) | `false` |
| `MOSA_BACKUP_INCLUDE_SOURCE` | Include data read from Dependency-Track in scheduled dumps | `true` |
| `MOSA_BACKUP_LABEL` | File name prefix of scheduled dumps | `mosa` |
| `MOSA_DUMP_MAX_UNCOMPRESSED_BYTES` | Largest declared uncompressed size of a dump that `inspect` and `verify` read | `17179869184` (16 GiB) |

## Access Tokens And MCP

See [AI and API access](ai-access.md) for behaviour and limits.

| Variable | Purpose | Default |
| :--- | :--- | :--- |
| `MOSA_ACCESS_TOKENS_ENABLED` | Accept personal access tokens on `/api` (read-only) and serve the MCP endpoint at `<context path>/mcp` | `false` |
| `MOSA_TICKET_REQUIRED_STATES` | [Assessment ticket](#assessment-tickets) states, comma-separated. An empty value makes tickets optional. Also accepts `NOT_AFFECTED`, `NOT_SET` and `FALSE_POSITIVE`. | `EXPLOITABLE,RESOLVED,IN_TRIAGE` |
| `MOSA_ACCESS_TOKENS_PATH` | Separate file for token digests, the token audit log, and the browser session versions that logout and revocation depend on. Back it up with the main database: losing it restores revoked sessions. Leave unset to keep them in the database | `MOSA_DATABASE_PATH` |

## Authentication, Runtime, And Frontend

| Variable | Purpose | Default |
| :--- | :--- | :--- |
| `MOSA_OIDC_AUTHORITY` | OIDC authority URL; the older name `ISSUER_URL` is read when this is unset | unset |
| `MOSA_OIDC_CLIENT_ID` | OIDC client ID; the older name `CLIENT_ID` is read when this is unset | unset |
| `MOSA_OIDC_CLIENT_SECRET` | Optional OIDC client secret for confidential clients | unset |
| `MOSA_OIDC_REDIRECT_URI` | OIDC callback | derived from frontend URL/context path |
| `MOSA_SESSION_SECRET_KEY` | Required. Signs the session cookie, the OIDC login-state cookie, and SSVC evidence tokens. At least 32 bytes; startup is refused when it is unset, `change_me`, or shorter. Generate one with `python3 -c 'import secrets; print(secrets.token_urlsafe(48))'` or `openssl rand -base64 48` | none (required) |
| `MOSA_SESSION_SECRET_KEY_FILE` | Alternative to `MOSA_SESSION_SECRET_KEY`: path of a file holding the key, for example a mounted secret. Trailing whitespace and newlines are stripped; an unreadable file is refused, and setting both variables is refused | unset |
| `MOSA_SESSION_TTL_HOURS` | Lifetime of a sign-in in whole hours, 1–720. A session is renewed on use once more than half of it has passed; an unused one ends this long after it was issued or last renewed. Logout and [revocation](deployment.md) end it earlier | `12` |
| `MOSA_SESSION_MAX_AGE_HOURS` | Absolute lifetime of a sign-in in whole hours, from the lifetime above to 2160. Renewal never extends a session past it; the user signs in again | `168` |
| `MOSA_SESSION_ALLOW_DEV_KEY` | Accept a key starting with `mosa-dev-only-`, the keys committed for the local development stack and the tests. Never set it in a deployment | `false` |
| `MOSA_DEV_DISABLE_AUTH` | Resolve source-development requests as `devuser`; packaged images reject this setting when enabled | `false` |
| `MOSA_FRONTEND_URL` | Public frontend base URL | `http://localhost:8000`; Compose requires an explicit HTTPS origin |
| `MOSA_CONTEXT_PATH` | Application mount path | app `/`; Compose `/mosa` |
| `MOSA_HTTP_PORT` | Compose nginx host port | `80` |
| `MOSA_LOG_LEVEL` | [Request diagnostics](runtime.md#request-diagnostics) minimum level, one of `DEBUG`, `INFO`, `WARNING`, `ERROR` | `INFO` |
| `MOSA_LOG_FORMAT` | Request diagnostic lines on stderr, `text` or `json` | `text` |
| `MOSA_UVICORN_KEEP_ALIVE_SECONDS` | Backend upstream keep-alive timeout | `30` |
| `MOSA_EVENT_BUFFER_SIZE` | Events kept for clients that reconnect to `/api/events`; at least 100. See [Event channel](runtime.md#event-channel) | `2000` |
| `MOSA_EVENT_MAX_CONNECTIONS` | Combined live update, grouped task and archive progress streams, more get `503`; at least 1 | `200` |
| `MOSA_EVENT_MAX_CONNECTIONS_PER_USER` | Combined streams per user, more get `429`; at least 1 | `20` |
| `MOSA_SYNC_WATCH_TTL_SECONDS` | How long a browser's product interest lease lives after its last renewal (`PUT /api/events/interest`), and how long after the last authenticated API or MCP request mosa counts as in use. Without either the sync is idle and reads only for exports and requests; see [Sync scheduler](runtime.md#sync-scheduler) and [Product interest](runtime.md#product-interest) | `900` |
| `MOSA_SYNC_SAFETY_SECONDS` | Safety re-read of every active version, counted in time in use; also how old a version's last read must be for opening it to read it; at least 60 | `43200` |
| `MOSA_SYNC_UNHINTED_FINDINGS_SECONDS` | For a source without change hints (`ChangeHints`, not Dependency-Track): how often every active version's findings are re-read, staggered per version; at least 60. See [Sync scheduler](runtime.md#sync-scheduler) | `3600` |
| `MOSA_SYNC_PORTFOLIO_PAGE_SIZE` | Findings per page of the portfolio pass's list (`GET /api/v1/finding`); Dependency-Track runs the whole query for every page, so larger pages cost it less. See [Manual requests](runtime.md#manual-requests) | `1000` |
| `MOSA_SYNC_CONCURRENCY` | Versions synced at a time | `2` |
| `MOSA_DT_REQUESTS_PER_SECOND` / `MOSA_DT_REQUEST_BURST` | One budget for every Dependency-Track call of the scheduler and the export | `4` / `8` |

Retired on 2026-11-23 (ADR 0004 amendment, "No polling, idle without users"): `MOSA_SYNC_WATCHED_FINDINGS_SECONDS`. Watched products are no longer polled; a set value is ignored with a warning at startup.

Retired in ADR 0004 step 5: `MOSA_DT_PROJECT_LIST_TTL_SECONDS` (a stored project list is always served; the scheduler re-reads it), `MOSA_DT_ACTIVE_PROJECT_TTL_SECONDS` and `MOSA_DT_ACTIVE_PROJECT_LIMIT` (watched products replace recently opened versions). Set values are ignored.
| `MOSA_REQUIRE_FREE_THREADED` | Fail startup unless CPython supports free threading and its GIL is actually disabled | local Python: `false`; Compose: `true` |
| `MOSA_BOOT_APP` | Real ASGI app loaded by the boot wrapper | `mosa.main:app` |
| `MOSA_CORS_ORIGINS` | Comma-separated CORS origins. A set value replaces the built-in list (the localhost development origins, `MOSA_FRONTEND_URL`, and the host name) for the application; the startup page shown while mosa loads adds it to that list instead | unset |
| `VITE_MOSA_API_URL` | Frontend API base override, read by the Vite dev server and at frontend build time only. Setting `MOSA_API_URL` on the container has no effect | empty |
| `MOSA_DEFAULT_PROJECT_FILTER` | Dashboard default project filter | empty |
| `MOSA_CUTOFF_PRESET_DAYS` | Rolling presets of the [cutoff](review-workflows.md#cutoff), in days before today. Replaces `MOSA_ATTRIBUTION_AGE_FILTER_DAYS` (breaking: renamed without an alias in the release with saved views; the old name is ignored) | `7d,14d,28d` |
| `MOSA_BUILD_COMMIT` | Build metadata shown in the UI | `unknown` |
| `BUILD_NUMBER` | Compose image build number, baked into mosa startup logs | `unknown` |

## Project Archives

| Variable | Purpose | Default |
| :--- | :--- | :--- |
| `MOSA_PROJECT_ARCHIVE_PATH` | ZIPs, import previews, and snapshots | `data/project_archives` |
| `MOSA_PROJECT_ARCHIVE_EXPANDED_ENABLED` | Write stable Git-friendly trees | `false` |
| `MOSA_PROJECT_ARCHIVE_EXPANDED_PATH` | Expanded tree directory | `data/project_archives_git` |
| `MOSA_PROJECT_ARCHIVE_SNAPSHOT_ENABLED` | Enable scheduled snapshots | `false` |
| `MOSA_PROJECT_ARCHIVE_INTERVAL_SECONDS` | Snapshot interval; minimum 60 | `86400` |
| `MOSA_PROJECT_ARCHIVE_RETENTION_COUNT` | Recent ZIPs retained per project | `30` |
| `MOSA_PROJECT_ARCHIVE_INCLUDE` | Comma-separated scheduled project names | empty |
| `MOSA_ARCHIVE_GIT_REMOTE` | Dedicated SSH remote for encrypted archives | empty |
| `MOSA_ARCHIVE_AGE_RECIPIENT` | Native age public recipient required by the publisher | empty |
| `MOSA_ARCHIVE_GIT_BRANCH` | Archive Git branch | `main` |
| `MOSA_ARCHIVE_GIT_AUTHOR_NAME` | Commit author name | `mosa Archive Bot` |
| `MOSA_ARCHIVE_GIT_AUTHOR_EMAIL` | Commit author email | `mosa-archive@example.invalid` |
| `MOSA_ARCHIVE_GIT_SSH_KEY_FILE` | Host deploy-key file | `./secrets/mosa_archive_deploy_key` |
| `MOSA_ARCHIVE_GIT_KNOWN_HOSTS_FILE` | Host known-hosts file | `./secrets/known_hosts` |

## Evidence storage

Existing deployments can select the evidence database with `MOSA_CODE_ANALYSIS_RESULTS_PATH`. The default is `data/code_analysis_results.sqlite`.

### User management

Set `MOSA_BOOTSTRAP_SYSADMIN` to the first administrator’s OIDC subject and restart mosa.
This operator grant stays active until the variable is removed. Under **Settings → User Roles**,
add identities by subject, assign teams, and grant reviewer and system administrator independently.
Reviewers approve assessments. Administrators manage users, team mappings, team groups,
rescore rules and other users’ browser sessions.
Team assignments preselect the project filter when opening a project without an explicit
filter or saved default. Users can change or clear it and can access other teams.

Under **My profile**, a signed-in user can copy their ID, see their email and roles, and upload or remove a picture. PNG, JPEG and WebP uploads up to 5 MiB are cropped to a 96 × 96 image. Personal backlog teams override assigned teams when opening a project without explicit filters or a saved default. Saving an empty selection opens all teams. **Reset to assigned teams** follows current and future administrator assignments. Personal preferences and pictures are included in instance backups.

The browser session reads its own profile with `GET /auth/profile`. Use `PUT /auth/profile/teams` with `{"teams":["Core"]}` to choose defaults or `{"teams":null}` to reset. For pictures, `PUT /auth/profile/picture` accepts a 96 × 96 grid of RGBA bytes in row order as `application/octet-stream`. A `DELETE /auth/profile/picture` request restores the initials. These endpoints use the signed-in subject.

Existing string entries retain their review role. A missing file or unlisted user defaults
to analyst. Installations that relied on a missing file for review rights should configure
their reviewers before upgrading. An example directory:

```json
{
  "operator-subject": {"sysadmin": true},
  "reviewer-subject": {"role": "REVIEWER", "teams": ["Inventory"]},
  "legacy-subject": "ANALYST"
}
```

Administrators can also read or replace the directory through
`GET /api/settings/roles` and `PUT /api/settings/roles`. Pass the GET response’s
`ETag` as `If-Match` on PUT to detect concurrent edits. A stale revision
returns HTTP 412 and preserves the newer assignments. The settings editor uses
this check automatically.

Each successful SSO login registers the subject automatically in **User Roles**.
Administrators can find a person by subject or email and assign permissions or teams.
A later login refreshes the last sign-in time and the email supplied by the
identity provider. When the provider omits email, mosa retains the last known
address. Email is contact information. Permissions remain keyed by subject.
The administrator-only browser-session endpoint `GET /api/settings/sso-users`
lists identities with first and last login timestamps.

### Workspace cleanup

System administrators can open **Settings → Workspace cleanup** to list files in the workspace’s `data/` directory that this version does not use. A file is in use when this version resolves it as a store, setting, cache, legacy input or lock, or when it is one of mosa’s `.mosa-*` files; anything else is listed with its name, size and “Not used by this version”. Removing a file requires individual confirmation.

Directories, symbolic links and hard-linked files are not listed, and subdirectories such as `data/dt_cache`, `data/backups` and the project archives are not inspected. Refresh after an external file change; removal refuses a file that changed since the list was loaded.

Cleanup moves the reviewed file into a private, same-filesystem directory before verifying its identity and deleting it. A mismatch or interrupted cleanup can leave a file under `data/.mosa-cleanup/`. Inspect it offline and recover its contents before removing it.

### System statistics and maintenance

System administrators can open **Settings → System** to see how this instance runs: the process, each background timer with its last run, status and next run, the local SQLite databases with their sizes, free pages and row counts, and the SQLite files that no store of this version uses. The list is informational; nothing is opened or removed.

Each timer's interval can be changed there within fixed bounds. The change is stored in `MOSA_SYSTEM_SETTINGS_PATH` and applies at the next cycle without a restart. **Use default** removes the change and returns to the environment value, shown as the default. Timers that are off by default (scheduled backups unless `MOSA_BACKUP_INTERVAL_SECONDS` enables them) cannot be turned on from the page.

Databases are rebuilt with `VACUUM` to return free pages to the file system. A scheduled rebuild runs when the policy is enabled, the file is at most the size limit, the last rebuild is older than the interval, and at least the minimum share of its pages is free. **Rebuild now** runs one database immediately. Only one rebuild runs at a time; a second request is refused until it finishes. The result, with the size before and after, is kept in `MOSA_MAINTENANCE_STATE_PATH`.

The timer settings and the rebuild policy are not part of instance dumps or restores, so restoring a backup on another host keeps that host's values. See [Backup and restore](backup-and-restore.md#what-is-not-in-a-dump) and [ADR 0037](adr/0037-system-statistics-and-maintenance.md).
