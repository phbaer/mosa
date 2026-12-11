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
| `MOSA_DT_API_URL` | Dependency-Track API base URL | `http://localhost:8081`; Compose: `http://dtrack-apiserver:8080` |
| `MOSA_DT_API_KEY` | Dependency-Track API key | `change_me` |
| `MOSA_DT_API_KEY_FILE` | API-key file used when the direct value is unset | unset |
| `DEPENDENCY_TRACK_URL` / `DEPENDENCY_TRACK_API_KEY` | Deployment aliases | unset |
| `MOSA_DT_CACHE_PATH` | Directory of the local database and the pending update queue. Persistent data, not a disposable cache | `data/dt_cache` |
| `MOSA_DATABASE_PATH` | The local SQLite database: imported projects, findings, vulnerability details, BOMs, last known source assessments, local assessments with their export queue, and access tokens | `<MOSA_DT_CACHE_PATH>/mosa.sqlite3` |
| `MOSA_DT_CACHE_REFRESH_SECONDS` | How often the sync scheduler reads the project list, in whole seconds, at least 1; an unusable value falls back to the default. See [Sync scheduler](runtime.md#sync-scheduler) | `60` |
| `MOSA_SSVC_ENRICHMENT_ENABLED` | Fetch exploitation evidence for SSVC from the sources listed in `mosa/resources/ssvc-sources.json` over the network. Off with anything but `true`, `1`, or `yes` | `true` |
| `MOSA_SSVC_CACHE_PATH` | Cache of that evidence | `<MOSA_DT_CACHE_PATH>/ssvc_enrichment.sqlite3` |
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
| `MOSA_NON_COMPLIANT_LIFECYCLE` | Lifecycle for flagged approvals. Accepts `incomplete` or `open`. | `incomplete` |
| `MOSA_ASSESSMENT_STRICT_DT_CONFLICTS` | Perform live Dependency-Track conflict reads before accepting assessment saves | `false` |
| `MOSA_VERSION_FETCH_CONCURRENCY` | Parallel version fetch limit | `4` |
| `MOSA_ASSESSMENT_IO_CONCURRENCY` | Concurrent Dependency-Track assessment reads or writes per operation | `4` |
| `MOSA_ASSESSMENT_WRITE_MAX_ATTEMPTS` | Attempts for transient assessment-write timeouts, rate limits, and HTTP 5xx responses | `3` |
| `MOSA_GROUPED_VULN_TASK_TTL_SECONDS` | Completed/failed grouped-task idle retention | `900` |
| `MOSA_GROUPED_VULN_TASK_MAX_RETAINED` | Maximum completed/failed grouped tasks retained in process | `24` |
| `MOSA_GROUPED_VULN_SUMMARY_INDEX_PATH` | Persisted summary-index SQLite path | sibling of cache path |
| `MOSA_GROUPED_VULN_SUMMARY_INDEX_MAX_ENTRIES` | Maximum persisted summary indexes | `64` |
| `MOSA_GROUP_QUERY_WORKERS` | Dedicated grouped-search worker threads | `4` |
| `MOSA_GROUP_QUERY_MAX_PENDING` | Maximum grouped searches queued behind active workers | `8` |
| `MOSA_GROUP_QUERY_CACHE_ENTRIES` | Maximum cached filter combinations per grouped task | `32` |
| `MOSA_GROUP_QUERY_CACHE_BYTES` | Approximate per-task filtered-index and facet-cache budget | `8388608` |
| `MOSA_GROUP_BUILD_WORKERS` | Dedicated CPU workers for grouped snapshot/index construction | `2` |
| `MOSA_GROUP_BUILD_MAX_PENDING` | Group-build jobs admitted behind active build workers before async backpressure | `4` |
| `MOSA_GROUP_POSTPROCESS_WORKERS` | Dedicated workers for automatic-analysis planning after a snapshot completes | `1` |
| `MOSA_GROUP_POSTPROCESS_MAX_PENDING` | Post-processing jobs admitted behind active workers before async backpressure | `2` |
| `MOSA_GROUP_DETAIL_WORKERS` | Reserved workers for full vulnerability detail hydration | `2` |
| `MOSA_GROUP_DETAIL_MAX_PENDING` | Detail hydration jobs admitted before async backpressure | `8` |
| `TEAM_MAPPING_PATH` | Team mapping, organised by team ([format](assessment-model.md#team-mapping-and-analyser-guidance)) | `data/team_mapping.json` |
| `TEAM_GROUPS_PATH` | Nested team-group definitions | `data/team_groups.json` |
| `MOSA_BOOTSTRAP_SYSADMIN` | Operator-designated system administrator (exact OIDC subject) | unset |
| `USER_ROLES_PATH` | User directory keyed by OIDC subject | `data/user_roles.json` |
| `RESCORE_RULES_PATH` | CVSS transition rules | `data/rescore_rules.json` |

The settings screen and its upload routes validate a new version of these
files (and of `MOSA_AUTO_ANALYSIS_GUIDANCE_PATH`) before writing it, then
replace the file atomically: a rejected or interrupted write leaves the
previous file unchanged. An uploaded file is stored byte for byte.

## Backup

See [Backup and restore](backup-and-restore.md).

| Variable | Purpose | Default |
| :--- | :--- | :--- |
| `MOSA_BACKUP_PATH` | Directory for new instance dumps (`python -m mosa.backup export` without `--out`, and scheduled dumps); preferably on another disk | `data/backups` |
| `MOSA_BACKUP_INTERVAL_SECONDS` | Scheduled dumps in the backend: seconds between dumps; `0` turns them off, positive values below `3600` are raised to `3600` | `0` |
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
| `MOSA_DEV_DISABLE_AUTH` | Resolve local requests as `devuser` | `false` |
| `MOSA_FRONTEND_URL` | Public frontend base URL | `http://localhost:8000`; Compose: `http://localhost/mosa` |
| `MOSA_CONTEXT_PATH` | Application mount path | app `/`; Compose `/mosa` |
| `MOSA_HTTP_PORT` | Compose nginx host port | `80` |
| `MOSA_UVICORN_KEEP_ALIVE_SECONDS` | Backend upstream keep-alive timeout | `30` |
| `MOSA_EVENT_BUFFER_SIZE` | Events kept for clients that reconnect to `/api/events`; at least 100. See [Event channel](runtime.md#event-channel) | `2000` |
| `MOSA_EVENT_MAX_CONNECTIONS` | Open `/api/events` streams; more get `503`; at least 1 | `200` |
| `MOSA_EVENT_MAX_CONNECTIONS_PER_USER` | Open `/api/events` streams of one user; more get `429`; at least 1 | `20` |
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
| `MOSA_ARCHIVE_GIT_REMOTE` | Optional archive Git remote | empty |
| `MOSA_ARCHIVE_GIT_BRANCH` | Archive Git branch | `main` |
| `MOSA_ARCHIVE_GIT_AUTHOR_NAME` | Commit author name | `mosa Archive Bot` |
| `MOSA_ARCHIVE_GIT_AUTHOR_EMAIL` | Commit author email | `mosa-archive@example.invalid` |
| `MOSA_ARCHIVE_GIT_SSH_KEY_FILE` | SSH key inside Git helper | `/ssh/mosa_archive_deploy_key` |
| `MOSA_ARCHIVE_GIT_KNOWN_HOSTS_FILE` | Known-hosts file inside Git helper | `/ssh/known_hosts` |

## Threat Model And Code Analysis

| Variable | Purpose | Default |
| :--- | :--- | :--- |
| `MOSA_TMRESCORE_URL` | tmrescore/vscorer base URL | unset |
| `MOSA_TMRESCORE_TIMEOUT_SECONDS` | HTTP timeout before polling fallback | `180` |
| `MOSA_TMRESCORE_CACHE_PATH` | Cached proposal snapshots | `data/tmrescore_proposals.json` |
| `MOSA_TMRESCORE_TASK_TTL_SECONDS` | Completed/failed task retention | `3600` |
| `MOSA_CODE_ANALYSIS_URL` | Analyser base URL | unset; code analysis disabled |
| `MOSA_CODE_ANALYSIS_TIMEOUT_SECONDS` | Analyser HTTP timeout | `300` |
| `MOSA_CODE_ANALYSIS_STATUS_TIMEOUT_SECONDS` | Dashboard health/jobs timeout | `5` |
| `MOSA_CODE_ANALYSIS_DASHBOARD_CACHE_SECONDS` | Shared dashboard status snapshot lifetime | `3` |
| `MOSA_CODE_ANALYSIS_MODEL` | Analyser model hint | unset |
| `MOSA_CODE_ANALYSIS_LLM_BACKEND` | LLM backend hint | unset |
| `MOSA_CODE_ANALYSIS_LLM_PROVIDER` | LLM provider hint | unset |
| `MOSA_JIRA_CREATE_URL` | Jira create-screen URL | unset |
| `MOSA_ANALYSIS_QUEUE_CAPACITY` | Concurrent mosa queue items | `1` |
| `MOSA_ANALYSIS_QUEUE_MAX_PENDING` | Maximum pending mosa queue items before new submissions receive HTTP 429 | `1000` |
| `MOSA_ANALYSIS_QUEUE_TTL_SECONDS` | Completed/failed queue retention | `3600` |
| `MOSA_CODE_ANALYSIS_RESULTS_PATH` | Result/application SQLite store; also holds the code evidence agents add through MCP ([agent code evidence](analysis-integrations.md#agent-code-evidence)) | `data/code_analysis_results.sqlite` |
| `MOSA_CODE_ANALYSIS_RESULTS_MAX_RECORDS` | Maximum stored analyser results; agent code evidence is not counted or pruned | `2000` |
| `MOSA_CODE_ANALYSIS_RESULTS_RETENTION_DAYS` | Maximum analyser result age; `0` disables. Agent code evidence is kept | `0` |
| `MOSA_CODE_ANALYSIS_RESULTS_STORE_GUIDANCE` | Persist reviewer/follow-up guidance | `true` |
| `MOSA_CODE_ANALYSIS_RESULT_FRESHNESS_DAYS` | Maximum dedupe age; `0` uses fingerprints only | `0` |
| `MOSA_AUTO_CODE_ANALYSIS_ENABLED` | Enable automatic scans | `false` |
| `MOSA_AUTO_CODE_ANALYSIS_SWEEP_SECONDS` | Automatic sweep interval | `900` |
| `MOSA_AUTO_ANALYSIS_GUIDANCE_PATH` | Static component guidance | `data/auto_analysis_guidance.json` |

The analyser runs independently of mosa. Configure its repositories, model
backend, credentials, and concurrency in its own deployment; mosa's Compose
file and `.env.dist` configure only the HTTP integration above.

### User management

Set `MOSA_BOOTSTRAP_SYSADMIN` to the first administrator’s OIDC subject and restart mosa.
This operator grant stays active until the variable is removed. Under **Settings → User Roles**,
add identities by subject, assign teams, and grant reviewer and system administrator independently.
Reviewers approve assessments. Administrators manage users, team mappings, team groups,
rescore rules, analysis guidance and other users’ browser sessions.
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
