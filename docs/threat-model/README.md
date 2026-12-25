---
type: Report
title: mosa threat model
description: Production assumptions, trust boundaries, verified controls, and remaining exposure.
---

# mosa threat model

**Status** Current for the retirement of Agentyzer and vscorer and the introduction of workspace cleanup, supervised restore, post-update instance checks, and system statistics with configurable timers and scheduled database rebuilds. The system statistics change was reviewed 2026-12-20 against the branch source and isolated backend tests. Earlier parts were reviewed 2026-12-11 against the branch source, packaged Compose configuration and isolated backend tests. The workspace cleanup rule changed to a generic inventory after that review and has not been re-reviewed. Production ingress, host permissions, identities, external services and deployment-specific overrides were outside this review.

## Production baseline

Assume an unauthenticated Internet user can reach every listener, including the backend directly. Give no credit for a VPN, firewall, TLS terminator, trusted local network or private Git repository. Include enabled optional services, plaintext configurable endpoints, overprivileged service credentials, a remote build worker, publicly readable dumps and archives, and a writable share of the live data directory. These are review assumptions, not observations about a running installation. A public file share, for example, is an operator exposure path distinct from the HTTP routes mosa ships.

Include an operator attempting to enable the privileged development identity. Packaged startup now refuses that configuration. Retain the directly published HTTP backend and public file shares as adverse operator overrides. Keep application-enforced limits and fixed HTTPS feed URLs in the model. External provider internals remain out of scope; their exposed interfaces and the data crossing them are in scope.

## Scope and trust boundaries

| Boundary | Assets and operations crossing it |
| --- | --- |
| Browser or external MCP client → ingress → mosa | OIDC sessions authorize interactive work. Sysadmin and reviewer are independent capabilities. MCP bearer tokens can submit team drafts and evidence with analyst authority. Treat agent text, attachment names and content as untrusted. |
| mosa → independently operated services | The IdP establishes identity. When assessment email display is enabled, interactive sessions can resolve named user IDs to their recorded email in batches of up to 100. MCP-authored content resolves the token owner. Machine tokens cannot use the lookup. Only sysadmin sessions may list identities holding live-update streams. A separate sysadmin setting permits sending participants’ emails to Dependency-Track in assessment headers, where they can persist in audit history. Both email disclosures default to off. Operators can independently omit named MCP agents from exported attribution. The Dependency-Track service key reads portfolio data and exports decisions. Without an explicit API URL, its destination is the configured HTTPS frontend origin. The operator must route `/api/v1` there to the trusted Dependency-Track service. Public KEV, Vulnrichment and EPSS requests cross a separate boundary; the EPSS bulk feed is fetched daily and never carries deployment data. Its download follows at most one redirect, and only to the same host; any other target is refused. Packaged startup requires HTTPS for Dependency-Track and OIDC, including the public callback. Discovered OIDC endpoints are checked before use. The bundled public feed URLs use HTTPS. |
| mosa → operator-managed volume | Assessments, outbox, identities, rules, evidence and its attachments share the installation, with the timer overrides, rebuild policy and rebuild history. Workspace cleanup is an interactive sysadmin operation that can remove any file in the data directory this version does not use. The evidence database remains live. The volume and its backups contain sensitive review and identity data. |
| Operator → backup and restore | Online export snapshots state. Offline restore can replace it. Instance and export locks coordinate operations. Packaged deployments create daily dumps with seven-copy retention by default. Portable dumps rely on filesystem permissions and operator-managed encryption outside the host. |
| Optional archive publisher → Git remote | The publisher reads expanded project archives, encrypts them to the operator’s age public recipient and pushes ciphertext over host-verified SSH. This Git integration remains after removal of analyzer repository access. |
| Workspace → build worker → registry | Both Dockerfiles consume local inputs. The release workflow builds from the checkout using Buildah. Trust in a build worker differs from trust in the published runtime image. |
| OKF upstream and PyPI → CI worker | The [OKF check](../development.md#okf-validation) runs before application test setup. It fetches the validator over HTTPS from a pinned revision, checks its SHA-256, and requires hashes for the Python dependency. The mosa checkout step leaves no repository credentials in Git configuration for the validator. A compromised pinned dependency could execute code as the test worker. Upstream or registry outages can block the build gate. |

The browser and MCP client are outside the service boundary even on an internal network. Agentyzer, vscorer, their queues, analyzer clones and model-provider calls have no active application flow. Historical dumps may still contain their records. The threat-model proposal file and the analysis guidance setting are no longer read or written; workspace cleanup lists leftover copies of them with any other file this version does not use, for removal. The [archived analysis](../archive/threat-model-results/report.md) describes the earlier architecture.

## Findings after hardening

Priorities describe the original unmitigated impact under the public-production baseline.

| Original priority | Finding | Implemented control and remaining exposure |
| --- | --- | --- |
| Critical | Privileged development identity on a public API | Both packaged images reject the sign-in bypass at startup. Importing the ASGI application directly applies the same check. Source-based development launches remain an operator trust boundary. [Startup validation](../../mosa/production_security.py) |
| Critical | Publicly readable backups or writable live state | Packaged startup requires a private data directory; new state defaults to owner-only permissions. Git snapshots are encrypted before publication. A root-operated file share, access through the service account, separately configured directories, existing plaintext Git history or manually published dumps still require operator action. Restrict shares and repository access, encrypt dumps before transfer, keep the age identity offline and verify recovery. [Deployment](../deployment.md#compose) · [Backup and restore](../backup-and-restore.md) |
| Critical | Files of the server readable without sign-in | The route that serves the web application joined the request path to the frontend folder and refused only `..`, so an absolute path (`//etc/passwd`) returned any file the service account can read, the local database included. The resolved path must now lie inside the frontend folder. Releases v1.0.10 to v2.0.4 are affected. An instance that untrusted clients could reach needs its access logs checked, and its session key and other secrets stored in readable files replaced. [Frontend routes](../../mosa/frontend_routes.py) |
| High | Plaintext upstream credentials | The packaged app requires HTTPS frontend, OIDC authority and callback URLs and checks discovered OIDC endpoints. The Dependency-Track HTTP opt-in exposes the API key, assessment data and replies to interception and tampering if the upstream network is reachable. The archive publisher allows SSH only and pins its server through the supplied known-hosts file. Operators must control their trusted CAs, Git host pins and destination permissions. [Authentication](../../mosa/auth.py) · [Publisher](../../scripts/archive-publisher/publish.sh) |
| High | Public HTTP gateway | Compose binds nginx to IPv4 loopback; the app port is unpublished. The HTTPS public origin makes session cookies Secure. The operator supplies the TLS reverse proxy. Re-publishing the plaintext listener or giving external clients container-network access reintroduces transport exposure. [Compose](../../compose.yml) |
| High | Archive helper inherits unrelated credentials | Only archive-specific environment variables, its single deploy key, host pins, expanded archive input and publisher state are supplied. The age private key stays outside the helper. [Compose](../../compose.yml) |
| High | Unrestricted build context | Both application images use a root allowlist. The publisher builds from its own restricted subdirectory. A compromised builder can still see permitted source and build inputs. [Context rules](../../.dockerignore) |
| Low | Decision saved without a remediation reference | The [save use case](../../mosa/assessment_use_cases.py) checks the merged decision, including MCP submissions. Global can use current team tickets. Only a sysadmin can change the [requirement](../configuration.md#assessment-tickets). A nonblank reference does not establish that a real ticket exists. |
| Medium | Concurrent replacement during cleanup | Cleanup pins the reviewed inode, renames the entry into an owner-only directory on the same filesystem and verifies identity before unlinking. An unexpected replacement is retained for recovery. A process with mosa’s own filesystem privileges remains trusted. [Cleanup implementation](../../mosa/workspace_cleanup.py) |
| Medium | Maintenance changes instance state from a sysadmin session | Timer intervals and the rebuild policy are bounded by fixed minimum and maximum values, are saved for this instance only, and are not part of dumps. A rebuild runs one database at a time behind a single-run lock, needs free disk space of at least 110% of the file size, and records its outcome. VACUUM runs as one SQLite transaction, so an interrupted rebuild leaves the previous file in place. The statistics view shows file paths and row counts to system administrators only. [Maintenance](../../mosa/database_maintenance.py) |

A compromised sysadmin session can replace instance data and role assignments with a selected local backup. The session-only API accepts direct regular dump files in the backup directory. The supervisor pins the selected file, revalidates it, and quiesces the backend before journaled replacement. Its control database is private and outside the restored volume. A new packaged image verifies a backup before starting migrations. Legacy cold archives can contain token digests and rollback journals. Restrict read and write access to the backup directory. Insufficient backup space stops the upgrade. A writer with control of the data volume can alter both records and the local completeness baseline. Retain an independently protected pre-update dump.

## Stream and work limits

Reviewed 2026-12-12 against the [stream guard](../../mosa/event_routes.py)
and [admission limits](../../mosa/query_execution_services.py). Live events,
task progress and reviewer-only archive progress share global and per-user
connection accounting and periodically recheck access. The connected-user
directory includes these feeds. A role or session change can take effect
after a delay on an open connection. See [runtime limits](../runtime.md#event-channel).
Grouped queries bound both submitted jobs and [callers waiting for
admission](../runtime.md#runtime-behaviour). Arrival order limits repeated
overtaking within the waiting set. Per-user limits cover list and detail queries
across tasks and views, including admission waits. Builds and statistics
also share a per-user limit. Several users can still fill either pool. The single cache lookup thread shares
the submission limit. Both list and detail requests still pass the task
ownership check before lookup. Configuration and evidence changes can
turn repeated requests into expensive misses. Client view IDs partition
cancellation only. Snapshot and statistics jobs
share a process limit. [Memory admission and snapshot retention](../../mosa/grouped_vuln_task_services.py)
reduce pressure from distinct builds. Bounded dependency path requests also cap graph visits and report truncation. A single oversized build, simultaneous
starts or a hidden container limit can still exhaust memory. Distinct users
can still compete for those slots.
[Reviewer job admission](../../mosa/review_jobs.py) bounds archive and bulk
work per user and per process, including queueing and remote I/O. It
does not bound multipart parsing or the size of upstream responses.
Local saves use the [assessment event](../runtime.md#event-channel) after
refreshing snapshots. Overlapping index rebuilds check the snapshot generation
before publication. Authenticated event subscribers receive product names,
project identifiers, counts and origin. Treat these identifiers as visible
to other signed-in users. The event omits assessment text and author.
The [workflow checks](../validation.md) use synthetic data. Treat captured
reports, environment paths and failure artifacts as restricted working records.

## Upload resource limits

The [settings routes](../../mosa/settings_routes.py) bound JSON file reads.
[Archive imports](../../mosa/project_archive_routes.py) check the parsed
file size and copy it to storage in chunks before registering a preview.
The [archive reader](../../mosa/project_archive_reader.py) limits the
manifest and each version, streams checksums, and rejects duplicate or
unchecked version paths. A listing is informational. Checksums inside a
ZIP cannot establish its origin. Decoded objects can exceed their JSON size.
Exports use a private temporary ZIP and atomic replacement. Expansion
checks copied members against the in-memory export manifest before
publishing the tree.
Only the owner can apply a completed preview once. The worker checks
upload identity, size and modification time. Expiry removes unchanged
uploads tracked by this process. Keep the directory private because
a writer with filesystem access can race these checks.
Multipart parsing can spool files to disk before route authorization and
size checks. Restrict direct API access, cap request sizes and concurrent
uploads at ingress, and budget disk for both temporary and stored copies.
See [settings](../configuration.md) and [archives](../review-workflows.md#project-archives)
for application limits.

## Container diagnostics

Reviewed 2026-12-12 against the [HTTP middleware](../../mosa/main.py),
[request diagnostics](../../mosa/request_diagnostics.py),
[nginx template](../../nginx.conf.template) and [launcher](../../start.sh).
The operator controls container log access, forwarding and retention. Treat
logs as sensitive even when diagnostics use only server-generated IDs, route
templates, counts, timing, exception classes and status. Save and export
timings omit payloads and remote response messages. The same applies
to reviewer job events. Routine HTTP client URL logging is disabled.
The assessment editor no longer prints draft contents in debug mode. Proxy and application errors can still
include identifying details. Packaged access logs omit raw request targets,
including OIDC query parameters. External ingress logging remains an operator
responsibility. See [request diagnostics](../runtime.md#request-diagnostics).

Evidence package downloads read metadata, recorded uses and file versions
from one SQLite snapshot. This prevents a concurrent upload from changing
the ZIP contents after metadata is read. The manifest travels with the
files. For handoff, retain an independent digest in controlled storage
and reconcile the [assessment revision](../validation.md#w2-and-w5-evidence-handoff).
The assessment database and instance dumps hold pending evidence IDs,
finding IDs and team selections. [Recovery](../runtime.md#evidence-link-recovery)
uses local service access to finish committed writes, even after the original
session ends. Replay preserves the revision actor and time, refuses conflicting
attribution and never grants approval. Protect both stores and restore only
trusted instance backups. Missing evidence or unavailable storage can leave
links pending. The local [evidence audit](../backup-and-restore.md#audit-historical-evidence-links)
requires access to the dump. Protect its output, which identifies findings,
teams and evidence. The startup check stores counts and up to 20 examples
in the existing owner-only instance report. The sysadmin session and local
[backup CLI](../backup-and-restore.md#backup-panel-and-cli) read the same
report. Restrict access to the data volume and CLI output. No review text,
attachments or user identities are copied into the evidence summary.

Assessment writes check each finding under the database write lock, including
when a client sends only a partial set of revision numbers. Without a client
revision, the server can detect races during the request but cannot detect
an edit that predates its read. Approval also checks unwritten siblings.
Individual alias transfers check both revisions. Bulk writes skip stale
targets inside the write transaction and refresh only committed findings.

## Analysis evidence

On 2026-12-25, a code review found that the route of the web application served files outside its folder without sign-in. The finding was reproduced on local instances, directly and behind the shipped nginx configuration, and fixed; `tests/test_frontend_routes.py` covers it with and without a context path. The change adds no flow, so the model and its inventory are unchanged. Not done: no image build, no check of a deployment, and no review by a person.

The [executable model](model.py) uses OWASP pytm 1.3.1. The updated [inventory](findings.tsv) contains **517 rule matches across 76 distinct rules**. The model still includes externally re-exposed HTTP and storage, because neither Compose nor application code can enforce host network and sharing policy. Generic rules also match processes without a corresponding SOAP or LDAP input. Treat each match as a prompt to inspect a concrete boundary.

On 2026-12-18, the OKF workflow step verified the upstream SHA-256, installed
the hash-pinned PyYAML wheel from an empty cache, and passed conformance
validation in a local run. The hosted runner was outside that check.

On 2026-12-18, an OpenSSL handshake with a synthetic private CA confirmed
Dependency-Track trust through `REQUESTS_CA_BUNDLE`, override precedence,
and rejection of an untrusted CA and a hostname mismatch. Backend tests
confirmed packaged HTTP opt-in, custom ports, and rejection of URL credentials.

Both application images built with isolated release fixtures and build-only certificate trust. The full backend suite passed (2,357 tests and 175 subtests). Verification on disposable fixtures included an HTTPS OIDC round trip with a Secure session cookie, rejection of the packaged development bypass, unauthenticated 401 responses at both the backend and nginx, an SSH archive push, rejection of an HTTP Git remote, decryption and comparison of the archived file, exclusion of a synthetic application secret from the publisher’s resolved Compose environment, and exclusion of sensitive sentinel files from the build context. Backend tests cover authorization, restore, production settings and a concurrent cleanup replacement. Actual deployment TLS, file shares, remote ACLs and historical copies remain unverified.

From the repository root, regenerate the inventory and render the data-flow diagram locally:

```sh
uv run --script docs/threat-model/model.py > docs/threat-model/findings.tsv
uv run --script docs/threat-model/model.py --dfd | dot -Tsvg -o /tmp/mosa-threat-model.svg
uv run --frozen --group dev pytest -q --no-cov tests/test_system_timers.py tests/test_database_maintenance.py tests/test_system_routes.py tests/test_production_security.py tests/test_auth.py tests/test_access_tokens.py tests/test_mcp_server.py tests/test_code_evidence_routes.py tests/test_workspace_cleanup.py tests/test_backup_restore.py tests/test_ssvc_enrichment_services.py tests/test_epss_services.py tests/test_exploitation_statistics.py
```
