<p align="center"><img src="data/mosa-wordmark.svg" alt="mosa" width="240"></p>

# mosa

*Make sense of the stream.*

mosa is an open-source, MIT-licensed workspace for reviewing Dependency-Track
vulnerability findings across project versions. It brings evidence, team
assessments, and review history together so people can make consistent decisions
and see what needs attention next. mosa is built in the open for anyone who wants
a clearer, more approachable way to handle software vulnerability reviews.

By default, mosa connects to Dependency-Track at `/api/v1` on the configured frontend HTTPS origin. See [Dependency-Track transport](docs/configuration.md#dependency-track-transport) for separate API URLs, private CAs, and the HTTP opt-in.

Analysts and reviewers can add ticket tags in a fixed position beside the decision,
or immediately below it on narrow screens.
For **Not Affected**, Global places **Response** beside **Justification** when space permits.
**Exploitable**, **Resolved** and **In Triage** require tickets by default.
System administrators can choose the required decisions under [Settings → Behaviour → Assessment tickets](docs/configuration.md#assessment-tickets).
Unchecked decisions accept a blank ticket. Global shows inherited team tickets as locked tags.
Reviewers can add a separate reference, and need one only if a required
Global decision has no current team ticket.

Under **Settings → User roles → Assessment emails**, sysadmins can enable email display in mosa and email export to Dependency-Track independently. Both default to off. MCP assessments use the token owner’s email. Exports can replace the agent name with a generic MCP marker. The User roles page also lists users with an open live-update connection.

**Upgrading an existing installation?** The packaged container keeps seven daily backups and takes a separate backup before starting a new image. The backend upgrades existing Code Evidence databases during startup. Follow the [migration guide for packaged deployments](docs/migration.md).

![mosa review with the finding backlog, saved assessment rationale, and filtered statistics](docs/screenshots/project-view.png)

Dropdown lists open against their field and wrap long labels. Searchable selectors show a filter
for six or more options. Use the arrow keys and Enter to choose, or Escape to close.

The backlog search matches any listed CVE, component, team, assignee, or version within
its field. Different fields combine. For example, `component:openssl component:curl team:Core`
finds either library for Core. Bare CVE IDs also work as alternatives. Use quotes to
keep a phrase together, as in `assignee:"Alice Smith"`.
The Project versions filter combines exact releases and [numeric ranges](docs/review-workflows.md#project-version-ranges).

Filtered statistics show counts for Open, Incomplete, Ready for approval, and Assessed even when the Status dropdown is closed.

Grouped searches [wait briefly in arrival order](docs/runtime.md#runtime-behaviour) during bursts.
[Bulk](mosa/bulk_workflow_routes.py) and [archive](mosa/project_archive_routes.py) operations share a separate per-user and process limit.
Under load, cached pages can bypass the filtering backlog. Grouped list
and detail pages use direct JSON serialization. See the [HTTP measurements](docs/runtime.md#container-review-benchmark).
API requests carry timing and request IDs even during startup. For slow requests,
assessment saves, reviewer jobs, exports, conflicts and overload, see [container request diagnostics](docs/runtime.md#request-diagnostics).
The [threat model](docs/threat-model/README.md) covers trust boundaries, verified controls and remaining production risks. Session and SSVC evidence tokens use PyJWT with HS256, preserving existing signed tokens. Session validation also rejects issue times in the future.

See the [screen guide](docs/screens.md) for more screenshots and walkthroughs.

mosa replaces the former River identity and the product previously known as DTVP.
Product-owned interfaces now use mosa identifiers, including the `MOSA_*` variables,
`mosa` Python package and `/mosa` context path. This is a breaking rename: existing
installations, stored records, tokens, clients and archives are not compatible without
separate conversion. See [ADR 0017](docs/adr/0017-mosa-identity-and-identifier-rename.md).
The tagline, ecosystem schema, mascot and light/dark colours are defined in the
[mosa guide](docs/mosa-guide.md). Choose **System**, **Light**, or **Dark** from
the top-right account menu or sign-in screen; System follows the operating
system's current preference and the choice stays in this browser. Startup,
sign-in and application pages share a subtle spotlight background in that palette,
including the backend's standalone startup page. Its softened falloff and faint
dithering reduce colour banding.
Panels use consistent, reduced rounding, transparent corners, and soft drop
shadows. Nested panels have darker translucent fills and lighter shadows; see the
[colour schemes](docs/mosa-guide.md#colour-schemes). The account menu also has
a browser-persisted, off-by-default toggle for the ecosystem
background image. The interface supports English (UK), German, French and Spanish;
it starts with a supported browser language and saves manual choices in the browser.
System administrators can inspect and remove retired integration files under [Settings → Workspace cleanup](docs/configuration.md#workspace-cleanup). **Settings → System** shows the background timers and local databases, lets sysadmins change timer intervals, and schedules `VACUUM` rebuilds; see [System statistics](docs/configuration.md#system-statistics-and-maintenance).
**My profile** shows your SSO identity and roles, lets you upload a picture, and lets you choose personal backlog team defaults.
The menu contains user controls, application navigation, and
**About mosa**. Its two tabs show release notes and the product overview,
including optional release highlight posts with screenshots above the
automatically generated change list, project links, SBOMs, Melo, and the
ecosystem illustration. A rendered ecosystem landscape can be shown at the
bottom of the application canvas.
The interface and wordmark use self-hosted Manrope with a shared type scale for
dense annotations, labels, card metadata, body text and headings. Its WOFF2
subsets live in `frontend/src/assets/fonts/` and bundle with the frontend; the
licence ships at
`frontend/public/fonts/OFL.txt`.
Direct [version lookups](docs/runtime.md#versions-of-local-backends) use an indexed UUID, backfilled on first lookup.
Historical SQL migrations retain their original checksums; see the
[migration policy](docs/development.md#sqlite-migrations).
Dependency diagrams use consistently sized components in a bounded, scrollable view
([Screen guide](docs/screens.md)).

[Main repository](https://git.baer.one/phbaer/dtvp/) ·
[GitHub mirror](https://github.com/phbaer/dtvp/)

- [User management](docs/configuration.md#user-management) with [access for assigned users only](docs/configuration.md#who-may-use-mosa): signing in does not grant access, sysadmins grant or block users or grant groups from the identity provider, and every change is recorded. It has automatic SSO registration, a live user directory grouped into OIDC-managed and preconfigured users and filterable by role, team, and sign-in status, independent reviewer and system administrator permissions and optional team defaults for the review backlog. [Settings](docs/screens.md#settings) includes searchable team group cards, compact team and group multi-select dropdowns and a CVSS rule editor with named metrics and values.
- Team and global assessments, CVSS rescoring, the analysis response, SSVC prioritization, and exploitation evidence.
- [Direct project review safeguards](docs/adr/0034-direct-project-assessment-integrity.md) tie approval to the scanned inventory, expose SBOM and matching gaps, and limit automated uploads to their assigned root.
- Project check reports refresh by version with up to four concurrent reads.
- Only open cards track viewport changes. Reviewer cards check for available repairs when opened.
- Bulk assessment repair, audit-backed recovery, and [project archive import/export](docs/review-workflows.md#project-archives) for Dependency-Track and direct projects, with streamed upload storage, incremental ZIP export and version-by-version import. Each successful import preview can be applied once.
- An assessment cleanup for inconsistent vulnerabilities: keep one version of
  the assessment for selected findings, or clear stray ones and blocks of
  teams that no longer exist, with a preview before saving
  ([Import and export](docs/import-export.md#cleaning-up-an-inconsistent-assessment)).
- Optional access for AI agents: personal access tokens and an MCP endpoint to
  read vulnerabilities, draft team assessments (including justification) that
  stay pending review, and add code evidence that a person reviews alongside the affected findings.
- Local-first: mosa imports from Dependency-Track, works on its own database,
  which is the record for assessments, and exports them back automatically or
  on request. With `MOSA_EXPORT_MODE=disabled`, mosa marks Dependency-Track
  as read-only in the UI and keeps assessment changes queued locally.
  Synchronization writes versioned [match results](docs/runtime.md#matching-capacity)
  to SQLite. Advisory changes trigger new scans only for affected inputs
  when the inventory, matcher and feed coverage remain stable. Managed reviews
  wait for a current match. Check reports use the latest imported findings. Direct and managed feed-only assessments commit with their history
  in one transaction. Only changes requiring delivery enter the outbox.
  [ADR 0035](docs/adr/0035-sqlite-project-matches.md) covers ownership and recovery.
  See [export modes](docs/import-export.md#export).
  Export removes characters Dependency-Track rejects, including invisible word
  joiners, while preserving local assessment text. Conflict checks use that same
  representation. Failed exports include the
  source's rejection details; see [failing exports](docs/import-export.md#when-exports-fail).
  Manual exports retry immediately unless a project is being synchronized;
  those entries are reported as waiting rather than as fresh failures.
  Findings Dependency-Track stops reporting are kept as gone, with a reason, once its
  analysis of a BOM upload finished; the assessment of a replaced component is
  carried over to its successor, pending review.
- MCP drafts validate every argument and can select supporting evidence for their team; evidence packages include readable, printable appendices.
- [Standalone assessment rationale](docs/adr/0018-standalone-assessments-and-supporting-evidence.md), internal evidence associations, versioned supporting files and downloadable evidence packages.
  You can save the removal of supporting evidence without rewriting the rationale.
  Each evidence ZIP captures the report, file versions and use history in one database snapshot.
  mosa [retries incomplete evidence links](docs/runtime.md#evidence-link-recovery)
  after a restart and during operation. Pending links survive instance backups.
  Reconcile the saved revision [before handoff](docs/validation.md#w2-and-w5-evidence-handoff).
- Mock services for local development and testing.

[Quick start](#quick-start) · [Deployment](#docker-deployment) ·
[Commands](#command-reference) · [Review workflow](#review-workflow) ·
[Architecture](#repository-and-architecture) · [Documentation](#documentation)

## Quick Start

Renovate opens dependency update PRs and merges them after CI passes. The dependency rules preserve the Vue type-checker and Forgejo artifact-upload compatibility ranges. TypeScript 7 currently fails in vue-tsc. Frontend minimatch and glob overrides use patched releases for the test tooling; reevaluate them when upstream dependencies update.

Requirements: Python 3.14+, `uv`, `npm`, `pm2`, and Node.js 26 LTS or a newer
supported Node.js release (24.15+ still works).

```bash
uv sync --dev
cd frontend
npm ci --include=optional
cd ..
pm2 start ecosystem.config.js --update-env
```

| Service | URL |
| :--- | :--- |
| Frontend | http://localhost:5173 |
| Backend API | http://localhost:8000/api/startup (readiness; every other `/api` route needs a sign-in) |
| Mock Dependency-Track | http://localhost:8081 |

In the local mock stack, choose **Continue as system administrator** to manage users in Settings.
Signing in does not grant access, so the local stack grants the mock sign-in's `analyst`
and `reviewer` before the backend starts; **Continue as a new user** waits for access
([details](test_setup/README.md#run-the-local-mock-stack)).
Open `/login`, choose **Sign in with SSO**, then **Continue as reviewer** on the
mock Dependency-Track page. Inspect services with `pm2 list` or `pm2 logs`.
In **Vulnerable Project**, search for `CVE-2021-25395 CVE-2021-1879 CVE-2023-24709 CVE-2024-45306 CVE-2025-31055 CVE-2019-1069` with lifecycle filters cleared to
see [three completed approval examples](test_setup/README.md#approval-examples) and [three MCP assessment examples](test_setup/README.md#mcp-assessment-examples).
Add [sample code evidence](test_setup/README.md#code-evidence-example) to inspect an InventoryTeam call path in **Code Evidence**.
Stop the stack with:

```bash
pm2 delete mock-dt mosa-backend mosa-frontend
```

In VS Code, install the Python extension, open **Run and Debug**, select
**mosa: Play locally**, and press **F5**. This starts the Dependency-Track
mock, a debuggable backend, and the frontend. Open
http://localhost:5173/login; stop the compound with **Shift+F5**.
To load a large synthetic project instead, select **mosa: Play locally (workload)**
([synthetic workloads](test_setup/README.md#synthetic-workloads)).

For separate backend/frontend processes and authentication overrides, see
[Development and testing](docs/development.md).

## Docker Deployment

```bash
cp .env.dist .env
# Configure .env before starting services.
docker compose up -d
```

Set the Dependency-Track API URL/key, public frontend URL, OIDC settings, and
`MOSA_SESSION_SECRET_KEY`: at least 32 random bytes, for example from
`openssl rand -base64 48`. mosa refuses to start without such a key; see
[Deployment](docs/deployment.md) for the file-based alternative. Compose
serves mosa under `/mosa` by default; `MOSA_HTTP_PORT` controls the host port.
Frontend scripts, styles, images, and fonts load from that same context path.
Persistent data lives in `./data`; run one mosa process per data directory,
which an instance lock enforces. Sign-ins expire after at most 12 hours without use
and one week in total, logout ends all of a user's sessions, and system administrators can
revoke a user's sessions; see [Deployment](docs/deployment.md).
Compose connects to an external Dependency-Track deployment. For local testing, the mock supports the 4.x and 5.x APIs used by mosa. Choose the version with `MOSA_MOCK_DT_MAJOR=4` (default) or `5`.

See [Deployment](docs/deployment.md) for networking, authentication, runtime
checks, and release details, and [Configuration](docs/configuration.md) for
all environment variables.

## Command Reference

Use `uv` from the repository root for Python/backend work and `npm` from
`frontend/` for frontend work.

| Task | Command |
| :--- | :--- |
| Render and open the mosa introduction presentation | VS Code **Run and Debug → mosa: Presentation**, or `./scripts/present-mosa.sh` (requires Quarto) |
| [Upload an SBOM to a direct project from CI](docs/ci-upload.md) | `mosa-upload bom.cdx.json` (Linux and Windows), or the workflow action `actions/upload-sbom` |
| Test `mosa-upload` (Go) | `cd cli/mosa-upload && go test ./...` |
| Build `mosa-upload` for every system and test it against the upload route | `sh cli/mosa-upload/build.sh VERSION dist/cli`, then `MOSA_UPLOAD_BINARY=$PWD/dist/cli/mosa-upload_linux_amd64 uv run pytest tests/test_mosa_upload_cli.py` |
| Run mosa Python tests | `uv run pytest` |
| Run a focused backend test | `uv run pytest -q tests/test_query_execution_services.py` |
| Generate backend coverage as in CI | `uv run pytest --cov=. --cov-report=term-missing --cov-report=html` |
| Run frontend unit tests | `cd frontend && npm run test:unit -- --run` |
| Run focused frontend tests | `cd frontend && npm run test:unit -- --run ProjectView` |
| Build the frontend | `cd frontend && npm run build` |
| Run [targeted review workflows](docs/validation.md#automated-checks) | `uv run --frozen python scripts/validate_workflows.py` (add `--workflow W3` for review only, `--docker` for the cached browser image) |
| Run browser tests | `cd frontend && npm run test:ui` (CI concurrency and timeouts: [development guide](docs/development.md#toolchain-and-ci)) |
| Run real-stack browser tests locally | [Start the integration mocks](docs/development.md#split-backend-and-frontend), then `cd frontend && npm run test:ui:real-stack` |
| Capture documentation screenshots in Chromium | `cd frontend && npm run test:ui:docs` |
| [Benchmark HTTP review in Docker (add `--mixed` for archive and bulk work or `--profile` for timings)](docs/runtime.md#container-review-benchmark) | `uv run python scripts/benchmark_container.py --users 4` |
| [Benchmark concurrent review](docs/runtime.md#mixed-review-benchmark) | `uv run python scripts/benchmark_mixed_review.py --rounds 20` |
| [Benchmark product size](docs/runtime.md#product-size-benchmark) | `uv run python scripts/benchmark_product.py --components 100000 --findings 50000` |
| Benchmark grouped queries | `uv run python scripts/benchmark_group_queries.py` |
| Benchmark the assessment record | `uv run python scripts/benchmark_assessment_store.py --assessments 50000` |
| [Summarize a synthetic workload bundle](test_setup/README.md#inspect-a-bundle) | `uv run python test_setup/mock_workload.py summarize test_setup/workloads/heavy` |
| Back up the instance (online) | `uv run python -m mosa.backup export` |
| Check a dump | `uv run python -m mosa.backup verify FILE` (`--deep` also stages it; `inspect FILE` reads only the manifest) |
| Delete old dumps | `uv run python -m mosa.backup prune data/backups --keep 7` |
| View available backups and latest [evidence history check](docs/backup-and-restore.md#backup-panel-and-cli) | **Settings → Backup and restore** or `uv run python -m mosa.backup inventory` |
| Verify the running instance after an update | **Settings → Backup and restore** or `uv run python -m mosa.backup check-instance --against FILE` |
| Restore and restart the packaged instance | **Settings → Backup and restore** or [supervised CLI restore](docs/backup-and-restore.md#supervised-restore) |
| Restore a dump (backend stopped) | `uv run python -m mosa.backup restore FILE --dry-run`, then without `--dry-run`; `recover --resume\|--abort` after an interruption |

Frontend library specs run in Node by default. Add `// @vitest-environment jsdom`
to a library spec that needs browser APIs. Component and page tests run in jsdom with Vue and i18n.

PR CI runs both browser suites on Chromium and Firefox. WebKit (the engine used by Safari)
runs on pushes to main and nightly; see the [development guide](docs/development.md#toolchain-and-ci).
The regular suite uses mocked API responses. The integration suite signs in through
mock SSO and checks project access against a real mosa backend.
CI's Playwright image must
match the version in `frontend/package-lock.json`. See
[Development and testing](docs/development.md) for test fixtures, toolchain
constraints, and CI conventions.

## Review Workflow

1. Search for a project on the dashboard and open it to review vulnerabilities
   across its versions. Enter a CVE to open it directly in the selected project.
2. Filter by lifecycle, team, component, version, or evidence; open a finding
   for context and assessment details. The assessment sidebar groups reported
   components by product version. Each row shows the team's saved decision or
   **Not assessed**. Global shows the saved finding decisions across all teams.
   Long team-mapping lists show a compact preview with expandable details.
   Resizing the screen keeps the selected team and unsaved assessment fields.
   The advisory uses labelled icons and hover explanations.
   Combined decisions use the [shared assessment order](docs/assessment-model.md#the-global-decision),
   with False positive the least concerning completed outcome.
   The project toolbar’s **History** reopens recently viewed or changed vulnerabilities, including
   findings hidden by the current filters. See [Recent activity](docs/review-workflows.md#recent-activity).
   Use **Changes requested** for assessments a reviewer returned to a team.
3. Record team assessments, optionally using earlier team assessments and MCP evidence. Reviewers approve global decisions
   and adjust CVSS scores. Switching team tabs preserves unsaved assessment fields
   within the same vulnerability group. [Automatic rescoring](docs/assessment-model.md)
   skips incomplete base vectors and mismatched CVSS versions.
   **Reset to Original** removes saved rescoring on
   the next Global save, including a rescore identical to the source vector;
   **Clear Global assessment…** clears Global fields and Awaiting review
   while keeping all team assessments, even without a saved General block;
   a [team overview](docs/screens.md#team-overview)
   beside the Global decision shows coverage, decisions and review status. Select a team for its rationale. Teams
   without their own assessment are identified as using Global when it covers
   them. A team summary can fill the Global draft when it differs. A save never drops another team's assessment; a
   block it leaves out is kept as historical, and a team's historical block
   stays beside its new assessment. Reviewers can [request changes to a
   team assessment](docs/review-workflows.md#requesting-changes) with a
   rationale. The team's technical decision stays visible while approval
   waits for its resubmission. Switching tasks or vulnerabilities closes
   the change request dialog.
4. Use **Bulk Changes** to reopen non-compliant approvals, apply automatic assessments, run the combined
   repair (synchronization, former-team assessments kept as historical, CVSS
   restore, the SSVC record and response the findings agree on, rescoring), or restore lost team assessments from a
   Dependency-Track export as historical blocks; use archives to export and
   restore project data. Bulk Changes looks at the whole project unless you
   set list filters yourself; its scope line shows and switches it. Reviewers
   run the same repair for one vulnerability with **Repair…** on its card.
   A bulk apply skips findings edited since preview and reports how many
   changed. Other eligible findings still commit. An individual alias transfer
   requires both the source and destination revisions to remain current.

| Lifecycle | Meaning |
| :--- | :--- |
| **Open** | No assessment started |
| **Incomplete** | Required team or finding coverage is missing |
| **Conflicting** | Assessment data disagrees or needs repair |
| **Ready for approval** | Only the reviewer's approval is left, including a pending Global decision that covers teams without their own assessment |
| **Assessed** | Complete with no pending approval; includes legacy assessments |

The list shows **Review needed** for submitted work and incomplete assessments
with an existing decision, and names missing team assessments separately.
**Ready for approval** requires complete coverage. Explicit approval records
the reviewer and approval time separately from the original assessor/date.
By default, the card and the affected team tabs show **Non-compliant** when the
final reviewer authored a team decision they approved. When there are no team
decisions, the same rule applies to the Global assessment and its tab. The
approval succeeds. In the sidebar, select **Flags → Non-compliant** to find flagged approvals.
Selecting multiple flags matches any of them within the selected statuses. MCP
vulnerability search accepts the same selection, for example `flags=["NON_COMPLIANT", "KEV"]`.
The corner badge appears only when the assessment is complete across
all findings and scopes. It shows a green check for compliant assessments and a yellow
flag for non-compliant ones. Flagged vulnerabilities appear as **Incomplete** by default. Set
`MOSA_NON_COMPLIANT_LIFECYCLE=open` to show them as **Open**. Configure flagging with `MOSA_FLAG_SELF_APPROVED_ASSESSMENTS`.
Approval uses an inline confirmation: review the Global decision and scope,
then confirm after a short pause. Edits cancel confirmation; stale revisions
require a fresh review. For findings without a client revision, mosa checks
for changes since the server read them during the save. [Workflow W4](docs/validation.md#automated-checks)
covers concurrent saves and approval conflicts. Switching tasks or
vulnerabilities cancels an open save preview. **Use worst for Global** only
fills the draft; **Save draft** remains separate.
On desktop, detail tabs share a row with equal-height action buttons. **More actions** sits at the right edge.
The **History** tab shows previous approvers and recorded withdrawal reasons.
Carried-forward approvals do not appear as new sign-offs at the history cutoff.
If a revision shows pending evidence links, use **Reload history** after
[automatic recovery](docs/runtime.md#evidence-link-recovery) and check the
associations before handoff. Operators can [audit historical evidence links](docs/backup-and-restore.md#audit-historical-evidence-links)
in an instance dump, including revisions outside the History window. This
optional check is outside the [validation baseline](docs/validation.md#w2-and-w5-evidence-handoff).
Above the tabs’ content, **Needs attention** gives priority to approval blockers
and requested changes. A reopened assessment shows what changed, who changed it,
and when. **More filters** finds reopened assessments by reason.
See [reopened assessments](docs/review-workflows.md#reopened-assessments) and
[assessment history](docs/import-export.md#history).

Use the clear button in the selected assessment editor to remove a saved Global or
team assessment. Clearing Global leaves the team verdicts available.

Without a reviewer's Global decision, the decision is derived: the worst team
assessment ([the Global decision](docs/assessment-model.md#the-global-decision)).
The exact rules, their order, the API values and who resolves each state are
in the [lifecycle decision table](docs/assessment-model.md#lifecycle-decision-table)
([ADR 0014](docs/adr/0014-lifecycle-decision-table.md)).

**Quick views** cover the common jobs: **Needs my assessment** (Open and
Incomplete, including Conflicting; with teams selected, their assessment is
missing), **Awaiting review** (every assessment submitted and not yet approved,
including a team's submission while other teams are still open, and proposals
saved pending review; `awaiting_review=true`), **Conflicting**, **New findings**
and **All**. Analysts start with Needs my assessment, reviewers with Awaiting review.
When nothing matches, **Clear filters** shows all findings. **Reset** returns
to the saved or role default, which may have no matches.
Untouched defaults follow role changes; custom status choices stay selected.
Conflicting findings retain their badge and require repair before approval;
**Clean up…** on the banner makes the findings agree.
After an approval or save the list refreshes in place; when the selected
vulnerability leaves it, the next one is selected
([stable list](docs/screens.md#stable-list)).

Select one or more **Teams** to enable **Assessment for selected teams**:
**Not recorded** finds a missing assessment among responsible selected teams;
**Recorded** requires all responsible selected teams to have an assessment
(including pending approval, or a recorded Global decision that covers them); **Any** adds no restriction. Analysts start with
Not recorded when selecting their first team; reviewers start with Any.
Clearing teams removes this restriction. Status choices remain unchanged.

Plain search still matches team names, without selecting teams. `team:` tokens
resolve to visible team selections; ambiguous matches require a choice.
The sort menu uses the full filter-panel width. Use the direction button above it to switch between ascending and descending order.
**Sort by → Affected component name** orders vulnerabilities by their alphabetically first affected library, ignoring case.

**Sort by → Exploitation (KEV, EPSS)** is the default. It lists groups that CISA KEV lists first, then by the highest FIRST EPSS score of the group's CVEs (a group without a score counts as 0.05), then by rescored CVSS. Each card and row shows the EPSS percentile of the group's highest-scoring CVE as "top N%" (its rank among all scored CVEs), with the 30-day probability after it. Both sources are downloaded and cached by the backend; see [assessment model](docs/assessment-model.md) and [ADR 0036](docs/adr/0036-exploitation-order.md). Each user can choose their own default in **Profile → Default project sort**; it is kept in that browser, and a sort in a saved view or in a link still wins.
Status, Flags and Analysis state each have a collapsible multi-select with option counts and colour markers matching the vulnerability card labels.
Filters combine with AND across categories and OR within a category. Option
counts exclude their own category; result totals and bulk actions include all
filters. **Flags → MCP assessments** selects vulnerabilities with an active team assessment
submitted through MCP, including approved assessments; combine it with
the **Awaiting review** quick view for pending submissions. It persists in URLs and saved views
and applies to Bulk Changes. Specialist controls live under **More filters**. Selections persist in shared URLs (retired parameters of saved links are
mapped; see [filters](docs/review-workflows.md#project-review)); Reset returns
to the default view. Legacy assessments retain a **Legacy** badge.

The **Cutoff** lists what was known by a date (`cutoff=YYYY-MM-DD`, or rolling
`<N>d`) or within an inclusive date range (`cutoff_start` and `cutoff_end`) on
one of two dates (`cutoff_basis`): **Published (premarket)**, the
earliest publication of the vulnerability and its aliases, for scoping a
release or submission; or **First attributed (postmarket)**, the earliest
Dependency-Track attribution to the component in any version of the project,
since when monitoring knows of it. Undated findings stay listed and are
counted. A cutoff is a planning aid, not a compliance boundary
([details and the FDA guidance](docs/review-workflows.md#cutoff-and-the-fda-guidance)).
It replaces the attribution-age filter.
The cutoff picker accepts typed dates in `DD/MM/YYYY` or `YYYY-MM-DD` format, including both ends of a range. Month and year selectors jump directly within the calendar.
**Views** in the filter sidebar saves filter states as personal or (reviewers)
shared views with a short link `/v/<code>`, sets my default per project or for
all projects and role defaults; unsaved filters are shared as the full URL; a
project opened without filters shows the default view
([saved views](docs/review-workflows.md#saved-views-and-short-links),
[ADR 0015](docs/adr/0015-saved-views-cutoff-and-short-links.md)).
Combined Team and Version selections require team ownership in one of the
selected project versions; ownership in another release does not match.

Team Open/Assessed statistics and the **Assessment for selected teams** filter
follow one rule ([per-team status](docs/assessment-model.md#per-team-status)):
each team's recorded assessment, including pending approval, and a recorded
Global decision or a closed vulnerability counts for every assigned team,
even when team documentation is incomplete. Approve is offered only for
Ready for approval; the card says what is missing otherwise. Group totals count each finding once and remain
Open while an unclosed finding has a responsible member without an assessment.
With a version filter, team and group breakdowns include only owners in those
releases. Team selections restrict these breakdowns to selected teams and their
containing groups. The `*` fallback uses its configured team name (for example Unknown)
and that team's recorded assessments. Older summary caches are rebuilt when
assessment metadata changes.
Statistics include donut charts with counts and percentages for severity,
analysis states, and selectable team/group coverage. Project-review charts
follow the current filters; the standalone Statistics page uses its project/ID scope. The exploitation section counts KEV-listed groups and EPSS scores, with the status of each source.

The team mapping is organised by team: each team lists its aliases, the
projects it owns (by project ID; a direct project is `direct:<name>`) and component selectors (`name`,
`group:name`, `purl::…`, `project:<project>::<selector>`); one team owns the
catch-all `*` ([ADR 0012](docs/adr/0012-team-centric-mapping.md),
[format](docs/assessment-model.md#team-mapping)). A
mapped component takes precedence over its mapped ancestors, even across
alternate dependency paths; independent owners can both appear; a project's
team owns what no component entry owns. Settings → Team Mapping opens on the
unowned findings from a background report, with views for the projects and
their BOM trees (each node's owner, including unsaved changes), the teams and
the checks (with inline fixes); a save bar reviews, discards or saves the
draft ([screen](docs/screens.md#settings-team-mapping)). The backend's
resolved finding tags drive the list and detail views. Mapping edits rerun the
project query so both views use the same ownership.

List cards place the affected library and **Product components** in two compact
rows with aligned icons. During review, the backlog shows these details beside
the opened card. When the backlog is hidden on narrow screens or in full-screen
review, a compact strip below the card header keeps the scope available.
Product components come from the explicit team mappings that own the affected
libraries, without opening dependency trees. Separate
**Product component** and **Affected component** name filters are available in
the sidebar and MCP (`product_component` and `component`); shared URLs, saved
views, and filtered bulk actions keep both. Project and catch-all ownership
do not imply a mapped product component. While filters update, the current list
and distribution charts stay visible. A thin progress bar at the top of the
screen appears for slower filter requests. Repeating a filter with identical results keeps the list and scroll position.
Cards entering or leaving the results fade briefly when motion is enabled.

Vulnerability cards use aligned **Status**, **Effective verdict**, **Flags**,
**Original severity**, and **Current severity** fields. Wide list cards show
all five fields in one row. The compact list keeps
original and current severity in the same column across rows; workflow signals
such as **Needs analysis** and **Review needed**, plus CISA KEV, occupy a
separate Flags field. A labelled left rail follows saved rescored severity,
falling back to the original. The expanded card uses its available pane width
for the same five fields. Its assessment header uses the shared dialog styling,
with the advisory title beneath the finding ID and controls on the right.
The source and finding counts align with the controls’ right edge. When the
metrics move below the title, they span the header. The green completion
corner appears only in the backlog.
Opening a finding link from a fresh page keeps that finding selected while the list loads.
**Back to findings** returns keyboard focus to the finding ID as soon as its row
is available, while the list restores its scroll position. Team tags stay at the
footer's left; publication and first-detected ages, findings (including new
findings), and affected-version counts stay together at the right. At narrow
widths, the cells and footer reflow without changing the comparison order.

Opening a finding keeps the filtered backlog beside its [review workspace](docs/screens.md#assessment-workspace) on desktop. On narrow screens the finding takes the available width.
**Context** puts the saved Global and team decisions, rationale, affected scope,
and previous approvers together. **Needs attention** gives blockers and reopening
reasons in priority order. **Assessment** pairs the selected editor with its
supporting decisions. **Code Evidence** and **History** open separately.
Previous and Next follow the filtered list order. Wide screens show statistics for the filtered findings on the right.

After an upgrade mosa shows [what's new](docs/screens.md#whats-new) since the
version a user last saw: a large dialog for a new major version, a small one
otherwise. The **What's new** tab in About mosa opens the complete release list.

See [Assessment model](docs/assessment-model.md) for exact state, ownership,
SSVC, and evidence rules; [Review workflows](docs/review-workflows.md) for
filtering, editing, bulk operations, and archives; or the
[screen guide](docs/screens.md) for UI examples.

The implemented list and expanded-card layout is documented in the
[vulnerability card layout specification](docs/vulnerability-card-layout.md).

## Repository And Architecture

```text
Browser → Vue SPA → FastAPI → Dependency-Track + local database/outbox
AI agent → MCP endpoint (access token) ┘ same assessment rules as the browser;
                                          code evidence is stored, never applied
```

| Path | Purpose |
| :--- | :--- |
| `mosa/` | Backend routes, domain logic, integrations, and migrations |
| `frontend/` | Vue pages, components, API client, and browser tests |
| `test_setup/` | Mock Dependency-Track and SSO |
| `tests/` | Backend tests |
| `data/` | Local mappings, rules, database, and archives |
| `openapi/` | Integration API specifications |
| `docs/` | Detailed guides, references, diagrams, and screenshots |
| `skills/` | Agent entry points that route back to this README |

[Per-user limits](docs/runtime.md#runtime-behaviour) keep one signed-in
user from filling a multi-slot query or project build queue across tabs.
Completed snapshots share a configurable retention budget. On containers with a visible cgroup v2 memory limit, new project jobs back off under memory pressure.
Dependency and alias chains use iterative traversal. Complex dependency walks can return a truncated result.
Grouped tasks serve filtered summary windows and hydrate full details on demand.
Summary builds reuse parsed assessments and restore metadata, and calculate approval scopes once per group.
Cutoff dates and alias selection use linear passes through the findings and aliases.
Searches share evidence and flag totals until the snapshot or evidence revision changes.
After a save, the next search reuses unchanged rows and rebuilds counts from a consistent snapshot.
Assessment saves commit to SQLite without copying the entire pending queue.
A [per-project gate](mosa/project_exchange.py) coordinates findings reads
with outbox exports to Dependency-Track in the background, or on request in manual export mode. The
background refresh of open projects also reads the affected version ranges of
their vulnerabilities, from which the CycloneDX VDR derives a recommendation;
an export itself only reads the local database. Task registries are process-local: the supplied deployment
uses one backend worker; horizontal scaling requires shared task storage.

[Runtime and capacity](docs/runtime.md) documents the modules responsible for review scope, caching,
concurrency, access boundaries, benchmarks, and sizing guidance.
[ADR 0004](docs/adr/0004-background-sync-and-event-stream.md) (accepted, in
progress) moves every Dependency-Track read into a background scheduler and
announces changes to clients on one event stream. The stream exists:
`GET /api/events` tells clients about project-list, assessment, export,
cache-refresh, and Dependency-Track state changes
([Event channel](docs/runtime.md#event-channel)). Local assessment saves
notify connected clients after refreshing the open project snapshots.
Every read of a project
version is recorded in its sync state, with content digests:
`GET /api/sync/versions?product=&changed_since=` and `GET /api/sync/status`
([Sync state](docs/runtime.md#sync-state)). The browser announces the
products its tabs show with `PUT /api/events/interest`
([Product interest](docs/runtime.md#product-interest)). A sync scheduler
reads Dependency-Track in the background, and only while mosa is in use: a
version once, then on its change signals, a request, or when it is opened and
was last read longer ago than the safety interval. Without users it reads
only what the export and explicit requests need. All of it runs within one
request budget shared with the export
([Sync scheduler](docs/runtime.md#sync-scheduler)). The same scheduler
follows the versions of direct projects, read from mosa's own uploads
without that budget
([Versions of local backends](docs/runtime.md#versions-of-local-backends)).
Reviewers can request a
read now (`POST /api/sync/requests`), ask the source to analyse again
(`POST /api/sync/analysis-requests`) and export now, from the project view's
Sync menu ([Manual requests](docs/runtime.md#manual-requests)).

## Documentation

The [OKF index](docs/index.md) covers the documentation under `docs/`.
See [OKF validation](docs/development.md#okf-validation) for the CI check.

| Guide | Contents |
| :--- | :--- |
| [Assessment model](docs/assessment-model.md) | Lifecycle rules, team ownership, SSVC, original severity, and official evidence |
| [Device cybersecurity review assurance](docs/validation.md) | Proposed EU and US quality assessment, [site checks and test coverage](docs/validation.md#coverage-and-independent-checks), reproducible workflow checks and [future SBOM intake and matching](docs/validation.md#future-sbom-intake-and-matching) |
| [Review workflows](docs/review-workflows.md) | Search, filters, assessments, gone findings, bulk changes, and project archives |
| [Runtime and capacity](docs/runtime.md) | Module map, background tasks, caching, concurrency, and backend performance regression checks with CI timing reports |
| [Development and testing](docs/development.md) | Separate processes, test guidance, toolchain constraints, and CI |
| [Migration guide](docs/migration.md) | Upgrade an existing installation and migrate archive publishing |
| [Deployment](docs/deployment.md) | Docker, networking, OIDC sign-in and proxy routing diagnostics, persistent data, and Python runtime images |
| [Configuration](docs/configuration.md) | Environment variables and defaults, and [the SQLite files mosa writes](docs/configuration.md#data-files-on-disk): what each holds, whether it is kept or rebuilt, and whether the instance dump includes it |
| [Screen guide](docs/screens.md) | UI walkthrough and screenshots, including [the Advisory tab](docs/screens.md#advisory-tab): what each advisory source says about a vulnerability and where it is shown |
| [mosa introduction presentation](docs/presentations/mosa-intro.qmd) | 30-minute Quarto talk on distributed assessment and review in 2.0.3, with an outlook on direct projects and medical-device assurance |
| [Vulnerability card layout](docs/vulnerability-card-layout.md) | Implemented list and expanded-card layout, field semantics, responsive rules, and acceptance criteria |
| [Workflow diagrams](docs/workflow-flowcharts.md) | Visual workflow reference |
| [Import and export](docs/import-export.md) | The local database as the record for assessments, adoption on import, automatic and manual export, failing exports, gone findings and carry-over to replacing components, and history |
| [SBOM hierarchy](docs/screens.md#sbom-hierarchy) | The dependency tree of a project version's BOM, with its root, depth, shared components and components the root cannot reach |
| [Direct projects](docs/adr/0038-project-sbom-modes.md) | Projects mosa owns: any number of SBOMs per version, uploaded by CI with the `sbom:upload` token of an automation user (created by a sysadmin, [ADR 0025](docs/adr/0025-automation-users.md)) or by a sysadmin or reviewer in the browser. Each upload is identified by its SBOM's root, and mosa creates a root where an SBOM has none. A direct project is shown on the pages every project has: the project view, the [SBOM hierarchy](docs/screens.md#sbom-hierarchy) and the [CycloneDX export](docs/cyclonedx-export.md) with inventory and VDR. Its own page only [manages the uploaded SBOMs and the versions](docs/screens.md#direct-project-sboms). The project view says which versions the vulnerability check did not cover completely (`GET /api/project/{project_uuid}/vulnerability-check`, [notice](docs/screens.md#vulnerability-check-notice)). A sysadmin can delete a project. Outside the direct project API a direct project is named `direct:<name>` ([ADR 0026](docs/adr/0026-project-namespaces.md)). Findings are the native matcher's AFFECTED verdicts against the advisory mirror, with each vulnerability's identifiers and sources linked, its description, CWEs, CPE criteria and proposed mitigations, every CVSS statement listed (the newest version is primary), and the matching parameters shown. The backend stores, follows, assesses and [archives](docs/review-workflows.md#project-archives) them like the findings of Dependency-Track ([ADR 0038](docs/adr/0038-project-sbom-modes.md), [ADR 0009](docs/adr/0009-native-vulnerability-matcher.md), [ADR 0024](docs/adr/0024-managed-backend-abstraction.md)) |
| [Project backends](docs/adr/0024-managed-backend-abstraction.md) | The one interface (`ProjectBackend`) behind every project: Dependency-Track and direct projects implement it, and a further backend is one more class. Each project names its backend and its capability flags. One sync scheduler stores and follows the versions of every backend, and an assessment goes to the backend of its version only. The project archive asks a backend for what it needs through `ProjectArchiveBackend`. The record lists the limits that remain |
| [Project ID, name and type](docs/adr/0027-project-id-label-type.md) | A project has an internal ID, a name people see (its label) and a type: managed (held in Dependency-Track) or direct (held by mosa). Views show the label with an icon for the type and never the ID as a name, so the same name in two backends is two projects told apart by the icon. The ID is the project's name with the namespace of its backend ([ADR 0026](docs/adr/0026-project-namespaces.md)): the plain name for a Dependency-Track project (`dt:<name>` is accepted too), `direct:<name>` for a direct project. It is what links, the team mapping file, saved views and MCP calls carry. The direct project API and the SBOM upload scope use the name without the namespace. Each project list entry carries `mosaProjectId`, `mosaProjectLabel` and `mosaProjectType` |
| [CycloneDX inventory and VDR](docs/cyclonedx-export.md) | Downloading the BOM and a VDR with assessments in standard fields per project version, the recommendation derived from the fixed versions Dependency-Track holds, the field mapping, and its limits |
| [Vulnerability feeds](docs/adr/0009-native-vulnerability-matcher.md) | A local mirror of the public OSV, NVD, EUVD and BSI WID advisory feeds, synced in the background with the changes each feed publishes. EUVD and BSI WID products, versions and CPEs are stored as product specifications ([ADR 0029](docs/adr/0029-publisher-product-specifications.md)); NVD records retain every vulnerable CPE criterion and reach packages through a vendor-checked map derived from the mirror ([ADR 0030](docs/adr/0030-package-product-map.md)); the EUVD and BSI product specifications are not matched yet; its state, licences, a manual sync and **Check all projects again** are under Settings. Direct projects are matched against the mirror: OSV and GHSA records by package, and NVD records of a vendor and product the mirror maps to the package (vendor checked, [section 3.5](docs/vulnerability-matching.md#35-nvd-records-through-the-package-to-product-map)); EUVD and NVD otherwise add aliases and enrichment only. Dependency-Track projects keep Dependency-Track's findings; mosa matches them against the mirror as well and the project view says where the two agree and differ ([how the comparison works](docs/vulnerability-matching.md#7-comparison-with-the-findings-of-another-system), off with `MOSA_FEED_COMPARISON=0`). **Check for vulnerabilities again** in the project view checks one project again |
| [How components are matched to vulnerabilities](docs/vulnerability-matching.md) | The step-by-step matching rule for direct projects: which components are compared, how package versions decide affected, unknown or not affected, how one vulnerability's records join, and what the verdict does not use ([ADR 0009](docs/adr/0009-native-vulnerability-matcher.md)) |
| [Proposed prioritization](docs/prioritization-spec.md) and [reviewed product-to-package mapping](docs/product-package-mapping-spec.md) | Separate specifications and acceptance cases for the two outlook items |
| [Native vulnerability matcher: investigation](docs/vulnerability-matcher-investigation.md) | How Dependency-Track matches today, vulnerability sources including European ones, matching beyond CPE, the design and its plan ([ADR 0009](docs/adr/0009-native-vulnerability-matcher.md)); historical, the built matcher is described in [How components are matched](docs/vulnerability-matching.md) |
| [Version overrides: design](docs/version-overrides-design.md) | Historical: the former design of version overrides, replaced by [dedicated assessments](docs/assessment-model.md#dedicated-assessments) ([ADR 0033](docs/adr/0033-version-scoped-assessment-records.md)) |
| [AI and API access](docs/ai-access.md) | Access tokens, generated MCP discovery in OpenAPI, MCP tools and reference skills, write limits, agent code evidence, and the audit log |
| [Integration API](docs/integration-api-surface.md) | Integration endpoints and contracts |
| [Backup and restore](docs/backup-and-restore.md) | The instance dump `mosa.dump/1`: export, verify, restore and recovery, encryption at rest, format, JSON Schemas, versioning, and validation rules |
| [Architecture decisions](docs/adr/README.md) | Accepted and proposed decisions with their implementation status |
| [mosa guide](docs/mosa-guide.md) | The name mosa and where it comes from, the logo and its files, wording |


This README is the canonical project overview and documentation entry point for
humans and AI agents. Keep it brief; put detailed behaviour and configuration in
the linked guides. Meaningful behaviour, architecture, API, integration,
configuration, workflow, command, or structure changes must update this overview
or its guide links in the same change, together with the relevant reference.
If documentation conflicts with source, tests, configuration, or lockfiles,
trust the source and update the documentation. Keep `AGENTS.md` and agent skills
as routing hints; the generic entry point is `skills/project-entrypoint/SKILL.md`
(`skills/mosa-project-memory/SKILL.md` is the compatibility entry point).

## Licence and SBOM

[MIT License](LICENSE). The mosa image includes CycloneDX frontend/backend SBOMs,
served to signed-in users at `/api/sbom` and `/api/sbom/html`.
