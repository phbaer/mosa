<p align="center"><img src="data/mosa-wordmark.svg" alt="mosa" width="240"></p>

# mosa

*Make sense of the stream.*

mosa is an open-source, MIT-licensed workspace for reviewing Dependency-Track
vulnerability findings across project versions. It brings evidence, team
assessments, and review history together so people can make consistent decisions
and see what needs attention next. mosa is built in the open for anyone who wants
a clearer, more approachable way to handle software vulnerability reviews.

![mosa review with the finding backlog, saved assessment rationale, and filtered statistics](docs/screenshots/project-view.png)

Dropdown lists open against their field and wrap long labels. Searchable selectors show a filter
for six or more options. Use the arrow keys and Enter to choose, or Escape to close.

The backlog search matches any listed CVE, component, team, assignee, or version within
its field. Different fields combine. For example, `component:openssl component:curl team:Core`
finds either library for Core. Bare CVE IDs also work as alternatives. Use quotes to
keep a phrase together, as in `assignee:"Alice Smith"`.

Filtered statistics show counts for Open, Incomplete, Ready for approval, and Assessed even when the Status dropdown is closed.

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
Historical SQL migrations retain their original checksums; see the
[migration policy](docs/development.md#sqlite-migrations).
Dependency diagrams use consistently sized components in a bounded, scrollable view
([Screen guide](docs/screens.md)).

[Main repository](https://git.baer.one/phbaer/dtvp/) ·
[GitHub mirror](https://github.com/phbaer/dtvp/)

- [User management](docs/configuration.md#user-management) with automatic SSO registration, a live user directory grouped into OIDC-managed and preconfigured users and filterable by role, team, and sign-in status, independent reviewer and system administrator permissions and optional team defaults for the review backlog. [Settings](docs/screens.md#settings) includes searchable team group cards, compact team and group multi-select dropdowns and a CVSS rule editor with named metrics and values.
- Team and global assessments, CVSS rescoring, the analysis response, SSVC prioritization, and exploitation evidence.
- Bulk assessment repair, audit-backed recovery, and project archive import/export.
- An assessment cleanup for inconsistent vulnerabilities: keep one version of
  the assessment for selected findings, or clear stray ones and blocks of
  teams that no longer exist, with a preview before saving
  ([Import and export](docs/import-export.md#cleaning-up-an-inconsistent-assessment)).
- Optional threat-model rescoring through tmrescore/vscorer and code analysis through Agentyzer.
- Code-analysis proposals use Agentyzer's compact `assessment.details`, with the
  human review notice first. Detailed rationale stays in the saved run payload;
  older responses retain the legacy formatter.
- Analyser results are applied only when Agentyzer marks them eligible; see
  [Analysis integrations](docs/analysis-integrations.md#analyser-result-validity).
- Optional access for AI agents: personal access tokens and an MCP endpoint to
  read vulnerabilities, draft team assessments (including justification) that
  stay pending review, and add code evidence that a person reviews beside the
  Agentyzer runs. Agent evidence follows the visible dependency findings,
  separately from analyser application targets.
- Local-first: mosa imports from Dependency-Track, works on its own database,
  which is the record for assessments, and exports them back automatically or
  on request. With `MOSA_EXPORT_MODE=disabled`, mosa marks Dependency-Track
  as read-only in the UI and keeps assessment changes queued locally.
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
- Mock services for local development and testing.

[Quick start](#quick-start) · [Deployment](#docker-deployment) ·
[Commands](#command-reference) · [Review workflow](#review-workflow) ·
[Architecture](#repository-and-architecture) · [Documentation](#documentation)

## Quick Start

Requirements: Python 3.14+, `uv`, `npm`, `pm2`, and Node.js 26 LTS or a newer
supported Node.js release (24.15+ still works).
mosa's Python environment and test suite are independent of Agentyzer, which
is accessed through the optional code-analysis HTTP integration.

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
| Backend API | http://localhost:8000/api/version |
| Mock Dependency-Track | http://localhost:8081 |
| Optional mock tmrescore | http://localhost:8090/ui |
| Optional mock code analysis | http://localhost:8095 |

In the local mock stack, choose **Continue as system administrator** to manage users in Settings.
Open `/login`, choose **Sign in with SSO**, then **Continue as reviewer** on the
mock Dependency-Track page. Inspect services with `pm2 list` or `pm2 logs`.
In **Vulnerable Project**, search for `MOSA-DEMO` with lifecycle filters cleared to
see [three completed approval examples](test_setup/README.md#approval-examples) and [three MCP assessment examples](test_setup/README.md#mcp-assessment-examples).
Stop the stack with:

```bash
pm2 delete mock-dt mosa-backend mosa-frontend
```

In VS Code, install the Python extension, open **Run and Debug**, select
**mosa: Play locally**, and press **F5**. This starts the Dependency-Track
mock, a debuggable backend, and the frontend. Optional tmrescore and Agentyzer
integrations are not started by this launcher. Open
http://localhost:5173/login; stop the compound with **Shift+F5**.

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
Set the Dependency-Track API URL/key, public frontend URL, OIDC settings, and a
strong `MOSA_SESSION_SECRET_KEY`. Compose serves mosa under `/mosa` by default;
`MOSA_HTTP_PORT` controls the host port. Persistent data lives in `./data`;
run one mosa process per data directory, which instance locks enforce.

The published mosa image uses Python 3.14 free threading. Code analysis uses
a separately deployed Agentyzer service; set `MOSA_CODE_ANALYSIS_URL` to its
reachable base URL and configure repository mappings in that service.
See [Deployment](docs/deployment.md) for networking, authentication, runtime
checks, and release details, and [Configuration](docs/configuration.md) for
all environment variables.

## Command Reference

Use `uv` from the repository root for Python/backend work and `npm` from
`frontend/` for frontend work.

| Task | Command |
| :--- | :--- |
| Run mosa Python tests | `uv run pytest` |
| Run frontend unit tests | `cd frontend && npm run test:unit -- --run` |
| Run focused frontend tests | `cd frontend && npm run test:unit -- --run ProjectView` |
| Build the frontend | `cd frontend && npm run build` |
| Run browser tests | `cd frontend && npm run test:ui` |
| Run real-stack browser tests locally | [Start the integration mocks](docs/development.md#split-backend-and-frontend), then `cd frontend && npm run test:ui:real-stack` |
| Capture documentation screenshots in Chromium | `cd frontend && npm run test:ui:docs` |
| Benchmark grouped queries | `uv run python scripts/benchmark_group_queries.py` |
| Benchmark the assessment record | `uv run python scripts/benchmark_assessment_store.py --assessments 50000` |
| Back up the instance (online) | `uv run python -m mosa.backup export` |
| Check a dump | `uv run python -m mosa.backup verify FILE` (`--deep` also stages it; `inspect FILE` reads only the manifest) |
| Delete old dumps | `uv run python -m mosa.backup prune data/backups --keep 7` |
| Restore a dump (backend stopped) | `uv run python -m mosa.backup restore FILE --dry-run`, then without `--dry-run`; `recover --resume\|--abort` after an interruption |

Frontend library specs run in Node by default. Add `// @vitest-environment jsdom`
to a library spec that needs browser APIs. Component and page tests run in jsdom with Vue and i18n.

PR CI runs both browser suites on Chromium, Firefox, and WebKit (the engine used by Safari).
CI splits the regular WebKit suite between two runners alongside Chromium and Firefox.
The regular suite uses mocked API responses. The integration suite signs in through
mock SSO and checks code-analysis status and threat-model uploads against a real mosa backend.
CI's Playwright image must
match the version in `frontend/package-lock.json`. See
[Development and testing](docs/development.md) for test fixtures, toolchain
constraints, and CI conventions.

## Review Workflow

1. Search for a project on the dashboard and open it to review vulnerabilities
   across its versions. Enter a CVE to open it directly in the selected project.
2. Filter by lifecycle, team, component, version, or evidence; open a finding
   for context and assessment details. Each team's assessment shows its own
   reported component names and versions, their product versions, and that
   team's saved decisions. Global explicitly shows all teams' findings. Equivalent release/component versions are comma-grouped;
   different release coverage or decisions remain separate. Long team-mapping
   lists show a compact preview with expandable details.
   Resizing the screen keeps the selected team and unsaved assessment fields.
   The advisory uses labelled icons
   and hover explanations; component coverage stays in the reported-components table.
   Combined decisions use the [shared assessment order](docs/assessment-model.md#the-global-decision),
   with False positive the least concerning completed outcome.
   The project toolbar’s **History** reopens recently viewed or changed vulnerabilities, including
   findings hidden by the current filters. See [Recent activity](docs/review-workflows.md#recent-activity).
   Use **Changes requested** for assessments a reviewer returned to a team.
3. Record team assessments, optionally using earlier team assessments,
   threat-model or code-analysis proposals. Reviewers approve global decisions
   and adjust CVSS scores. **Reset to Original** removes saved rescoring on
   the next Global save, including a rescore identical to the source vector;
   **Clear Global assessment…** clears Global fields and Awaiting review
   while keeping all team assessments, even without a saved General block;
   a [team overview](docs/screens.md#team-overview)
   beside the Global decision shows team coverage and rationale. Teams
   without their own assessment are identified as using Global when it covers
   them. A team summary can fill the Global draft when it differs. A save never drops another team's assessment; a
   block it leaves out is kept as historical, and a team's historical block
   stays beside its new assessment. Reviewers can [request changes to a
   team assessment](docs/review-workflows.md#requesting-changes) with a
   rationale. The team's technical decision stays visible while approval
   waits for its resubmission.
4. Use **Bulk Changes** to reopen non-compliant approvals, apply automatic assessments, run the combined
   repair (synchronization, former-team assessments kept as historical, CVSS
   restore, the SSVC record and response the findings agree on, rescoring), or restore lost team assessments from a
   Dependency-Track export as historical blocks; use archives to export and
   restore project data. Bulk Changes looks at the whole project unless you
   set list filters yourself; its scope line shows and switches it. Reviewers
   run the same repair for one vulnerability with **Repair…** on its card.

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
require a fresh review. **Use worst for Global** sits beside approval and only
fills the draft; **Save draft** remains separate.
On desktop, detail tabs share a row with equal-height action buttons. **More actions** sits at the right edge.
The **History** tab shows previous approvers and recorded withdrawal reasons.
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
Status, Flags and Analysis state each have a collapsible multi-select with option counts and colour markers matching the vulnerability card labels.
Filters combine with AND across categories and OR within a category. Option
counts exclude their own category; result totals and bulk actions include all
filters. **Flags → MCP assessments** selects vulnerabilities with an active team assessment
submitted through MCP, including approved assessments; combine it with
the **Awaiting review** quick view for pending submissions. It persists in URLs and saved views
and applies to Bulk Changes. Specialist controls live under **More filters**; the threat-model and
automatic-assessment filters sit in its legacy section until their removal in
2.1.0. Selections persist in shared URLs (retired parameters of saved links are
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
follow the current filters; the standalone Statistics page uses its project/ID scope.

The team mapping is organised by team: each team lists its aliases, the
Dependency-Track projects it owns and component selectors (`name`,
`group:name`, `purl::…`, `project:<project>::<selector>`); one team owns the
catch-all `*` ([ADR 0012](docs/adr/0012-team-centric-mapping.md),
[format](docs/assessment-model.md#team-mapping-and-analyser-guidance)). A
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
**Original severity**, and **Current severity** fields. The compact list keeps
original and current severity in the same column across rows; workflow signals
such as **Needs analysis** and **Review needed**, plus CISA KEV, occupy a
separate Flags field. A labelled left rail follows saved rescored severity,
falling back to the original. The expanded card uses its available pane width
for the same five fields. Its assessment header uses the shared dialog styling,
with the finding ID on the left and controls on the right. The green completion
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
                           → optional tmrescore and code-analysis services
AI agent → MCP endpoint (access token) ┘ same assessment rules as the browser;
                                          code evidence is stored, never applied
```

| Path | Purpose |
| :--- | :--- |
| `mosa/` | Backend routes, domain logic, integrations, and migrations |
| `frontend/` | Vue pages, components, API client, and browser tests |
| `test_setup/` | Mock Dependency-Track, tmrescore, and code-analysis services |
| `tests/` | Backend tests |
| `data/` | Local mappings, rules, database, and archives |
| `openapi/` | Integration API specifications |
| `docs/` | Detailed guides, references, diagrams, and screenshots |
| `skills/` | Agent entry points that route back to this README |

Grouped tasks serve filtered summary windows and hydrate full details on demand.
Assessment saves commit to the local SQLite database first and are exported to
Dependency-Track in the background, or on request in manual export mode. The
background refresh of open projects also reads the affected version ranges of
their vulnerabilities, from which the CycloneDX VDR derives a recommendation;
an export itself only reads the local database. Task registries are process-local: the supplied deployment
uses one backend worker; horizontal scaling requires shared task storage.

[Runtime and capacity](docs/runtime.md) documents the key modules, caching,
concurrency, access boundaries, benchmarks, and sizing guidance.
[ADR 0004](docs/adr/0004-background-sync-and-event-stream.md) (accepted, in
progress) moves every Dependency-Track read into a background scheduler and
announces changes to clients on one event stream. The stream exists:
`GET /api/events` tells clients about project-list, assessment, export,
cache-refresh, and Dependency-Track state changes
([Event channel](docs/runtime.md#event-channel)). Every read of a project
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
([Sync scheduler](docs/runtime.md#sync-scheduler)). Reviewers can request a
read now (`POST /api/sync/requests`), ask the source to analyse again
(`POST /api/sync/analysis-requests`) and export now, from the project view's
Sync menu ([Manual requests](docs/runtime.md#manual-requests)).

## Documentation

| Guide | Contents |
| :--- | :--- |
| [Assessment model](docs/assessment-model.md) | Lifecycle rules, team ownership, SSVC, original severity, and official evidence |
| [Review workflows](docs/review-workflows.md) | Search, filters, assessments, gone findings, bulk changes, and project archives |
| [Analysis integrations](docs/analysis-integrations.md) | Threat-model rescoring, code analysis, live analysis progress, full assessment reports, downloads, and job IDs, follow-ups, and automatic scanning |
| [Runtime and capacity](docs/runtime.md) | Module map, background tasks, caching, concurrency, and benchmarks |
| [Development and testing](docs/development.md) | Separate processes, test guidance, toolchain constraints, and CI |
| [Deployment](docs/deployment.md) | Docker, networking, OIDC, persistent data, and Python runtime images |
| [Configuration](docs/configuration.md) | Environment variables and defaults |
| [Screen guide](docs/screens.md) | UI walkthrough and screenshots |
| [Vulnerability card layout](docs/vulnerability-card-layout.md) | Implemented list and expanded-card layout, field semantics, responsive rules, and acceptance criteria |
| [Workflow diagrams](docs/workflow-flowcharts.md) | Visual workflow reference |
| [Import and export](docs/import-export.md) | The local database as the record for assessments, adoption on import, automatic and manual export, failing exports, gone findings and carry-over to replacing components, and history |
| [CycloneDX inventory and VDR](docs/cyclonedx-export.md) | Downloading the BOM and a VDR with assessments in standard fields per project version, the recommendation derived from the fixed versions Dependency-Track holds, the field mapping, and its limits |
| [Native vulnerability matcher: investigation](docs/vulnerability-matcher-investigation.md) | How Dependency-Track matches today, vulnerability sources including European ones, matching beyond CPE, the chosen design and its plan ([ADR 0009](docs/adr/0009-native-vulnerability-matcher.md)); not built yet |
| [Version overrides: design](docs/version-overrides-design.md) | Assessing a vulnerability differently per product version on purpose: one base assessment plus marked exceptions ([ADR 0010](docs/adr/0010-version-overrides.md)); design and plan; the marker is stored and kept by every writer, the rest is not built yet |
| [AI and API access](docs/ai-access.md) | Access tokens, the MCP endpoint and its tools, write limits, agent code evidence, and the audit log |
| [Integration API](docs/integration-api-surface.md) | Integration endpoints and contracts |
| [Backup and restore](docs/backup-and-restore.md) | The instance dump `mosa.dump/1`: export, verify, restore and recovery, encryption at rest, format, JSON Schemas, versioning, and validation rules |
| [Architecture decisions](docs/adr/README.md) | Accepted and proposed decisions with their implementation status |
| [mosa guide](docs/mosa-guide.md) | The name mosa and where it comes from, the logo and its files, wording |

OpenAPI specifications: [tmrescore](openapi/tmrescore-openapi.json) and
[code analysis](openapi/code-analysis-openapi.json).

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
served at `/api/sbom` and `/api/sbom/html`.
