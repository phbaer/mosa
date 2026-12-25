---
type: Guide
title: Development and testing
description: Local development, test commands, CI, and release workflow.
---

# Development and Testing

[Project overview](../README.md) · [Documentation index](../README.md#documentation)

Paths and commands refer to the repository root unless stated otherwise.

- [Toolchain and CI](#toolchain-and-ci)
- [Split Backend And Frontend](#split-backend-and-frontend)
- [Testing Notes](#testing-notes)

## Toolchain and CI

mosa requires Python 3.14 or newer.
Use `uv sync --python 3.15 --dev --frozen` to select Python 3.15 explicitly.
Use a released Python version; early 3.15 alphas may lack APIs expected by
current dependencies. If a Pydantic wheel is unavailable for the interpreter,
the locked `pydantic-core` source build requires Rust 1.88 or newer.
Local `.python-version` preferences are ignored by Git. Docker images currently
use Python 3.15.

The root pytest configuration uses importlib import mode and collects only
`tests/`. Local pytest runs skip coverage by default. Start with the file or
test that exercises your change, then run related integration tests. Use
`--durations=10` to see expensive setup and test calls. CI requests coverage
explicitly. See the [command reference](../README.md#command-reference).

When fixing a regression, extend an existing scenario if it already sets up
the relevant state. Keep rule permutations in small table-driven tests and
reserve full component or browser setups for interactions that need them.
Before removing a test, identify where its observable outcome is still checked,
especially for permissions, concurrent edits and recovery.

For common changes, start with one of these checks. Run Python commands
at the repository root and npm commands in `frontend/`.

| Change | First check |
| --- | --- |
| Query admission or cancellation | `uv run pytest -q tests/test_query_execution_services.py` |
| Assessment persistence or export | `uv run pytest -q tests/test_dt_cache.py tests/test_export.py` |
| Container diagnostics | `uv run pytest -q tests/test_request_diagnostics.py` |
| File uploads | `uv run pytest -q tests/test_settings_uploads.py tests/test_project_archive_routes.py` |
| Repair controls | `npm run test:unit -- --run VulnGroupCard -t 'offers Repair'` |
| Shared frontend rules | `npm run test:unit -- --run --project lib` |

The CI end-to-end job uses the Playwright container image in
`.github/workflows/build-publish.yml`. Its image tag must exactly match the
resolved `@playwright/test` version in `frontend/package-lock.json`; update both
in the same change. The regular and real-stack suites run Chromium, Firefox, and
WebKit on Linux. WebKit, the slowest engine on the shared runner, runs only on
pushes to main and in a nightly run on main (`schedule`, 02:17 UTC); pull requests run
Chromium and Firefox. The nightly run starts only the browser jobs: no unit tests and
no image build. The real-stack check runs independently,
with a disposable instance, the production frontend, and local Dependency-Track/SSO mocks. The Chromium, Firefox and
real-stack checks gate the image build; the version tag on main also waits for WebKit.
Every browser check uploads separate reports and traces. The documentation command captures each image once in Chromium.
The `build-frontend` job type-checks and builds the frontend once; all browser
jobs serve that artifact. Chromium runs in one job, Firefox in two
shards and WebKit in four, in its own job `test-e2e-webkit`, which starts after the
other browser jobs and is skipped when one of them fails. Each browser matrix runs at most two jobs at once;
each mocked suite uses one worker, a 90-second limit per journey and a 15-second
assertion timeout to accommodate shared runner contention. Set
`PLAYWRIGHT_WORKERS` to tune overall concurrency.
With `CI` set, the regular configuration builds the frontend and serves it
with `vite preview` to keep server memory use bounded. `MOSA_E2E_PREBUILT=1`
serves the existing `frontend/dist` instead; run `npm run build` first, as an
outdated build is not detected. The
regular suite starts a Vite server that keeps `/api/events` open so ordinary
review flows see a stable connection. Tests can override the stream to exercise
reconnects. Other API requests without a Playwright mock return 404.
Set `MOSA_E2E_PORT` to a free port if 5173 is in use.
The manual configuration can still reuse the running development stack.

Each test job appends a Markdown job summary through `scripts/ci-summary.mjs`:
pass/fail totals, failing or flaky tests with their first error, coverage
totals, and runner resources (memory, swap, container limit, and OOM-kill
count). Vitest writes coverage reports even when test assertions fail.
Summaries are displayed by Forgejo 17 with Forgejo Runner 13.2 or
newer; on older versions the same Markdown is printed to the step log. JUnit
XML, the Playwright JSON report, traces, and HTML reports are uploaded as
artefacts. The script only reads reports, and a missing report is noted in the
summary rather than failing the job. Jobs that need `git`, `curl`, `jq`,
Buildah, or the `libatomic1` library that Node.js 26 links install them, so the runner image only has to provide Node.js and `apt`; see
[Deployment](deployment.md#python-runtime-images) for the image build's runner
requirements.
Mocked E2E project fixtures provide lifecycle metadata for non-open groups;
list tests explicitly select the statuses they exercise. Separate browser
coverage verifies reviewer approval-ready defaults, incomplete pending work,
and legacy assessments under Assessed.
The Vitest configuration keeps local TypeScript config imports explicit so it
also loads with Vite's native config loader. It caps the process pool at four
workers so jsdom-heavy component tests do not contend past their per-test
timeouts; validate config changes with
`cd frontend && npx vitest --run --configLoader native`.
Frontend dependencies track stable releases compatible with the build and test
toolchain. Icons use the maintained `@lucide/vue` package instead of the deprecated
`lucide-vue-next`; component imports and test mocks must use the new package name.
TypeScript stays on 6.0.3: the `vue-tsc` 3.x toolchain loads
`typescript/lib/tsc`, which TypeScript 7's native compiler no longer exports.
Do not bypass Vue component type checking to upgrade TypeScript, and do not
take the TypeScript 7 bump in routine dependency updates.
Support is planned for TypeScript 7.1 through Vue Language Tools v4, which
replaces `vue-tsc` with `tsc --runExternalCode` and a `contentMappers` entry for
`@vue/content-mapper` in `tsconfig.app.json`
([tracking issue](https://github.com/vuejs/language-tools/issues/5381),
[v4 pull request](https://github.com/vuejs/language-tools/pull/6170)).
A trial on 2026-11-17 with `typescript@7.1.0-beta` and
`@vue/content-mapper@4.0.0-alpha.3` built and passed the unit tests, but the
type check reported 240 errors where `vue-tsc` reports none: about 225 from an
alpha bug with bound `data-*` attributes on native elements
([#6355](https://github.com/vuejs/language-tools/issues/6355), fixed after
alpha.3), about 14 from attributes such as `data-testid`, `id`, and `title`
passed to components that do not declare them, which v4 rejects by design, and
one suspected false positive in a `v-if`/`v-else` chain. Installing the
prereleases also required `--legacy-peer-deps`. Revisit once TypeScript 7.1 is
stable and `@vue/content-mapper` has left alpha.
CI uses `setup-uv`'s direct latest-release path, which avoids the remote version
manifest that range resolution requires. `Dockerfile.free-threaded` likewise
uses Astral's moving `alpine` image alias by default; set its `UV_IMAGE` build
argument to a versioned tag or digest when a reproducible external build needs
an explicit override. Pull-request runs cancel superseded workflow executions,
and image publication waits for mosa Python, frontend, and
browser tests. Frontend jobs select Node.js 26 and reuse npm's download cache.
The backend and browser test jobs also reuse uv's cache, keyed on `uv.lock`;
`setup-uv` caches by default only on GitHub-hosted runners, so the workflow
enables it. The image and release jobs do not restore uv's cache: uv does not
hash already unpacked packages again, and pull-request code can write to a
cache. npm checks cached downloads against the lockfile; the SBOM tool has its
own in `scripts/sbom-tools`. Both caches need the
runner's Actions cache server. The single-platform image builds use no layer
cache and exclude CI virtual environments from their build contexts. SBOM
generation is reproducible and consumes frozen dependency state without
rewriting project manifests or lockfiles in CI. The backend SBOM describes the
runtime only: it is scanned from an environment synced with `--no-dev`, so test
and lint tools such as pytest, ruff and cyclonedx-bom are not listed. Every
component it lists is reachable from the project root; the build fails when one is not
(`scripts/check_sbom_reachability.py`, run on both SBOMs).
The committed frontend lockfile resolves packages only from the default
`registry.npmjs.org` registry; do not persist private registry or mirror URLs.

Forgejo passes no secrets to pull requests from forks or to pull requests
created by pushing to `refs/for/<branch>`. For those, the image job still
builds the image as a check but does not publish it, and says so in a
warning. Open the pull request from a branch of this repository to get a
`pr-<number>` test image.

### Dependency updates

[Renovate](../renovate.json) opens the update pull requests. Only minor and patch
updates of npm and Python packages merge on their own, seven days after their
release at the earliest. Major versions, actions and images wait for a person.
Actions and images are pinned to a commit or digest, which Renovate raises; the
`uv` image is the exception described above.

### OKF validation

The [backend CI job](../.github/workflows/build-publish.yml) fetches the
validator from a pinned [upstream OKF revision](https://github.com/open-knowledge-format/open-knowledge-format/tree/dfef2d1572aba0f9a1b7d305f6cf02836b62cce1)
and checks its SHA-256 before running it. It installs [hash-pinned PyYAML](../scripts/okf-requirements.lock)
in a temporary Python 3.14 environment. Conformance errors fail CI.

For new Markdown documents under `docs/`, set `type`, `title`, and `description`
in YAML frontmatter. Add a link to the [OKF index](index.md) or the
[architecture decision index](adr/index.md).

## Release Planning

Versions are planned in Forgejo
([issues](https://git.baer.one/phbaer/dtvp/issues),
[milestones](https://git.baer.one/phbaer/dtvp/milestones)), not in the
repository:

- Each planned version has a milestone (for example `2.0.0`) and one tracking
  issue titled `Release <version>: <theme>` with a checklist of what it needs.
  Larger tracks that span versions (for example the native matcher) get their
  own tracking issue under the milestone where they start.
- Every piece of planned work is either a checklist item in a tracking issue
  or its own issue under the milestone, linked from the tracking issue. Items
  that may move to a later version are marked *(decide)*.
- A pull request names the issue or checklist item it delivers; tick the item
  when it is merged. Moving work between versions means moving the issue or
  item, not editing documents.
- ADRs and design documents keep the decisions and step plans; the issues
  link to them instead of copying them.
- A version is released by a version pull request merged on its own once its
  tracking issue is complete (CI tags every untagged version on `main`, see
  [Toolchain and CI](#toolchain-and-ci)); then close the tracking issue and
  the milestone.

### Release notes

The image carries `CHANGELOG.md` and `CHANGELOG.json`, both generated by
git-cliff in CI (`cliff.toml`; `git-cliff --context` for the JSON). The
"What's new" dialog lists only `feat`, `fix`, `perf` and breaking commits
(`!` or a `BREAKING CHANGE:` footer, whose text becomes the entry's note), so
write commit subjects for users: the squash subject of a pull request is the
entry. Without `CHANGELOG.json` mosa reads `CHANGELOG.md`; without either the
automatic change list is empty, though an optional highlight post can still
appear.

For a release with a user-facing story or screenshots, add an optional
`frontend/public/release-highlights/<version>/post.md` and its images before
building the release. Use the version without `v` and relative image links (for example,
`![Review queue](review-queue.webp)`). The post appears above that release's
generated entries in both the upgrade notice and About → What's new. If the
file is missing or empty, only the automatic change list appears. See
[`frontend/public/release-highlights/README.md`](../frontend/public/release-highlights/README.md)
for the authoring format.

## Split Backend And Frontend

The [quick start](../README.md#quick-start) is preferred for normal work.

For one-click local startup and backend debugging, use **mosa: Play locally**
from VS Code's Run and Debug panel. It starts the Dependency-Track mock and
frontend alongside the `mosa.boot:app` backend. The frontend runs on
`localhost:5173`; the README quick start lists the local login URL.

The launchers use `uv run python -m uvicorn`; activating `.venv` is unnecessary.
If a checkout was moved or renamed, this also avoids console scripts that still
point at the old Python path. To start only the Dependency-Track mock from the
repository root, use:

```bash
uv run python -m uvicorn --app-dir test_setup mock_dt:app --host 127.0.0.1 --port 8081
```

Set `MOSA_MOCK_DT_MAJOR=4` (default) or `5` when starting the mock. The
real-stack CI jobs exercise both profiles. The fixtures model the endpoints
mosa calls, including the shared portfolio findings and analysis token APIs,
unpaged 4.x and paged 5.x project findings, and findings export formats 1.4
and 1.5. The contracts follow the upstream [4.14.8](https://github.com/DependencyTrack/dependency-track/tree/4.14.8/src/main/java/org/dependencytrack/resources/v1)
and [5.2.3](https://github.com/DependencyTrack/dependency-track/tree/5.2.3/apiserver/src/main/java/org/dependencytrack/resources/v1)
resources.

To test with a large or unusual project, start the mock with a synthetic workload
bundle. Use **mosa: Play locally (workload)** in VS Code or set
`MOSA_MOCK_DT_WORKLOAD` to a bundle directory. The bundle format, the
repository's example bundle and the coverage check are described in
[Synthetic workloads](../test_setup/README.md#synthetic-workloads).


When running the backend separately, use:

```bash
export MOSA_DT_API_URL=http://127.0.0.1:8081
export MOSA_DT_API_KEY=mock_key
export MOSA_OIDC_AUTHORITY=http://127.0.0.1:8081
export MOSA_OIDC_CLIENT_ID=mock_id
export MOSA_OIDC_CLIENT_SECRET=mock_secret
export MOSA_OIDC_REDIRECT_URI=http://localhost:5173/auth/callback
export MOSA_FRONTEND_URL=http://localhost:5173
export MOSA_SESSION_SECRET_KEY=mosa-dev-only-local-mock-stack-session-key
export MOSA_SESSION_ALLOW_DEV_KEY=true
uv run python -m uvicorn mosa.boot:app --reload --host 127.0.0.1 --port 8000
```

Use `MOSA_DEV_DISABLE_AUTH=true` to make `/auth/me` resolve to local `devuser`,
which maps to `REVIEWER` in `data/user_roles.json`. The session signing key is
required even with `MOSA_DEV_DISABLE_AUTH`; the backend refuses to start
without a key of at least 32 bytes (see [Deployment](deployment.md)). Start the frontend with
`cd frontend && npm run dev`.

## Testing Notes

The WID advisory signature tests (`tests/test_matcher_signatures.py`) run gpg, so gpg must be on the PATH. The container images install it, and the backend test job of the build workflow installs it when the runner has none.

Use the `make_cache_manager` fixture when a backend test needs a cache manager
for the duration of the test. Each test starts with its own copy of an empty,
migrated database. Migration tests still exercise empty and historical databases.
The fixture closes its SQLite store and writer
thread at teardown. When opening SQLite directly, use `contextlib.closing` to
close the connection. The connection's own context manager handles the
transaction.

Backup tests copy a populated instance for each test that writes to it. Restore
tests share a source dump and create a fresh restore target for each case.

Commands are in the [command reference](../README.md#command-reference). README screenshots
come from `frontend/e2e/capture-readme-screenshots.manual.ts`. Real-stack manual
flows use `npm run test:ui:real-stack` with the relevant Playwright grep.
`frontend/e2e/event-stream.spec.ts` opens three tabs against a mocked backend
and checks that one tab holds the live-update stream and another takes over
when it closes; run it alone with
`MOSA_E2E_PORT=<free port> npm run test:ui -- event-stream.spec.ts`.

To exercise apply conflicts, edit the same finding in two sessions or change it
through mock Dependency-Track before submitting. The expected dialog is shown
in `docs/screenshots/conflict-resolution.png`.

## SQLite Migrations

Applied files in `mosa/migrations/` are immutable, including comments and
whitespace. The migration runner hashes the full SQL text and compares it with
`schema_migrations`; changing branding in a comment can therefore prevent an
existing instance from starting. Add a new numbered migration for schema changes
and retain the original files and checksum validation.

`tests/test_finding_lifecycle_services.py` checks upgrades from deployed lifecycle
versions 1, 3 and 4 against their pre-rename checksums, preserves existing finding
data and migration records, and verifies that the upgraded store reopens.
