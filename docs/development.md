# Development and Testing

[Project overview](../README.md) · [Documentation index](../README.md#documentation)

Paths and commands refer to the repository root unless stated otherwise.

- [Toolchain and CI](#toolchain-and-ci)
- [Split Backend And Frontend](#split-backend-and-frontend)
- [Testing Notes](#testing-notes)

## Toolchain and CI

mosa requires Python 3.14 or newer. Its development dependencies do not install
Agentyzer or its LangGraph stack; code analysis is an external HTTP integration.
Use `uv sync --python 3.15 --dev --frozen` to select Python 3.15 explicitly.
Use a released Python version; early 3.15 alphas may lack APIs expected by
current dependencies. If a Pydantic wheel is unavailable for the interpreter,
the locked `pydantic-core` source build requires Rust 1.88 or newer.
Local `.python-version` preferences are ignored by Git. Docker images currently
use Python 3.14.

The root pytest configuration uses importlib import mode and collects only
`tests/`. Agentyzer lives in its own repository and is not part of this
checkout.

The CI end-to-end job uses the Playwright container image in
`.github/workflows/build-publish.yml`. Its image tag must exactly match the
resolved `@playwright/test` version in `frontend/package-lock.json`; update both
in the same change. The regular and real-stack suites run Chromium, Firefox, and
WebKit. CI runs all three engines on Linux. The real-stack check runs independently,
with a disposable instance, the production frontend, and local Dependency-Track/SSO,
tmrescore, and Agentyzer mocks. All browser checks gate the image build and upload
separate reports and traces. The documentation command captures each image once in Chromium.
With `CI` set, the regular configuration builds the frontend and serves it
with `vite preview` to keep server memory use bounded. E2E tests run with two
workers for Chromium and Firefox. WebKit runs in two shards, each with a single
worker and a 90-second limit per journey. Set `PLAYWRIGHT_WORKERS` to tune overall concurrency. The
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
toolchain. The November 2026 refresh uses Vue 3.5.45, Vite 8.3.8, Vitest 5.1.0,
and jsdom 31. Icons use the maintained `@lucide/vue` package instead of the deprecated
`lucide-vue-next`; component imports and test mocks must use the new package name.
TypeScript stays on 6.0.3: the current `vue-tsc` 3.3.14 loads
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
The single-platform image builds reuse inline cache metadata from the `dev`
images and exclude CI virtual environments from their build contexts. SBOM
generation is reproducible and consumes frozen dependency state without
rewriting project manifests or lockfiles in CI.
The committed frontend lockfile resolves packages only from the default
`registry.npmjs.org` registry; do not persist private registry or mirror URLs.

Forgejo passes no secrets to pull requests from forks or to pull requests
created by pushing to `refs/for/<branch>`. For those, the image job still
builds the image as a check but does not publish it, and says so in a
warning. Open the pull request from a branch of this repository to get a
`pr-<number>` test image.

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
frontend alongside the `mosa.boot:app` backend. Optional tmrescore and
Agentyzer integrations are not started by this launcher. The frontend runs on
`localhost:5173`; the README quick start lists the local login URL.

The launchers use `uv run python -m uvicorn`; activating `.venv` is unnecessary.
If a checkout was moved or renamed, this also avoids console scripts that still
point at the old Python path. To start only the Dependency-Track mock from the
repository root, use:

```bash
uv run python -m uvicorn --app-dir test_setup mock_dt:app --host 127.0.0.1 --port 8081
```

For the real-stack browser tests, start the two optional integration mocks
alongside the local stack. Run each command from the repository root in its
own terminal:

```bash
uv run python -m uvicorn --app-dir test_setup mock_tmrescore:app --host 127.0.0.1 --port 8090
uv run python -m uvicorn --app-dir test_setup mock_code_analysis:app --host 127.0.0.1 --port 8095
```

When running the backend separately, use:

```bash
export MOSA_DT_API_URL=http://127.0.0.1:8081
export MOSA_DT_API_KEY=mock_key
export MOSA_OIDC_AUTHORITY=http://127.0.0.1:8081
export MOSA_OIDC_CLIENT_ID=mock_id
export MOSA_OIDC_CLIENT_SECRET=mock_secret
export MOSA_OIDC_REDIRECT_URI=http://localhost:5173/auth/callback
export MOSA_FRONTEND_URL=http://localhost:5173
export MOSA_TMRESCORE_URL=http://127.0.0.1:8090
export MOSA_CODE_ANALYSIS_URL=http://127.0.0.1:8095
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
