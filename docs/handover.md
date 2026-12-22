# Handover: direct projects, vulnerability feeds and managed projects

| Field | Value |
| :--- | :--- |
| Status | Historical. [ADR 0035](adr/0035-sqlite-project-matches.md) describes the implemented storage and delivery model. Working notes, written 2026-12-15 for the branch `feat/project-sbom-modes`. Not a plan of record: move the open items to Forgejo issues and delete this file when they are there |
| Written by | An AI agent, from the session's work. Checked against the code and tests named below; nothing here was checked by a person |

## 1. What the last commits did

| Commit subject | State |
| :--- | :--- |
| `feat(projects): a project has an internal ID, a label and a type` | Done ([ADR 0027](adr/0027-project-id-label-type.md)). Checked in a clean copy: backend 3,410 tests, frontend 1,529 tests, type check |
| `feat(feeds): compare the vulnerability feeds with the findings of managed projects` | Done as a first step, see section 2. **The product owner asked for a different presentation, see section 3** |
| `wip(code-evidence): ...` | The product owner's own uncommitted work, committed unchanged so that it reaches the other system. Not reviewed by the agent |

Checks of the feed comparison, in the working tree only (no clean-copy run, no time): full backend suite 3,427 passed and 175 subtests; `ruff` clean; `vue-tsc` 0 errors; frontend unit suite 1,534 passed; `e2e/direct-project.spec.ts` 3 passed in Chromium. A throwaway stack (mock Dependency-Track and backend on spare ports, `MOSA_ADVISORY_TEST_DATA` set, real feeds off) gave for "Vulnerable Project 1.0.0": 21 Dependency-Track findings, 2 feed findings, 1 agreement (`CVE-2024-TEAM`), 1 feed-only (`MOSA-TEST-0001`), 20 Dependency-Track-only (19 `ecosystem_not_synced`, 1 `component_not_in_bom`).

Not done: Firefox and WebKit, the full Playwright suite, an image build, a run against a real Dependency-Track or real feed data, a measurement with a large project, a review by a person.

## 2. What exists for managed projects today

- `mosa/feed_comparison.py`: `compare()` matches the SBOM of a Dependency-Track version against the advisory mirror and compares the result with Dependency-Track's findings. Two findings are the same when they name the same package version and share an id. Result: `agreement`, `feed_only`, `remote_only`, each with reason codes ([Vulnerability matching, section 7](vulnerability-matching.md#7-comparison-with-the-findings-of-another-system)).
- It runs on request (`GET /api/project/{uuid}/vulnerability-check`), is kept in memory only, and changes no finding. `MOSA_FEED_COMPARISON=0` turns it off.
- The project view shows it as one note above the findings (`VulnerabilityCheckNotice.vue`, `VulnerabilityFeedComparison.vue`), with **Check for vulnerabilities again**.
- Test advisories: `test_setup/advisories` (`MOSA-TEST-0001`, `MOSA-TEST-0002`), read through `MOSA_ADVISORY_TEST_DATA` (`mosa/matcher/source_local.py`), set in `ecosystem.config.js`. A packaged image refuses the variable.

## 3. Next step: record both results in the project (product owner direction, 2026-12-15)

**Decided 2026-12-15 (product owner), recorded as [ADR 0038, decision 15](adr/0038-project-sbom-modes.md):** feed-only findings can be assessed in mosa but never exported; every finding carries its source (`mosa:found-by`); an administrator enables feed findings for managed projects with a setting (default off); direct projects are always covered. No Forgejo issues are wanted for the open items. Steps 1 to 3 (setting, stored feed findings, origin marks in the groups) are in the working tree, not committed. Step 4 (the export guard) is in: a feed-only assessment is recorded in mosa and never sent (`tests/test_feed_only_export.py`). Step 5 (the "Found by" filter and the per-source statistics, backend and frontend) is in the working tree; the browser has not been checked. Step 6 (the threat model) is open. Do not turn the setting on for users before step 6, because the threat model must cover stored feed findings (AGENTS.md).

The direction, in the product owner's words: the matching of the managed system (for example Dependency-Track) is recorded in a project, and so is the matching result of the vulnerability feeds. The filters shall select one, the other or both, and the statistics shall show them. The generic note is of little use for big projects.

This changes [ADR 0038](adr/0038-project-sbom-modes.md), decision 9 ("shown only as a benchmark", "the remote system's findings stay the ones the project shows"). Amend the ADR first.

Proposed steps:

1. **Decide** (product owner): may a finding that only the feeds give be assessed in a managed project? If yes, mosa is the only record of that assessment, as for a direct project, and it must never be exported to Dependency-Track (there is no finding there to attach it to). If no, the finding is shown read-only.
2. **Store** the feed findings of a managed version beside the Dependency-Track findings: one more document per version in the cache manager (`mosa/dt_cache.py`, next to `_findings_path`), written by the scheduler's read of the version (`mosa/source_sync.py`) and when the mirror changed (`advisory_mirror.on_finished`, today only `local_versions_changed`). Reuse `version_findings` and the pairing rule of `feed_comparison.compare` (`_Listed`, `_identifiers`).
3. **Mark the origin on every finding**: a field such as `mosaFoundBy: ["dependency-track"]`, `["feeds"]` or both, set where the findings of a version are read (`CacheManager.get_vulnerabilities`), and carried into the groups (`mosa/logic.py::group_vulnerabilities`). A feed-only finding needs the component UUID of the Dependency-Track component with the same package URL (from the stored BOM); a direct version is always `["feeds"]`.
4. **Filter and statistics**: a "Found by" filter (managed system, feeds, both) in the existing filter model (`frontend/src/lib`, the grouped query services `mosa/task_group_query_services.py`), and the counts per origin in `calculate_statistics` and `Statistics.vue`. No new page or list: one view for every backend ([ADR 0024](adr/0024-managed-backend-abstraction.md), decision 14).
5. **Reduce the note** to what the filters cannot say: the coverage gaps and the reasons of the Dependency-Track-only findings. Keep the reason codes per finding (show them in the finding's detail).
6. Update the threat model (stored feed findings, assessments of feed-only findings), `docs/screens.md`, `docs/vulnerability-matching.md`, and the tests named in section 9 of the matching document.

## 4. Open issues and how to solve them

| Issue | How to solve |
| :--- | :--- |
| EUVD holds about 18,000 records only | By design the first sync reads 14 days (`BULK_DAYS`, `MAX_RECORDS` in `mosa/matcher/source_euvd.py`); EUVD has no bulk file. Add a backfill that reads older date windows over several syncs, with a cursor per window. EUVD adds aliases and severities only, so matching is not affected |
| BSI WID backlog: about 15,400 documents at 200 per sync, oldest first, is about 78 days | Read the newest first, or raise the limit per sync (`mosa/matcher/source_csaf.py`) |
| An open project page does not refresh the comparison after a feed sync | Publish an event when `AdvisoryMirror` finishes and let the note listen to it; obsolete once step 2 of section 3 stores the result |
| The comparison's cost with a large Dependency-Track project is not measured | Measure `version_findings` plus `compare` on a BOM with 10,000 or more components; step 2 of section 3 moves the cost into the scheduler |
| The last commit has no clean-copy check | `git checkout-index -a --prefix=<dir>/`, then `ruff`, `pytest`, `vue-tsc`, `vitest` in the copy |
| ADR 0038 decision 5 (one normal form, component index), decision 11 (archive of inventory and VDR), upload rate and storage bounds | Not started; see the ADR's implementation status row |
| Verification gaps | Firefox and WebKit, real Dependency-Track, real identity provider with a named CA bundle, image build, the gpg workflow step on the runner, review by a person |
| Forgejo issues for the items above | Asked twice, not answered: create them or say they are not wanted |

## 5. Not committed on purpose

- `data/user_roles.json` (local user directory) and the untracked `sbom/` folder were left out of the commits: they look like local or personal data. Copy them by hand if the other system needs them.

## 6. Commands

```sh
uv run --frozen python -m pytest -q --no-cov -p no:cacheprovider
uv run --frozen ruff check mosa tests
cd frontend && npx vue-tsc --noEmit -p tsconfig.app.json && npx vitest run
cd frontend && MOSA_E2E_PORT=5199 npx playwright test e2e/direct-project.spec.ts --project=chromium --reporter=line
uv run --script docs/threat-model/model.py > docs/threat-model/findings.tsv
```
