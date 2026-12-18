# Test Setup for mosa

This directory contains the mock service implementations used by the local pm2 development stack.

- `mock_dt.py` provides the in-memory Dependency-Track API and an OIDC provider
  with S256 PKCE and JWKS-signed ID tokens. Its role-selection page uses the
  mosa warm-gray and blue-gray palette and follows the browser's light/dark
  preference. `vuln_definitions.json` includes published dates for the
  Log4Shell and `CVE-2025-NEW-03` demo findings so their cards show publication
  ages.

## Run the Local Mock Stack

The recommended local workflow is to start the mock services via `pm2` using the repository-wide `ecosystem.config.js`:

```bash
pm2 start ecosystem.config.js --update-env
```


- Dependency-Track API: `http://127.0.0.1:8081`

To stop the stack:

```bash
pm2 delete mock-dt mosa-backend mosa-frontend
```

## Test advisories

The pm2 stack sets `MOSA_ADVISORY_TEST_DATA=test_setup/advisories`, so the backend reads the OSV records of [`advisories/`](advisories) into its advisory mirror as the source `test:local` ([Configuration](../docs/configuration.md)). They name the made-up package `org.example:team-test-lib`, which the mock Dependency-Track has in every project at version 1.0.0, so the vulnerability feeds find something without a download.

| Advisory | What it shows |
| --- | --- |
| `MOSA-TEST-0001` | Affects `team-test-lib` below 1.0.1. The mock Dependency-Track does not list it: a finding of the feeds only. |
| `MOSA-TEST-0002` | An alias of `CVE-2024-TEAM`, which the mock Dependency-Track lists for `team-test-lib` 1.0.0: an agreement. |

Open a project of the mock Dependency-Track and its **Vulnerability feeds** note to see the comparison: the two rows above, and the mock's made-up findings as found by Dependency-Track only. The first sync of the feeds starts about a minute after the backend; a system administrator can start it under **Settings → Vulnerability feeds**. A direct project whose uploaded SBOM contains `pkg:maven/org.example/team-test-lib@1.0.0` gets both advisories as findings.

A record removed from the directory stays in the mirror until the mirror file is deleted (`advisory_index.sqlite3`). The real feeds are synced as well when the stack can reach them, and then also match the real packages of the mock projects.

## Approval examples

Open **Vulnerable Project** (version **1.0.0**), select the **All** quick view and search
for `MOSA-DEMO`. The three findings below have a final Not Affected decision.

| Finding | Final approval by Rita | Default corner badge |
| --- | --- | --- |
| `MOSA-DEMO-INDEPENDENT` | Alex assessed InventoryTeam and Sam assessed PaymentTeam. Rita recorded Global and approved. | Green check |
| `MOSA-DEMO-TEAM-SELF` | Rita assessed InventoryTeam and approved. Sam assessed PaymentTeam. | Yellow flag on the card and InventoryTeam badge |
| `MOSA-DEMO-GLOBAL-SELF` | Rita assessed Global and approved. There are no team decisions. | Yellow flag on the card, Global tab marked non-compliant |

## MCP assessment examples

In **Vulnerable Project** version **1.0.0**, select the **All** quick view and **Flags → MCP assessments**, then search for `MOSA-DEMO-MCP`.

| Finding | Team assessments | Awaiting review | Ready for approval |
| --- | --- | --- | --- |
| `MOSA-DEMO-MCP-PARTIAL` | InventoryTeam submitted through MCP. PaymentTeam is still open. | Yes | No |
| `MOSA-DEMO-MCP-READY` | InventoryTeam submitted through MCP and PaymentTeam assessed manually. | Yes | Yes |
| `MOSA-DEMO-MCP-APPROVED` | Rita independently approved both teams’ decisions. | No | No |

## Direct Startup

To run an individual mock without `pm2`, use `uv` from the repository root:

```bash
uv run python -m uvicorn --app-dir test_setup mock_dt:app --host 127.0.0.1 --port 8081
```

No virtual-environment activation is needed. The Python-module form also avoids
a stale `uvicorn` launcher after a checkout was moved or renamed.

## Synthetic Workloads

To exercise mosa with a large or unusual project, start the mock with a
workload bundle. A bundle is a directory with a `workload.json` manifest. Point
the mock at it with `MOSA_MOCK_DT_WORKLOAD`; relative paths resolve from the
mock's working directory. Without the variable, the mock serves only its
hand-written demo data.

```bash
MOSA_MOCK_DT_WORKLOAD=/path/to/bundle uv run python -m uvicorn --app-dir test_setup mock_dt:app --port 8081
```

In VS Code, **mosa: Mock Dependency-Track (workload)** asks for the bundle
directory (default: `test_setup/workloads/heavy`). **mosa: Play locally
(workload)** starts that mock with the backend and frontend. Both serve
Dependency-Track 5.x (`MOSA_MOCK_DT_MAJOR=5`); see the limits below for 4.x.

Bundles can live anywhere. Keep them outside the repository if they are large or
private. The repository ships `workloads/heavy/workload.json`, which expands to
about 145,000 findings in five projects and runs in a few seconds.

### Manifest

The manifest sets `"schema": 1`, a `name`, an optional `seed` (default `1`), an
optional `anchor` timestamp (default `2026-01-01T00:00:00Z`) that ages
attributions and comments, a `vulnerabilities` catalogue and a list of
`projects`. Unknown keys are rejected.

| Setting | Meaning |
| --- | --- |
| `vulnerabilities.count` | Size of the shared catalogue. Sources, severities, CVSS v3 presence and descriptions follow the `*_ratio` and weight settings. |
| `components`, `direct_dependencies` | Components in the project and how many the root depends on directly (clamped to `components`). |
| `max_depth`, `branching` | Maximum dependency depth, and the maximum number of dependents per component. |
| `cycles` | Back edges that close dependency cycles. |
| `orphan_ratio` | Share of components that no other component depends on. They are listed but not reachable from the root. |
| `purl_ratio` | Share of components with a package URL. Generic components never have one. |
| `findings` | Component–vulnerability pairs; must stay below half of all pairs. |
| `analysis_states` | Weights for `NOT_SET`, `IN_TRIAGE`, `EXPLOITABLE`, `FALSE_POSITIVE`, `NOT_AFFECTED` and `RESOLVED`. |
| `suppressed_ratio`, `detail_ratio`, `detail_size`, `comment_ratio` | Suppression, analysis details and comments. |
| `attribution_ages_days` | Ages, in days before `anchor`, chosen at random for each finding's attribution. |
| `uuid`, `classifier` | Optional fixed project UUID (otherwise derived from the bundle) and the DT classifier. |

Everything is generated from `seed`, so the same manifest always produces the
same data. Each project gets its own random stream, so editing one project does
not change the others.

### Analysis state

Generated analysis is the default for each finding. An analysis edit made
through the mock is saved in `runtime-analysis.json` inside the bundle
directory, not in `workload.json`. `POST /api/v1/mock/analysis/reset` restores
the generated defaults. Add `runtime-analysis.json` to any external bundle you
version-control.

### Inspect a bundle

Print what a bundle expands to, including counts per analysis state, source,
severity and project, to check that a workload covers the configurations you
need:

```bash
uv run python test_setup/mock_workload.py summarize test_setup/workloads/heavy
```

### Limits

- Findings are sampled at random from each project's components and the shared
  catalogue. Single axes are covered by weights; combinations are not guaranteed
  to appear, so check the summary for the combinations you need.
- Team mappings use the mosa data files as usual. Generated component names do
  not match them, so team-specific behaviour needs hand-written demo data.
- A 4.x mock returns all findings of a project in one response, and its export
  omits analysis details. mosa then reads the analysis of every assessed
  finding separately, at most 4 requests per second. For the heavy bundle that
  is about 77,000 requests, roughly five hours, so the project shows no findings
  for that long. This is the same path a large real 4.x instance takes. Use
  `MOSA_MOCK_DT_MAJOR=5` for a quick load, or reduce the counts.
- A 4.x mock response for the heavy bundle carries about 100,000 findings in one
  request. Reduce the counts to scale it down.

## Files

- `mock_dt.py`: In-memory Dependency-Track and OIDC mock.
- `mock_workload.py`: Loads and expands synthetic workload bundles for `mock_dt.py`; `summarize` prints a bundle's coverage.
- `workloads/heavy/workload.json`: Example heavy workload manifest.
