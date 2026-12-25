# Test Setup for mosa

This directory contains the mock service implementations used by the local pm2 development stack.

- `mock_dt.py` provides the in-memory Dependency-Track API and an OIDC provider
  with S256 PKCE and JWKS-signed ID tokens. Its role-selection page uses the
  mosa warm-gray and blue-gray palette and follows the browser's light/dark
  preference. `vuln_definitions.json` includes published dates for the
  Log4Shell and `CVE-2022-46476` demo findings so their cards show publication
  ages.

The demo findings use real CVE identifiers with CISA KEV and FIRST EPSS data, so the
default **Exploitation (KEV, EPSS)** order shows its effect: KEV-listed findings come
first, then by EPSS. The CVSS scores, vectors and publication dates come from the CVE
records. The `MOSA-DEMO-*` scenarios use real CVEs too, so the walkthrough below searches
for their identifiers.

## Run the Local Mock Stack

The recommended local workflow is to start the mock services via `pm2` using the repository-wide `ecosystem.config.js`:

```bash
pm2 start ecosystem.config.js --update-env
```


- Dependency-Track API: `http://127.0.0.1:8081`

The mock sign-in offers an analyst, a reviewer, a system administrator and a new user.
Signing in does not grant access ([ADR 0042](../docs/adr/0042-access-for-assigned-users-only.md)).
`sysadmin` is the bootstrap system administrator of this stack. Before the backend starts,
pm2 and the VS Code **mosa: Backend** configuration run

```bash
uv run python -m test_setup.seed_user_roles
```

which adds `analyst` and `reviewer` from [`user_roles.json`](user_roles.json) to the user
directory (`data/user_roles.json`) when they are missing from it. It keeps every entry that is
there, so a changed role or team stays; a removed `analyst` or `reviewer` comes back at the next
start. `newcomer` is never seeded. It also copies [`team_mapping.json`](team_mapping.json) to
`data/team_mapping.json` when there is no team mapping yet. To let every signed-in user in instead, start the stack
with `MOSA_ACCESS_MODE=open`.

## Access example

**Continue as a new user** signs in as `newcomer`, whom no directory grants, to try
the way a new user gets access:

1. Continue as a new user. mosa shows the page that says you are waiting for access.
2. Sign out, and continue as system administrator.
3. Open **Settings → User Roles**. `newcomer` is listed under **Waiting for access**.
   Grant a role, or dismiss or block them, and open their **Access record**.
4. Sign out, and continue as a new user again. A granted `newcomer` now gets in;
   a blocked one sees that their access was blocked.

To grant by group instead, leave `newcomer` out of the directory and, as system
administrator, grant the group `mosa-newcomers` under **Groups from the identity provider**.
The mock sign-in sends a `groups` claim for every user (`MOCK_USER_GROUPS` in `mock_dt.py`),
and the local stack reads it with `MOSA_OIDC_GROUPS_CLAIM=groups`:

| User | Groups |
| --- | --- |
| `analyst` | `mosa-staff` |
| `reviewer` | `mosa-reviewers`, `mosa-staff` |
| `sysadmin` | `mosa-admins` |
| `newcomer` | `mosa-newcomers` |

To start over, remove `newcomer` from the user directory under User Roles, remove the
access of `mosa-newcomers`, and unblock `newcomer` if they were blocked. Try removing a grant or blocking with `newcomer` too: the seed gives
`analyst` and `reviewer` back at the next start, but leaves a block in place.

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
for `CVE-2021-25395`, `CVE-2021-1879` or `CVE-2023-24709`. The three findings below have a final Not Affected decision.

| Finding | Final approval by Rita | Default corner badge |
| --- | --- | --- |
| `CVE-2021-25395` | Alex assessed InventoryTeam and Sam assessed PaymentTeam. Rita recorded Global and approved. | Green check |
| `CVE-2021-1879` | Rita assessed InventoryTeam and approved. Sam assessed PaymentTeam. | Yellow flag on the card and InventoryTeam badge |
| `CVE-2023-24709` | Rita assessed Global and approved. There are no team decisions. | Yellow flag on the card, Global tab marked non-compliant |

## MCP assessment examples

In **Vulnerable Project** version **1.0.0**, select the **All** quick view and **Flags → MCP assessments**, then search for `CVE-2024-45306`, `CVE-2025-31055` or `CVE-2019-1069`.

| Finding | Team assessments | Awaiting review | Ready for approval |
| --- | --- | --- | --- |
| `CVE-2024-45306` | InventoryTeam submitted through MCP. PaymentTeam is still open. | Yes | No |
| `CVE-2025-31055` | InventoryTeam submitted through MCP and PaymentTeam assessed manually. | Yes | Yes |
| `CVE-2019-1069` | Rita independently approved both teams’ decisions. | No | No |

## Code evidence example

From the repository root, add a synthetic InventoryTeam call path to the
local mock stack's evidence database (`data/code_analysis_results.sqlite`).

```bash
uv run python -m test_setup.seed_code_evidence
```

Open **Vulnerable Project → All**, search for `CVE-2024-45306`, and
open **Code Evidence**. The report covers `log4j-core` in version **1.0.0**
and explains why the inventory import bypasses the parser. The payment path
remains unexamined. Repeating the command keeps a single report. Seeding
does not apply the suggestion or change the assessment.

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

Every entry in a bundle carries a real identifier from a pool, so KEV, EPSS and the
advisory sources apply to it as they do in production. NVD entries are CVEs from
`cve_pool.txt`; GITHUB entries are GHSA ids and OSV entries are OSV ids from
`advisory_pool.txt`. The heavy bundle has 1,753 KEV-listed catalogue entries, and every
NVD entry has an EPSS score. Bundles have no invented sources or titles. The mock does not
serve KEV or EPSS data; the backend downloads both from CISA and FIRST.

To rebuild the CVE pool from newer feeds, run

```bash
uv run python test_setup/mock_workload.py cve-pool --epss epss_scores-current.csv.gz \
  --kev known_exploited_vulnerabilities.json --count 25000
```

To rebuild the advisory pool from the local advisory index (`data/dt_cache/advisory_index.sqlite3`),
run

```bash
uv run python test_setup/mock_workload.py advisory-pool --index data/dt_cache/advisory_index.sqlite3 --count 12000
```

A bundle whose share for a source needs more identifiers than its pool holds is refused with a message that says so.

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

- `mock_dt.py`: In-memory Dependency-Track and OIDC mock. Its sign-in offers `analyst`, `reviewer`, `sysadmin` and `newcomer`, a user nobody has granted.
- `mock_workload.py`: Loads and expands synthetic workload bundles for `mock_dt.py`; `summarize` prints a bundle's coverage; `cve-pool` rebuilds `cve_pool.txt` from the public KEV and EPSS feeds; `advisory-pool` rebuilds `advisory_pool.txt` from the local advisory index.
- `cve_pool.txt`: 25,000 real CVE identifiers, KEV-listed ones first, then the highest EPSS scores. Workload NVD entries are drawn from it.
- `advisory_pool.txt`: 12,000 real GHSA ids and 12,000 real OSV ids (non-withdrawn, no MAL- records). Workload GITHUB and OSV entries are drawn from it.
- `workloads/heavy/workload.json`: Example heavy workload manifest.
- `user_roles.json`: Grants the mock sign-in's analyst and reviewer. It is the user directory of the real-stack browser test (`frontend/playwright.real-stack.config.ts`) and the seed of the local stack.
- `seed_user_roles.py`: Adds the users of `user_roles.json` that are missing from the local stack's user directory; pm2 and VS Code run it before the backend.
