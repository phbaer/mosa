# Test Setup for mosa

This directory contains the mock service implementations used by the local pm2 development stack.

- `mock_dt.py` provides the in-memory Dependency-Track API and an OIDC provider
  with S256 PKCE and JWKS-signed ID tokens. Its role-selection page uses the
  mosa warm-gray and blue-gray palette and follows the browser's light/dark
  preference. `vuln_definitions.json` includes published dates for the
  Log4Shell and `CVE-2025-NEW-03` demo findings so their cards show publication
  ages.
- `mock_tmrescore.py` provides the in-memory tmrescore API.
- `mock_code_analysis.py` provides locally hosted service mocks for analysis integrations.

## Run the Local Mock Stack

The recommended local workflow is to start the mock services via `pm2` using the repository-wide `ecosystem.config.js`:

```bash
pm2 start ecosystem.config.js --update-env
```

The stack starts the Dependency-Track mock. For tests that use tmrescore or code
analysis, [start the optional integration mocks](../docs/development.md#split-backend-and-frontend).
The mock service addresses are:

- Dependency-Track API: `http://127.0.0.1:8081`
- TMRescore API/UI: `http://127.0.0.1:8090`
- Code Analysis API: `http://127.0.0.1:8095`

To stop the stack:

```bash
pm2 delete mock-dt mosa-backend mosa-frontend
```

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

## Files

- `mock_dt.py`: In-memory Dependency-Track and OIDC mock.
- `mock_tmrescore.py`: In-memory tmrescore mock.
- `mock_agentizer.py`: In-memory agentizer mock.
- `mock_code_analysis.py`: In-memory code analysis mock.
