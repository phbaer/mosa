# mosa threat model

**Status** Current for the retirement of Agentyzer and vscorer and the introduction of workspace cleanup, supervised restore and post-update instance checks. Reviewed 2026-12-11 against the branch source, packaged Compose configuration and isolated backend tests. Production ingress, host permissions, identities, external services and deployment-specific overrides were outside this review.

## Production baseline

Assume an unauthenticated Internet user can reach every listener, including the backend directly. Give no credit for a VPN, firewall, TLS terminator, trusted local network or private Git repository. Include enabled optional services, plaintext configurable endpoints, overprivileged service credentials, a remote build worker, publicly readable dumps and archives, and a writable share of the live data directory. These are review assumptions, not observations about a running installation. A public file share, for example, is an operator exposure path distinct from the HTTP routes mosa ships.

Include an operator attempting to enable the privileged development identity. Packaged startup now refuses that configuration. Retain the directly published HTTP backend and public file shares as adverse operator overrides. Keep application-enforced limits and fixed HTTPS feed URLs in the model. External provider internals remain out of scope; their exposed interfaces and the data crossing them are in scope.

## Scope and trust boundaries

| Boundary | Assets and operations crossing it |
| --- | --- |
| Browser or external MCP client → ingress → mosa | OIDC sessions authorize interactive work. Sysadmin and reviewer are independent capabilities. MCP bearer tokens can submit team drafts and evidence with analyst authority. Treat agent text, attachment names and content as untrusted. |
| mosa → independently operated services | The IdP establishes identity. When assessment email display is enabled, interactive sessions can resolve named user IDs to their recorded email in batches of up to 100. MCP-authored content resolves the token owner. Machine tokens cannot use the lookup. Only sysadmin sessions may list identities holding live-update streams. A separate sysadmin setting permits sending participants’ emails to Dependency-Track in assessment headers, where they can persist in audit history. Both email disclosures default to off. Operators can independently omit named MCP agents from exported attribution. The Dependency-Track service key reads portfolio data and exports decisions. Without an explicit API URL, its destination is the configured HTTPS frontend origin. The operator must route `/api/v1` there to the trusted Dependency-Track service. Public KEV and Vulnrichment requests cross a separate boundary. Packaged startup requires HTTPS for Dependency-Track and OIDC, including the public callback. Discovered OIDC endpoints are checked before use. The bundled public feed URLs use HTTPS. |
| mosa → operator-managed volume | Assessments, outbox, identities, rules, evidence and its attachments share the installation. Workspace cleanup is an interactive sysadmin operation over specific retired filenames. The evidence database remains live. The volume and its backups contain sensitive review and identity data. |
| Operator → backup and restore | Online export snapshots state. Offline restore can replace it. Instance and export locks coordinate operations. Packaged deployments create daily dumps with seven-copy retention by default. Portable dumps rely on filesystem permissions and operator-managed encryption outside the host. |
| Optional archive publisher → Git remote | The publisher reads expanded project archives, encrypts them to the operator’s age public recipient and pushes ciphertext over host-verified SSH. This Git integration remains after removal of analyzer repository access. |
| Workspace → build worker → registry | Both Dockerfiles consume local inputs. The release workflow builds from the checkout using Buildah. Trust in a build worker differs from trust in the published runtime image. |

The browser and MCP client are outside the service boundary even on an internal network. Agentyzer, vscorer, their queues, analyzer clones and model-provider calls have no active application flow. Historical dumps may still contain their records. The [archived analysis](../archive/threat-model-results/report.md) describes the earlier architecture.

## Findings after hardening

Priorities describe the original unmitigated impact under the public-production baseline.

| Original priority | Finding | Implemented control and remaining exposure |
| --- | --- | --- |
| Critical | Privileged development identity on a public API | Both packaged images reject the sign-in bypass at startup. Importing the ASGI application directly applies the same check. Source-based development launches remain an operator trust boundary. [Startup validation](../../mosa/production_security.py) |
| Critical | Publicly readable backups or writable live state | Packaged startup requires a private data directory; new state defaults to owner-only permissions. Git snapshots are encrypted before publication. A root-operated file share, access through the service account, separately configured directories, existing plaintext Git history or manually published dumps still require operator action. Restrict shares and repository access, encrypt dumps before transfer, keep the age identity offline and verify recovery. [Deployment](../deployment.md#compose) · [Backup and restore](../backup-and-restore.md) |
| High | Plaintext upstream credentials | The packaged app requires HTTPS frontend, OIDC authority, callback and DT URLs; checks discovered OIDC endpoints; and rejects plaintext DT clients. The archive publisher allows SSH only and pins its server through the supplied known-hosts file. Operators must control their trusted CAs, Git host pins and destination permissions. [Authentication](../../mosa/auth.py) · [Publisher](../../scripts/archive-publisher/publish.sh) |
| High | Public HTTP gateway | Compose binds nginx to IPv4 loopback; the app port is unpublished. The HTTPS public origin makes session cookies Secure. The operator supplies the TLS reverse proxy. Re-publishing the plaintext listener or giving external clients container-network access reintroduces transport exposure. [Compose](../../compose.yml) |
| High | Archive helper inherits unrelated credentials | Only archive-specific environment variables, its single deploy key, host pins, expanded archive input and publisher state are supplied. The age private key stays outside the helper. [Compose](../../compose.yml) |
| High | Unrestricted build context | Both application images use a root allowlist. The publisher builds from its own restricted subdirectory. A compromised builder can still see permitted source and build inputs. [Context rules](../../.dockerignore) |
| Medium | Concurrent replacement during cleanup | Cleanup pins the reviewed inode, renames the entry into an owner-only directory on the same filesystem and verifies identity before unlinking. An unexpected replacement is retained for recovery. A process with mosa’s own filesystem privileges remains trusted. [Cleanup implementation](../../mosa/workspace_cleanup.py) |

A compromised sysadmin session can replace instance data and role assignments with a selected local backup. The session-only API accepts direct regular dump files in the backup directory. The supervisor pins the selected file, revalidates it, and quiesces the backend before journaled replacement. Its control database is private and outside the restored volume. A new packaged image verifies a backup before starting migrations. Legacy cold archives can contain token digests and rollback journals. Restrict read and write access to the backup directory. Insufficient backup space stops the upgrade. A writer with control of the data volume can alter both records and the local completeness baseline. Retain an independently protected pre-update dump.

## Analysis evidence

The [executable model](model.py) uses OWASP pytm 1.3.1. The updated [inventory](findings.tsv) contains **362 rule matches across 76 distinct rules**. The model still includes externally re-exposed HTTP and storage, because neither Compose nor application code can enforce host network and sharing policy. Generic rules also match processes without a corresponding SOAP or LDAP input. Treat each match as a prompt to inspect a concrete boundary.

Both application images built with isolated release fixtures and build-only certificate trust. The full backend suite passed (2,357 tests and 175 subtests). Verification on disposable fixtures included an HTTPS OIDC round trip with a Secure session cookie, rejection of the packaged development bypass, unauthenticated 401 responses at both the backend and nginx, an SSH archive push, rejection of an HTTP Git remote, decryption and comparison of the archived file, exclusion of a synthetic application secret from the publisher’s resolved Compose environment, and exclusion of sensitive sentinel files from the build context. Backend tests cover authorization, restore, production settings and a concurrent cleanup replacement. Actual deployment TLS, file shares, remote ACLs and historical copies remain unverified.

From the repository root, regenerate the inventory and render the data-flow diagram locally:

```sh
uv run --script docs/threat-model/model.py > docs/threat-model/findings.tsv
uv run --script docs/threat-model/model.py --dfd | dot -Tsvg -o /tmp/mosa-threat-model.svg
uv run --frozen --group dev pytest -q --no-cov tests/test_production_security.py tests/test_auth.py tests/test_access_tokens.py tests/test_mcp_server.py tests/test_code_evidence_routes.py tests/test_workspace_cleanup.py tests/test_backup_restore.py tests/test_ssvc_enrichment_services.py
```
