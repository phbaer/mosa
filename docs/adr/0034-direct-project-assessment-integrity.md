# ADR 0034: Direct project assessment integrity

| Item | Status |
|---|---|
| Decision | Accepted by the product owner during the branch review |
| Implementation | Direct project upload, matching, approval and inventory restore |
| Amended | 2026-12-31: a grant covers every version of its root |
| Related | [ADR 0038](0038-project-sbom-modes.md), [ADR 0025](0025-automation-users.md), [ADR 0030](0030-package-product-map.md) |

Direct projects combine evidence from separately owned SBOMs. A package version
can stay the same while its build or dependency path changes, and a valid
SBOM can still omit information required for a verdict.

- Use the assembled inventory and dependency graph as an approval input.
  When those inputs change, keep the rationale and review history, withdraw
  the current signature, and reopen findings in the affected product version.
  A pending direct assessment exports an in-triage state.
- Preserve nested inventory and expose assembly diagnostics in the
  project coverage report. Treat NVD criteria whose platform conditions are
  unevaluated as unknown. Records stored by the earlier parser require a feed
  refresh before their CPEs can establish a match.
- Limit automation tokens to an explicit project and SBOM root. Store an
  identical CI retry once, limit authenticated upload traffic, and cap retained
  SBOM bytes. Project-only tokens from earlier branch builds must be replaced.
- Apply a direct version's archive uploads and root edits in one transaction.

Keeping approvals by finding UUID alone was rejected because stable IDs
identify the subject and can outlive the evidence. Version-wide invalidation
is conservative. It can reopen findings whose own path did not change.
Project-wide upload credentials were rejected because teams can contribute
independently. A new root needs its own grant.

## Amendment: a grant covers every version of its root (2026-12-31)

Implemented. The first form of the grant named the exact root key, which holds
the version of the root (`shop@1.4.0`). A release that raised that version was
refused until a sysadmin created a new token. That invites long lists of tokens
or a constant root version, and it added little: a token could already write
to every version of the project.

- A new grant names the root without its version, the identity that assembly
  uses (package URL without version, else name). It is stored under its own
  scope prefix, `sbom:upload:root-any-version/`.
- Grants for an exact root key keep their meaning and are still available
  through the API (`root_key`). Widening them on upgrade was rejected: a
  credential must not gain rights that nobody granted.
- An SBOM without a root component is identified by its content and has no
  identity to grant.
- A version typed into the root name is refused with an explanation. Cutting it
  off was rejected, because a name may contain `@` and the grant would then
  cover another root.

Consequence: a stolen token can now add another version of its root beside the
current one in a project version. Before, it could only replace that one. A
reviewer sees both under **Sources** and can remove one. A release from before
this change refuses uploads with a new grant.

Confirm these decisions with a changed build that retains its finding ID,
nested SBOM fixtures, an NVD criterion with a platform prerequisite, a bound
CI retry, and an archive refused after an earlier upload has been read.
