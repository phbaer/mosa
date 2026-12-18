# ADR 0034: Direct project assessment integrity

| Item | Status |
|---|---|
| Decision | Accepted by the product owner during the branch review |
| Implementation | Direct project upload, matching, approval and inventory restore |
| Related | [ADR 0023](0023-project-sbom-modes.md), [ADR 0025](0025-automation-users.md), [ADR 0030](0030-package-product-map.md) |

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
independently. A new root key needs its own grant.

Confirm these decisions with a changed build that retains its finding ID,
nested SBOM fixtures, an NVD criterion with a platform prerequisite, a bound
CI retry, and an archive refused after an earlier upload has been read.
