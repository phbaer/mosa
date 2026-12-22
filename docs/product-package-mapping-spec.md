# Product-to-package mapping specification

**Status:** Proposed, 2026-12-17. This is the implementation specification for
the reviewed mapping proposed in [ADR 0032](adr/0032-reviewed-product-package-mapping.md).
The deployed matching rules and the co-occurrence map are described in
[Vulnerability matching](vulnerability-matching.md).

## Inputs and review

Identify the package by its ecosystem and canonical namespace and name.
Identify the publisher product by source, vendor, and product. Scope the
first implementation to NVD CPEs. Keep the CPE's version range and platform
conditions for the applicability check. Use co-occurrence, name rules, or
labelled offline model output as candidate evidence. Record the source,
input snapshot, and rule or model version. Use public inputs for proposals
and keep deployed inventory and review evidence inside mosa.

Persist candidates and team decisions separately from the rebuildable advisory
mirror. Use the team and Global decision flow described in ADR 0032. Keep
alternatives and conflicts visible for review. A rejected pair stays rejected
until reopened by an authorized reviewer. An accepted mapping identifies a
product and a package. The matcher still evaluates the component version and
any platform conditions before reporting it as affected.

## Changes and reproducibility

Give each accepted map revision a stable identifier. Preview an import or
decision that changes a mapping, including which product versions or findings
would change. On apply, check the reviewed revision again and record the actor,
rationale, and evidence. Retain the previous revision for rollback and recheck
only the matching scope that changed. Keep candidate-only output visibly
provisional and separate from authoritative findings. Document any coexistence
with the current co-occurrence fallback in the rule version used by the run.

Evaluate against the [dedicated acceptance cases](validation/product-package-mapping-cases.md)
and a separately labelled corpus. Measure false links, missed links and unresolved
cases independently. Agreement with the current backend is comparison evidence.
