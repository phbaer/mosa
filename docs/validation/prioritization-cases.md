# Prioritization acceptance cases

**Status:** Proposed, 2026-12-17. These examples define observable behaviour for
the [prioritization specification](../prioritization-spec.md).

Use a frozen clock, two versions of a fictitious medical product, synthetic CVEs,
and fixed EPSS and KEV snapshots. Use a named test policy with an urgent lane
for affected, exposed KEV findings and a follow-up lane for unresolved inputs.
Production thresholds are a separate policy decision.

| Case | Given and action | Expected result |
|---|---|---|
| PRI-01 Known exploitation | An affected version is exposed, has a low EPSS score, and the CVE is in KEV. | Urgent lane. The explanation names KEV and the affected version. |
| PRI-02 Same CVE across versions | Version 5.2 is exposed and affected. Version 5.3 has an approved fixed verdict. Recalculate both from the same feeds. | The backlog priority identifies 5.2. The 5.3 verdict stays fixed. |
| PRI-03 Likelihood and exposure | Two affected versions have the same protection needs. The test policy ranks an exposed version ahead of an isolated one with the same high EPSS. | The difference is attributable to exposure evidence. |
| PRI-04 Protection needs | Two otherwise identical findings affect optional reporting and an essential safety function. | The fixture policy ranks the essential function earlier and explains the protection need. |
| PRI-05 Missing or stale evidence | EPSS is missing, the KEV snapshot is stale, or a required exploitability control has no current evidence. | Each gap is identified. The policy records follow-up. Missing probability stays unknown. |
| PRI-06 Ambiguous alias | The finding cannot be linked uniquely to a CVE. | EPSS and KEV stay unknown, with an explicit reason. |
| PRI-07 Repeat and review | Reopen a recommendation after a feed refresh, then replay its original snapshots and rule version. | The original recommendation reproduces. A reviewer override records the reason and leaves the assessment history intact. |
