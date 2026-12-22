# Vulnerability prioritization specification

**Status:** Proposed, 2026-12-17. This specifies a backlog recommendation for
review, alongside the existing CVSS and SSVC workflow.

## Inputs and ownership

Evaluate each vulnerability for each supported product version and deployment
context. Keep the assessment verdict and the original and rescored CVSS values
alongside the recommendation.

| Input | Meaning |
|---|---|
| Exposure | Whether a deployed interface or dependency path makes the vulnerable component reachable. Record the deployment assumptions and supporting evidence. |
| Exploitability | Whether the prerequisites for exploitation are present in that deployment. Record verified controls, their evidence, and any uncertainty. |
| Protection needs | What needs protection and the consequences of compromise, including confidentiality, integrity, availability, and applicable safety and essential functions. |
| EPSS | FIRST's daily estimate of the probability of exploitation in the wild over the next 30 days. Store the CVE, score date, probability, and feed snapshot. |
| KEV | CISA's evidence of known exploitation in the wild. Store catalog membership and the snapshot used for the lookup. A catalog miss conveys only that the CVE was not listed in that snapshot. |

Component teams supply prerequisites and controls. Architecture supplies
exposure evidence. Product and Quality provide protection needs. A reviewer
accepts or changes the recommendation with a recorded reason.

## Decision contract

Use a named, versioned decision table. Specify its input categories, evidence
freshness, precedence, priority bands, and sorting rules before implementation.
For an affected and exposed version, known exploitation takes precedence over
a low EPSS value. High protection needs can require earlier review even when
public threat evidence is sparse. EPSS and KEV can change priority while the
product assessment remains in force. Unknown or stale inputs require an
explicit follow-up or a reviewer decision with documented evidence. An alias
that cannot be resolved to a unique CVE leaves the feed evidence unknown.

Return the proposed priority, the product scope, the reasons that drove the
decision, and the evidence still needed. Record the rules version and exact
input snapshot so the same evaluation can be reproduced later. Show the
highest actionable priority in the backlog with the version that drove it.
Keep deployment assumptions inside mosa.

Start with the [dedicated acceptance cases](validation/prioritization-cases.md).
Source definitions: [FIRST EPSS](https://www.first.org/epss/) and
[CISA Known Exploited Vulnerabilities](https://www.cisa.gov/sites/default/files/2023-11/When-to-Issue-a-VEX-508c.pdf#page=5).
