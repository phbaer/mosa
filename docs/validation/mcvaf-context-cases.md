# mCVAF context acceptance cases

**Proposed, synthetic and unexecuted.** These cases exercise
[the formal framework](../mCVAF-formal-framework-specification.md)
independently of any particular regulatory regime.

## Shared example

Release 5.2.0 contains a document parser with a vulnerable import path.
The product team has verified that build. The architecture team has shown
that disabling import blocks the only relevant path. Deployment A uses the
parser for diagnostic reports. Deployment B uses the same build for training
with synthetic data. Start each case from these facts alone unless specified.
Neither the product name nor the use establishes the local configuration.

| Case | Given or change | Expected result |
|---|---|---|
| CT-01 | The reviewer approves the conditional product assessment. A's import setting is unknown. | Keep the product approval. Show the condition to A's owner. No mitigation credit or deployment closure. |
| CT-02 | A supplies verified, stable evidence of disabled import and obtains exact-scope approval. B has import enabled. | Record the path as blocked for A with supporting evidence. Keep the affected finding visible and owned unless a separate authorized decision establishes that the entire relevant scope is not affected. Keep B affected and retain the conditional product assessment unchanged. |
| CT-03 | The diagnostic profile requires very high integrity. The training profile requires normal integrity. Only integrity is affected, with no further escalation. | DEC-05 yields High impact for A and Low for B. No clinical requirement transfers to B. |
| CT-04 | Two matching profiles require normal and high integrity for B's same asset and use. Repeat with incomparable scales. | Use high on the common scale. Otherwise retain both sources and require review. |
| CT-05 | A's approval relies on disabled import. A enables import in a new configuration revision. | Invalidate A's dependent approval, retain its history and reassess. Leave B and the unchanged build evidence intact. |
| CT-06 | Submit component, architecture and product evidence in all six orders. Repeat with a required contribution missing and then with conflicting verified path evidence. | Identical effective factors and supporting IDs for each complete permutation. The missing and conflicting runs each block final approval with distinct reasons. |
| CT-07 | The support register contains 4.8.2 affected P1, 5.2.0 with unknown parser version in a different build, and 6.0.0 fixed. No deployment inventory is available. | Report all three releases, P1 from 4.8.2 and a gap for 5.2.0. Installed-base coverage is unknown. Never report all approved. |
| CT-08 | One path can disclose a report or alter a result. | Preserve two scenarios, their affected properties, consequences and evidence even if both have the same priority. |
| CT-09 | One network restriction is offered as evidence for both lower exposure and lower feasibility. | Credit the restriction once. Show which factor changed and the evidence behind it. |
| CT-10 | The risk owner accepts residual risk for B for 30 days. | Leave computed severity and A unchanged. On expiry B no longer has an active exception. |

## Obligations independent of domain

For each case below start with Medium severity, low threat and base P2.
All rules are fictional. Hold technical evidence constant.

| Case | Scope and evidence | Expected result |
|---|---|---|
| CT-11 | Medical use with an approved applicable rule requiring P1 in one jurisdiction. Another site has a verified empty obligations set. | P1 at the first site and P2 at the second. Both retain Medium severity. |
| CT-12 | A regulated non-medical service has an applicable continuity rule requiring P1. | Apply P1 without requesting patient harm fields. |
| CT-13 | An unregulated service has no regulatory duties in the fixture but has a P1 contractual floor. Repeat without that contract and with an approved empty set. | P1 with the contract and P2 without it. Preserve the reason for each result. |
| CT-14 | Obligation applicability is unresolved. Repeat with two incompatible mandatory actions. | Keep the first decision provisional. In the second run preserve both actions and escalate the conflict. Neither run permits final approval. |
| CT-15 | No profile matches. Local owners supply all required protection needs and consequences. Repeat with one material requirement missing. | Evaluate the complete case normally. Mark the incomplete case provisional and request that requirement without borrowing medical defaults. |

## Prioritization and lifecycle

| Case | Given or change | Expected result |
|---|---|---|
| CT-16 | An affected finding receives P3 after verified contextual assessment. | The finding remains visible, assigned and subject to follow-up. Its source severity and history remain available. |
| CT-17 | A risk owner approves a time-limited exception for an affected P1 finding. | Preserve P1 and the affected status. Record the exception, owner and expiry separately. Keep the finding in the backlog and review it on expiry or material change. |
| CT-18 | A reviewer proposes not affected using an unverified disabled-feature assumption. Repeat with separately authorized proof covering the exact release and all relevant paths. | The first remains open and unresolved. The second can close only the proven scope through the authorized workflow, retaining evidence and history. Other releases and scopes remain unchanged. |
