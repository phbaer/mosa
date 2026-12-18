---
title: mosa Contextual Vulnerability Assessment Framework (mCVAF)
subtitle: Formal framework specification
version: 0.5-draft
status: Proposed — not validated
companion: mCVAF-specification-en.md (revision 0.5)
date: 2026-12-18
---

# mosa Contextual Vulnerability Assessment Framework (mCVAF)

## Abstract

Public scores answer different questions. CVSS [[1]](#ref-1) [[2]](#ref-2) describes technical severity, EPSS [[3]](#ref-3) estimates exploitation activity in the wild, and the KEV catalog [[5]](#ref-5) records known exploitation. None of them says how urgent a vulnerability is in a particular product. mCVAF is a **prioritisation** layer for manufacturers: it brings the important findings to the top and does not itself assess them. Level 1 classifies every finding automatically from public facts. Level 2 narrows the result with a few properties that product owners and component teams configure once, such as exposure and the protection needs of the data a component processes. Level 3 uses the results of assessments made in the assessment workflow. Levels 1 and 2 already classify findings that nobody has assessed. Missing information never lowers a result.

Beside the fix priority, mCVAF produces a **communication priority** for what customers and authorities must be told, which is often more urgent than the fix.

mCVAF is a proposal. Its thresholds and priority table are policy choices. Level 1 has been [backtested on public data](validation/mcvaf-level1-backtest.md); levels 2 and 3 have not been validated against real findings.

## 1. Goals and principles

1. **Prioritise, do not assess.** mCVAF orders findings. Applicability, closure, exceptions and risk acceptance belong to the [assessment workflow](assessment-model.md); mCVAF uses their results and never closes anything.
2. **Classified from the start.** Every finding receives a priority as soon as public facts are available, without manual work.
3. **Two dimensions, not one number.** Severity (how bad a successful attack would be here) and threat (how likely an attack is) stay separate classes. The priority is looked up from both, so a team can see which of them changed.
4. **Context refines, absence never lowers.** Context can raise or lower severity. A missing or expired fact leaves the result of the level below unchanged.
5. **Standard semantics where possible.** Context is expressed as CVSS environmental metrics, so each change is a recognisable metric, not a private formula.
6. **No automatic rescoring from derived data.** Values derived from a threat model, a domain profile, dependencies or tools are proposals. They change a priority only after the owner of the scope confirms them.
7. **The supplier's view.** mCVAF serves manufacturers. Product and component context describes what the product enforces; the operator's environment is credited only where the domain profile allows it.
8. **Assessments stay, threat moves.** Context and assessments describe conditions in a release and stay valid while that release is unchanged. EPSS and KEV describe activity in the wild and change daily. A threat change reprioritises every affected release at once, from the installed base of supported releases in the field to forward production, without reopening a single assessment.
9. **Fixing and informing are separate.** A finding can need an urgent statement to customers or a report to an authority without an urgent fix, and the reverse.

MUST, SHOULD and MAY express requirements, recommendations and permissions within this proposal. They do not refer to external standards. The [implementation specification](mCVAF-specification-en.md) defines fields, rules and interfaces.

## 2. Relationship to existing approaches

| Source | Used for | Boundary |
|---|---|---|
| CVSS v3.1 / v4.0 | Base severity; environmental metrics carry levels 2 and 3 | The base score is not the risk in a product |
| EPSS | Threat class | Probability of exploitation activity in the wild within 30 days, learned from observed exploitation attempts; not the probability of compromise of a particular product, and weak where little activity is observed. Scores of different model versions are not comparable |
| CISA KEV | Threat class *Exploited* | Not being listed does not prove absence of exploitation |
| CISA Vulnrichment [[9]](#ref-9) | SSVC Exploitation, Automatable and Technical Impact, and CVSS vectors where NVD has none | Covers a subset of CVEs |
| National CERT advisories | Exploitation evidence, public attention | Scope and wording differ by issuer |
| CSAF / VEX [[6]](#ref-6) [[7]](#ref-7) | Applicability proposals; customer statements | Valid only for the exact product and with its justification |
| SSVC [[4]](#ref-4) | Comparison (section 2.1) | mCVAF does not claim SSVC conformance |
| Threat model | Proposals for level 2 values | Proposals only; see principle 6 |

mCVAF keeps the source records unchanged and adds its own classes beside them. It does not replace CVSS or claim to predict compromise.

### 2.1 Comparison with SSVC

SSVC [[4]](#ref-4) [[10]](#ref-10) has separate decision trees for suppliers and deployers. mCVAF takes the **supplier** view: like the supplier tree, it does not depend on a customer's network. The mapping lets mCVAF results be compared with, or exported to, SSVC. It is a comparison, not a conformance claim; verify it against the tree version in use.

| SSVC supplier decision point (CERT/CC, DT_SP 1.0.0) | Values | mCVAF counterpart |
|---|---|---|
| Exploitation | none, public PoC, active | Threat class: active gives Exploited; otherwise EPSS decides. A public PoC orders findings within a priority (section 4.4) |
| Utility (Automatable combined with Value Density) | laborious, efficient, super effective | Automatable orders findings within a priority. Value density is not used |
| Technical Impact | partial, total | CVSS impact metrics; total roughly corresponds to High impact on confidentiality, integrity and availability |
| Public Safety Impact | minimal, significant | safety_relevant and the safety floors |
| Outcome | defer, scheduled, out-of-cycle, immediate | Release actions (section 4.4): P5–P4 later release, P3 next planned release, P2 out of cycle, P1–P0 immediate |

The deployer tree's *System Exposure* (small, controlled, open) corresponds to exposure local, physical or adjacent; internal_network; internet. Its *Human Impact* corresponds to protection needs, safety_relevant and essential_service.

## 3. The three levels

```mermaid
flowchart LR
  F[Public facts: CVSS, EPSS, KEV, Vulnrichment, CERT advisories] --> L1[Level 1: public baseline]
  TM[Threat model, dependencies, profiles] -. proposals .-> L2
  L1 --> L2[Level 2: product and component context]
  A[Assessment workflow] -->|results| L3
  L2 --> L3[Level 3: assessment results]
  L3 --> P[Fix priority, release action and trace]
  L3 --> C[Communication priority]
  O[Domain profile: floors, minimum threat, obligations] --> P
  O --> C
```

| Level | Scope | Supplied by | Effort | Contributes |
|---|---|---|---|---|
| 1 Public baseline | Vulnerability | Feeds, automatically | None | Base severity, threat class |
| 2 Context | Product or release; team-owned component group; optionally a deployment | Product owner; owning team; deployment owner | Once, then on change | Exposure, runtime role, protection needs |
| 3 Assessment results | Finding, or component version across releases | Assessment workflow | Per finding, where assessed | Applicability, rescored metrics, mitigations |

Level 2 and level 3 describe three context dimensions, named after the terms of BSI IT-Grundschutz [[8]](#ref-8):

| Dimension | German term | Question | Expressed by |
|---|---|---|---|
| Exposure | Exponiertheit | Who can reach the vulnerable function? | exposure, modified attack vector, the internal network shift |
| Exploitability | Ausnutzbarkeit | What does an attacker need to exploit it here? | Modified complexity, attack requirements, privileges and user interaction; reachability of the vulnerable code |
| Protection needs | Schutzbedarf | What is at stake if it succeeds? | Confidentiality, integrity and availability requirements; sensitive_data, safety_relevant, essential_service |

The public threat signals are kept apart from exploitability: they describe activity in the wild, not the conditions in the product.

**Level 1** uses the preferred CVSS vector of the vulnerability for severity and KEV, reports of active exploitation and EPSS for threat. Public proofs of concept and Automatable order findings within a priority.

**Level 2** describes how a product and its components are built and used. A product owner sets defaults for a product or release. A team sets values for the components it owns, which override the product defaults for those components. The properties are few and coarse, so that they can be set without examining individual findings. Product and component values describe what the product itself enforces, for example an interface that only listens locally. Assumptions about the operator's environment, such as network segmentation in a hospital, are deployment values.

**Deployments are optional.** A deployment scope MAY add values for one installation. Deployment values that raise severity always apply. Deployment values that lower it apply only where every domain profile of the product permits it (section 4.5). For medical and automotive products the profiles do not permit it by default.

**Level 3** uses the results of the assessment workflow: whether a finding is affected, rescored CVSS metrics and documented mitigations. mCVAF does not define how these are reached; it requires only that each result names its scope, evidence and expiry, and that *not affected* and *fixed* were reviewed there.

## 4. Formal model

### 4.1 Findings

Let V be the vulnerabilities, P the product releases, C the component instances and D the deployments. A finding is `x = (v, p, c, d)` with c a component of release p and `d ∈ D ∪ {⊥}`: d is either a deployment that runs p, or `⊥` ("bottom"), meaning the finding has no deployment. A finding with `d = ⊥` concerns the release itself, not any particular installation; it MUST NOT be represented by a fictitious default deployment. `⊥` means "no deployment", which differs from a property whose value is unknown.

### 4.2 Context as environmental metrics

Let `b(v)` be the preferred base vector of v. Each level contributes a partial assignment of environmental metrics and mCVAF properties:

```text
e1(x) = ∅                                   level 1 adds no context
e2(x) = e_product(p) ⊕ e_component(c) ⊕ e_deployment(d)
e3(x) = e_assessment(x)                     results of the assessment workflow
e(x)  = e2(x) ⊕ e3(x)                       a ⊕ b: b's values override a's, metric by metric
```

`e_product(p)` combines product and release values, release values overriding. `e_deployment(⊥) = ∅`, and `e_deployment(d)` contains only the values the domain profiles admit.

Only **confirmed** values that are **current** take part. Proposed, rejected and expired values are ignored, so the effective value falls back to the level below. An unknown value is never assigned: the metric stays *Not Defined*, and CVSS then reproduces the result of the level below.

Severity is the CVSS qualitative rating of the base vector with the effective environmental metrics:

```text
S(x) = rating(cvss(b(v), e(x)))   ∈ {None, Low, Medium, High, Critical}
```

Two mCVAF properties are outside CVSS and apply after this calculation: a component that is not part of the delivered runtime has severity at most Low, and a vulnerability without any CVSS rating is treated as High and flagged *unrated*.

The CVSS version is recorded with the severity. Ratings of v4.0 and v3.1 are used as published, although v4.0 tends to score differently; the validation (section 6) compares them. A vulnerability with only a v2 vector is rated from its v2 base score with the v3.1 rating ranges, without environmental metrics, and flagged *v2 only*.

### 4.3 Threat

| Threat class | Condition |
|---|---|
| Exploited | Listed in KEV, SSVC Exploitation *active*, or credible reports of active exploitation, for example in a national CERT advisory |
| Likely | EPSS ≥ 0.10 |
| Possible | EPSS 0.05 to 0.10, or no EPSS value |
| Unlikely | EPSS < 0.05 and no reported exploitation |

The EPSS thresholds belong to an EPSS model version; the values above are proposed for model v2025.03.14. Under that model, scores between about 0.003 and 0.05 hardly differ in how often the vulnerabilities are later exploited, while under the earlier model the range from 0.01 already stood out ([level 1 backtest](validation/mcvaf-level1-backtest.md)). A new model therefore needs new thresholds, approved after a backtest; until then the previous thresholds apply and the threat class is flagged *thresholds uncalibrated*.

A public proof of concept and SSVC Automatable *yes* are not threat conditions. In the backtest, raising Unlikely to Possible for either of them more than doubled the Possible class without catching more later-exploited vulnerabilities. They remain as ordering keys within a priority.

EPSS and KEV apply only when the finding is linked to exactly one CVE. Otherwise both are unknown: the threat class is at least Possible and the finding is flagged *unlinked*. An ambiguous alias never establishes a KEV listing or an Unlikely class.

**Minimum threat class.** EPSS is learned from exploitation attempts that its data partners observe, so it says little about products whose attacks are rarely observed, such as medical devices, industrial controllers or vehicles. A domain profile MAY therefore set a minimum threat class for network-reachable vulnerabilities. Medical risk management follows the same idea: where the probability of exploitation cannot be estimated, the FDA's postmarket guidance [[11]](#ref-11) refers to a reasonable worst-case estimate.

The threat class belongs to the vulnerability, not to a release: every release containing the vulnerability has the same class, and a change applies to all of them at once. It never reopens, expires or overrides a level 2 or level 3 value. Teams cannot change the threat class. Confirmed exploitation in a deployment triggers incident response (P0) independently of the table.

### 4.4 Fix priority and release action

```text
T1(x) = max( T(x), minimum_threat(x) )        minimum from the domain profiles, network vectors only
T2(x) = next(T1(x))   if exposure(x) = internal_network, MAV(x) = N and T1(x) ≠ Exploited
T2(x) = T1(x)         otherwise                (next: Likely → Possible → Unlikely → Unlikely)
P(x)  = most_urgent( M[S(x), T2(x)], floors(x) )
```

CVSS rates network access the same whether it comes from the internet or from an internal network. The shift closes only this gap; adjacent, local and physical exposure already lower the attack vector and do not shift the column. The internal network value must describe what the product enforces, so the shift is consistent with the minimum threat class.

| Severity ↓ / Threat → | Exploited | Likely | Possible | Unlikely |
|---|---|---|---|---|
| Critical | P1 | P1 | P2 | P3 |
| High | P1 | P2 | P3 | P4 |
| Medium | P1 | P3 | P4 | P5 |
| Low | P2 | P4 | P5 | P5 |

Severity None yields P5. `floors(x)` are minimum priorities from domain profiles and approved obligations.

A priority is a **release action**, not a number of days, because manufacturers ship fixes in verified releases:

| Priority | Release action |
|---|---|
| P0 | Incident response |
| P1 | Immediate: out-of-band release, or interim mitigation and customer communication until it ships |
| P2 | Out of cycle: a dedicated patch release |
| P3 | Next planned release |
| P4 | A later planned release |
| P5 | When the component is next updated |

Domain profiles add deadlines where an obligation sets them.

Within a priority, findings are ordered by threat signal (EPSS, then a public proof of concept, then Automatable), then by breadth (the number of releases in the field that contain the finding), then by CVSS score. A finding past the deadline of its release action is flagged *overdue*; the flag does not change the priority.

### 4.5 Communication priority

Customers and authorities have to be informed on their own schedule. The communication priority is computed beside the fix priority and does not change it:

| Class | Triggers | Action |
|---|---|---|
| Report | An actively exploited vulnerability in a released product, where an obligation requires reporting, such as the Cyber Resilience Act's early warning [[12]](#ref-12); an uncontrolled risk under the medical profile | Report within the obligation's deadline and inform users |
| Statement | A Critical or Exploited vulnerability in a component of a released product, even when it is assessed as not affected; a national CERT warning; repeated customer enquiries | Publish a VEX or CSAF statement, with mitigations if there is no fix |
| Routine | Any other affected finding in a released product | Include in the next regular advisory or release notes |
| Announcement | A release in the field that will not receive a fix (section 4.9) | Advisory recommending an upgrade |

A statement that a product is *not affected* is often what customers need most quickly, because their scanners report the vulnerability regardless.

### 4.6 Domain profiles

mCVAF applies to regulated and unregulated domains alike. A domain profile is versioned and approved. The implementation specification proposes a [catalog of profiles](mCVAF-specification-en.md#62-proposed-profile-catalog). A profile defines:

- **Indicators** shown beside the priority, such as *patient-safety relevant*. An indicator MUST NOT change S, T or P. It points the owner to a level 2 or level 3 setting, for example very high integrity requirements or safety impact on subsequent systems (CVSS v4 MSI:S).
- **Floors** for confirmed values, from rule templates. Examples for medical use: a safety-relevant component with a High or Critical severity and an integrity or availability impact is at least P3; a Critical network-reachable flaw in such a component, or a network-reachable disclosure of health data, is at least P2.
- **Minimum threat class** for network vectors (section 4.3).
- **Obligations** with their deadlines and communication actions (section 4.5).
- **Default proposals** for level 2 values, which change nothing until confirmed (section 4.7).
- **Admitted deployment values**: whether deployment values may lower severity.

A product can have several profiles. All their floors and obligations apply and the most urgent wins; the highest minimum threat class applies; deployment values are admitted only if every profile admits them.

### 4.7 Proposals and confirmation

A source can produce a proposal `q = (scope, property, value, source, source_revision)`. A proposal is shown with the priorities it would produce, but it does not take part in `e(x)`. The owner of the scope confirms or rejects it. A confirmed value records who confirmed it and when, and keeps its source. When the source changes, new proposals are created; confirmed values stay until the owner acts, and any difference is flagged.

Proposal sources:

- **Domain profiles:** default values.
- **Threat model:** exposure from trust boundaries, protection needs from classified data, runtime roles; mitigations it records for a matching threat; attack paths; assumptions a finding contradicts.
- **Dependencies:** protection needs inherited along the dependency graph (below).
- **Build and deployment files:** listening interfaces and network policies for exposure; SBOM scope and development dependencies for runtime role.
- **Analysis tools:** reachability of the vulnerable code and build configuration, passed to the assessment workflow as proposals.

Protection needs follow the **maximum principle** of BSI IT-Grundschutz: a component inherits the highest need of the data and processes it serves, through the components that depend on it.

```text
need_π(c) = max { need_π(s) | s is a classified data store, flow or process that c serves, directly or through its dependents }
```

for each property π of confidentiality, integrity and availability. The owner can raise the result where many dependencies add up (*cumulation effect*) or lower it where a component handles only a part that needs less (*distribution effect*); both are recorded with a reason.

### 4.8 Verification first

A priority is only as good as the component match behind it. A finding whose match is uncertain, for example one based only on a product name and version range rather than a package identifier, is flagged *match unverified*. At P1 or P2 it goes to a verification queue first: confirming that the component is present is then the most urgent task, before any fix.

### 4.9 Summaries, missing context and remediation units

A release, product or component group reports its most urgent priority with the findings and versions behind it, separately for the installed base and forward production and for each policy version. A summary lists releases without current results as gaps; it confers no approval.

Each finding lists the level 2 properties that are unset for its scope and the priority each value would produce. The list is a hint: it changes nothing.

Findings that the same change resolves, typically one component upgrade, form a **remediation unit** per release line. A unit takes the most urgent priority of its findings, and the backlog can be ordered by unit. A unit is resolved only for the release lines that receive the change. Each still-supported older release needs its own change, such as a patch release or a backported fix, or remains affected. A release that stays in the field without a fix, because it has reached end of support or no fix is planned, needs an **announcement**: end of support ends the duty to fix, not the duty to inform.

### 4.10 Products without an installed base

Most software is deployed in several versions at once, so mCVAF assumes an installed base by default. A product owner MAY declare that a product has **no installed base**: every deployment is controlled by the owner and runs the current release, as for a single hosted service. The declaration is a confirmed level 2 value and must be withdrawn as soon as an older version runs anywhere. With it, summaries show forward production only and remediation units cover the current release only, without patch, backport or announcement entries. Everything else stays the same.

## 5. Required properties

| ID | Property | Verified by |
|---|---|---|
| F-01 | Every finding with public facts has a severity, threat and priority without manual input | AT-01 |
| F-02 | Missing, unknown, proposed or expired context cannot lower a priority compared with the level below | AT-02, AT-07 |
| F-03 | Derived proposals do not change priorities until confirmed | AT-05, AT-30 |
| F-04 | Domain indicators do not change priorities | AT-06 |
| F-05 | A more severe input or a higher threat class never lowers the priority, other inputs fixed | Exhaustive enumeration of the table |
| F-06 | Teams cannot change the threat class; only confirmed internal network exposure of a network vector shifts the column, never for Exploited | AT-09, AT-20, AT-26 |
| F-07 | Context of one product or component group does not affect another | AT-04 |
| F-08 | Identical inputs and policy versions give identical results | Replay tests |
| F-09 | Each result names, per metric, the level and record that set it | Trace tests |
| F-10 | mCVAF never closes a finding; priority, exception and acceptance leave affected findings open | AT-11 |
| F-11 | Only reviewed *not affected* and *fixed* results of the assessment workflow remove a finding from a scope, and only from that scope | AT-08 |
| F-12 | A summary names the finding and version behind its priority and lists gaps | AT-18 |
| F-13 | Deployment values lower severity only where every domain profile admits it | AT-22, AT-29 |
| F-14 | An ambiguous CVE link cannot establish KEV or an Unlikely threat class | AT-23 |
| F-15 | A working priority and an exception from the assessment workflow are shown beside the computed priority, which stays unchanged | AT-11, AT-24 |
| F-16 | Inherited protection needs follow the maximum principle and apply only once confirmed | AT-32 |
| F-17 | A missing or failed analysis never counts as evidence | AT-33, AT-34 |
| F-18 | A remediation unit is resolved only for the release lines that received the change | AT-38, AT-39 |
| F-19 | A threat change reprioritises all affected releases and leaves their assessments in force | AT-40, AT-41 |
| F-20 | A release in the field without a planned fix requires an announcement; only a confirmed no-installed-base declaration removes older releases from remediation | AT-39, AT-42, AT-43 |
| F-21 | A domain minimum threat class applies to network vectors and cannot be lowered by context | AT-44 |
| F-22 | The communication priority is computed independently of the fix priority and of applicability | AT-45, AT-46 |
| F-23 | A high-priority finding with an uncertain match is verified before it is fixed | AT-47 |
| F-24 | EPSS thresholds are applied for the EPSS model version that produced the score; a model without approved thresholds keeps the previous ones and is flagged | AT-51 |
| F-25 | A vulnerability that becomes Exploited shows its new priority in every affected release within one feed cycle | AT-40, AT-52 |
| F-26 | A public proof of concept and Automatable order findings within a priority and never change the threat class | AT-48, AT-49 |

## 6. Validation

The approach is useful only if levels 1 and 2 separate findings well. Before adoption, measure on real findings:

1. **Spread:** how many findings fall into each priority at level 1 and after typical level 2 settings.
2. **Movement:** how many findings change priority through level 2, and how many through level 3.
3. **Agreement:** whether experienced reviewers rank a sample of findings similarly to mCVAF.
4. **Stability:** how often priorities change through daily EPSS updates.
5. **Domain effect:** how much each profile's floors and minimum threat class change the result compared with the general profile.
6. **Reaction time:** how long it takes from a KEV listing or another report of active exploitation until every affected release shows the new priority. Most exploited vulnerabilities are new when they are listed, so this measures the most important case.

The [worked example](validation/mcvaf-worked-example.md) shows the levels on one synthetic product. Compare against CVSS-only, EPSS-only and SSVC supplier-tree ordering. If most findings remain in one or two priorities after level 2, the level 2 properties or the thresholds need revision. Freeze public facts as they were at each decision to avoid using later information.

The [level 1 backtest](validation/mcvaf-level1-backtest.md) applies this to public data, with later KEV listings as the measure. At three snapshot dates the level 1 priority put three to five times as many later-exploited vulnerabilities into the top 2 % as the CVSS ordering, and as many as EPSS alone or more. P1 held about 1 % of the vulnerabilities and 15–30 % of those later exploited. The backtest led to the thresholds of section 4.3 and to removing proofs of concept and Automatable from the threat class. It measures exploitation only: it cannot show whether the order matches importance in a product, and it says nothing about levels 2 and 3.

## 7. Core and extensions

A first implementation SHOULD contain only the core:

| Core | Extensions, once the core is validated |
|---|---|
| Level 1 with minimum threat class and unlinked handling | Deployment scope |
| Level 2: runtime_role, exposure, protection needs, sensitive_data, safety_relevant, essential_service, release_model | Threat model proposals beyond exposure and data classification |
| Floors and domain profiles | Inherited protection needs |
| Level 3 from the existing assessment results | Analysis tool proposals |
| Release actions and communication priority | Attack paths and broken assumptions |
| Remediation units, verification first, summaries | Working priorities |

## 8. Limitations and open decisions

- The table, the floors and the minimum threat classes are policy choices without calibration. The EPSS thresholds are backtested against later KEV listings for one EPSS model; KEV underrepresents libraries, medical devices and industrial products.
- About half to three quarters of the backlog vulnerabilities later exploited had no public signal beforehand. Level 1 cannot find them early; they rely on reaction time once they are listed and, in regulated domains, on the minimum threat class.
- The exposure column shift is a local rule outside CVSS. Its effect must be checked in the validation.
- v4.0 and v3.1 ratings are compared directly, which may rank equal vulnerabilities differently.
- EPSS coverage and quality differ by product type; the minimum threat class is a coarse correction.
- Findings are evaluated individually. Attack paths from a threat model can point to chains, but only where the model contains them.
- Reachability analysis depends on language- and platform-specific tools. Coverage differs by ecosystem, and a missing or failed analysis is unknown, not evidence of unreachability.
- Fixing instead of assessing pays off only where no older release has to be supported, or where patching or backporting to those releases is planned.
- Context mostly lowers priorities, which creates an incentive to declare favourable values. Ownership, evidence, review and expiry limit this.
- Regulatory deadlines in the profile catalog are summaries for orientation. Their accountable owners must confirm them against the current texts.
- Combining severity and exploitation is not new; SSVC and risk-based tools do similar things. The intended contribution is the cheap level 2 context, its reuse across findings and releases, the separate communication priority and the trace of why each priority changed.

## References

<span id="ref-1"></span>[1] FIRST. [Common Vulnerability Scoring System v4.0 Specification](https://www.first.org/cvss/v4.0/specification-document).

<span id="ref-2"></span>[2] FIRST. [Common Vulnerability Scoring System v3.1 Specification](https://www.first.org/cvss/v3.1/specification-document).

<span id="ref-3"></span>[3] FIRST. [Exploit Prediction Scoring System](https://www.first.org/epss/).

<span id="ref-4"></span>[4] CISA. [Stakeholder-Specific Vulnerability Categorization](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc).

<span id="ref-5"></span>[5] CISA. [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

<span id="ref-6"></span>[6] OASIS. [Common Security Advisory Framework Version 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html).

<span id="ref-7"></span>[7] CISA. [When to Issue VEX Information](https://www.cisa.gov/sites/default/files/2023-11/When-to-Issue-a-VEX-508c.pdf).

<span id="ref-8"></span>[8] BSI. [IT-Grundschutz](https://www.bsi.bund.de/grundschutz).

<span id="ref-9"></span>[9] CISA. [Vulnrichment](https://github.com/cisagov/vulnrichment).

<span id="ref-10"></span>[10] CERT/CC. [SSVC supplier decision model](https://certcc.github.io/SSVC/howto/supplier_tree/). Checked 2026-12-17: decision table DT_SP 1.0.0.

<span id="ref-11"></span>[11] FDA. [Postmarket Management of Cybersecurity in Medical Devices](https://www.fda.gov/media/95862/download), 2016. Checked 2026-12-17: section VI.A on exploitability; section VII.B on uncontrolled risk.

<span id="ref-12"></span>[12] European Commission. [Cyber Resilience Act reporting obligations](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting).
