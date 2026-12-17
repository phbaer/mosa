---
title: mosa Contextual Vulnerability Assessment Framework (mCVAF)
subtitle: Formal framework specification and concept paper foundation
version: 0.2-draft
status: Proposed — not validated
companion: mCVAF-specification-en.md (revision 0.2)
date: 2026-12-17
---

# mosa Contextual Vulnerability Assessment Framework (mCVAF)

## Abstract

Existing vulnerability assessment standards address different questions: Common Vulnerability Scoring System (CVSS) [[1]](#ref-1) characterizes technical severity, the Exploit Prediction Scoring System (EPSS) [[3]](#ref-3) predicts exploitation activity in the wild, Stakeholder-Specific Vulnerability Categorization (SSVC) [[4]](#ref-4) supports stakeholder-specific decisions, and Vulnerability Exploitability eXchange (VEX) [[7]](#ref-7) communicates product applicability. None of these inputs alone establishes the importance of a vulnerability in a particular organizational deployment. mCVAF proposes a standards-aware semantic abstraction layer that integrates these inputs with product knowledge, deployment evidence and structured expert judgment. A versioned resolution process produces canonical assessment factors, which independent evaluation policies transform into contextual severity and remediation importance. The framework preserves source semantics, uncertainty, provenance and reproducibility. This document defines the proposed conceptual model, formal contracts, reference policy and validation agenda. It is opinionated and probabilistic, hence it cannot claim predictive accuracy or standardization.

**Keywords:** vulnerability management, contextual severity, risk-based prioritization, CVSS, SSVC, EPSS, VEX, evidence provenance, decision support.

## 1. Motivation and research questions

A vulnerability identifier describes a weakness, not the actual, concrete organizational risk scenario. Identical vulnerabilities may have different consequences and remediation urgency across product releases and deployments. Manual assessment is expensive and inconsistent; direct aggregation of external scores can double-count information or conflate severity with threat.

mCVAF tries to answer the question whether a shared semantic model can (1) reuse heterogeneous assessment evidence without losing meaning, (2) minimize manual assessment through contextual inheritance, (3) produce transparent, reproducible decisions and (4) support different organizational policies without re-collecting the same evidence.

The proposed approach is the combination of canonical semantics, evidence resolution and policy separation. There are quite some established, existing frameworks; this approach tries to abstract from some, inherit from others, and provide a simplification layer for those assessing risks in a concrete product setup.

## 2. Scope and normative language

mCVAF prioritizes vulnerability response so teams can decide what to address first across products and deployments. An assessment MUST keep affected and unresolved findings visible and actionable throughout their lifecycle. A lower priority, an approved assessment, an exception or an accepted risk MUST NOT mark a finding fixed, remove it from the backlog, or eliminate ownership and follow-up. Mitigations can inform ordering when supported by evidence, but do not by themselves establish remediation. Reassessment MUST occur when material evidence, controls or circumstances change.

Applicability and remediation are distinct decisions. A separately authorized workflow MAY mark an exact scope fixed or not affected when supported by evidence and review. It MUST retain the finding, evidence, scope and history, and MUST NOT extend that conclusion to other scopes. Unknown or unverified applicability stays open. mCVAF does not provide a shortcut for dismissing vulnerabilities.

mCVAF applies to identified software vulnerabilities in products and deployments. Medical products are the first application. The core applies to regulated and unregulated uses. A product assessment can be complete and approved for its declared release scope while deployment risk remains undetermined. The framework does not replace incident response, business impact analysis, safety analysis or formal risk acceptance. It does not estimate an asset-specific probability of compromise without a separately validated model.

MUST, SHOULD and MAY express requirements, recommendations and permissions within this proposed framework. They do not imply requirements imposed by external standards. The companion implementation specification defines engineering details. This paper may propose refinements which then require adjustments before implementation.

## 3. Relationship to existing approaches

| Source | Semantic contribution | Boundary |
|---|---|---|
| CVSS v3.1/v4.0 [[2]](#ref-2) [[1]](#ref-1) | Technical characteristics and severity, environmental and threat metrics where available | Base score is not organizational risk; versions differ |
| SSVC | Decision points and stakeholder-specific action decisions | Tree identity and version matter; final decisions are not interchangeable scores |
| EPSS | Estimated probability of exploitation activity in the wild in the next 30 days | Not probability of compromise of a particular asset |
| Cybersecurity and Infrastructure Security Agency (CISA) Known Exploited Vulnerabilities (KEV) catalog [[5]](#ref-5) | Evidence of known exploitation | Non-listing does not establish absence of exploitation |
| Common Security Advisory Framework (CSAF) [[6]](#ref-6) / VEX | Product-specific applicability and remediation assertions | Scope and justification must be checked |
| Asset and product inventories | Identity, versions, architecture and deployment state | Inventory presence alone does not establish exploitability |
| Business impact analysis | Security requirements and organizational consequences | Requires accountable business ownership |

mCVAF MUST retain source-native records. It is an abstraction layer over those, not a replacement standard or a claim of SSVC/CVSS conformance.

## 4. Conceptual architecture

```mermaid
flowchart TD
  A[Public vulnerability intelligence] --> N[Versioned semantic mappings]
  B[Product evidence] --> E[Canonical evidence assertions]
  U[Domain profiles and intended use] --> E
  O[Applicable obligations] --> P
  C[Deployment evidence] --> E
  D[Reviewer judgments] --> E
  N --> E
  E --> R[Scope-aware evidence resolution]
  R --> F[Effective factor vector]
  F --> S[Contextual severity policy]
  F --> P[Remediation importance policy]
  S --> P
  S --> T[Decision and explanation]
  P --> T
```

The mapping layer translates evidence; the resolver determines effective contextual values; policies determine outputs. No source adapter may silently impose a remediation policy.

## 5. Formal domain model

Let V be the set of vulnerabilities, P the set of product releases, D the set of deployments, C the set of component instances, and T the set of evaluation times. A finding is a tuple `x = (v, p, d, c)` with `d ∈ D ∪ {⊥}`. Release p identifies its product and build revision. Component instance c belongs to p and any specified deployment runs p. A product-only finding uses an absent deployment identifier, not a fictitious deployment. An evaluation is identified by the assessment context, evaluation time, evidence snapshot and policy versions.

Let F be a registry of canonical factors. Each factor f has a typed domain `Dom(f)`, a definition, applicable scopes, permitted acquisition methods, resolution rules and dependencies. `unknown`, `conflict` and `not_applicable` are explicit semantic states distinct from domain values. A resolved assessment is a partial typed vector over F, not a sum of external scores.

### 5.1 Canonical dimensions

| Dimension | Definition | Representative factors | Role |
|---|---|---|---|
| Applicability | Presence of affected functionality and required conditions in scope | Component version, code presence, feature state, VEX | Gate |
| Exposure | Accessibility to a plausible attacker | Network path, entry point, accessible population | Severity input |
| Exploitability | Feasibility of successful exploitation given prerequisites and controls | Complexity, privileges, interaction, reachability, mitigations | Severity input |
| Threat landscape | Observed or predicted exploitation activity | EPSS, KEV, exploit evidence, threat relevance | Importance input |
| Security requirements | Required confidentiality, integrity and availability of the asset | confidentiality, integrity and availability (CIA) requirements, business criticality | Impact input |
| Potential impact | Plausible consequences conditional on successful exploitation | Technical CIA effects, safety, propagation, business harm | Severity input |
| Remediation effort | Resources, dependencies and operational constraints of treatment | Patch complexity, downtime, alternatives | Planning input |
| Assessment confidence | Quality, completeness and consistency of evidence | Evidence strength, freshness, disagreement | Review input |

These dimensions are semantically distinct, not statistically independent. A policy MUST document dependencies and avoid counting the same evidence twice.

### 5.2 Evidence assertions

An assertion is a tuple `a = (id, factor, value, scope, source, method, evidence, confidence, valid_from, valid_until, observed_at, review_state, mapping_version, assumptions, dependencies)`.

Scope identifies vulnerability, product release, component, deployment, intended use, profile, scenario or a valid combination. Acquisition methods are imported, derived, inherited, discovered and estimated. Confirmation is an independent review state. Evidence may reference a raw advisory, inventory observation, test, analysis or documented expert rationale. Confidence is ordinal (low, medium, high, unknown) unless a calibrated alternative is approved.

Assertions MUST be immutable or revisioned. Corrections supersede earlier assertions without erasing history. Unknown values MUST NOT be encoded as zero, false or low.

### 5.3 Assessment contexts and scenarios

Let U denote intended uses, G domain profiles, H consequence scenarios and B versioned sets of obligations. An assessment evaluates a finding in a context `κ = (x, u, Γ, h, b)`, where u and h may be absent, Γ is a finite set of applicable profile revisions and b identifies the obligations assessment. Each scenario records an entry path, prerequisites, affected asset, technical consequence and plausible operational consequence. Distinct outcomes such as disclosure and loss of service MUST remain individually traceable. An absent scenario permits shared evidence collection but cannot settle an unresolved material scenario.

| Scope | Question answered | Reusable result |
|---|---|---|
| Vulnerability | What functionality and conditions does the advisory describe? | Technical facts with their source scope |
| Product release | Which component instance and paths exist in this build? | Approved integration facts and conditional conclusions |
| Intended use and domain | What depends on the affected function, and what harm could follow? | Protection requirements and consequence criteria for matching uses |
| Deployment | Which conditions and controls actually hold here? | Verified local facts and a decision for this deployment and scenario |

A profile can apply across products. A release can serve several uses, and one deployment can serve several workflows. Each material use and scenario MUST be evaluated separately. A deployment without a matching profile can use explicit local evidence for the same required factors. Missing requirements remain unknown.

### 5.4 Domain profiles and obligations

A domain profile MUST declare its identifier, revision, owner, approval and validity, applicability predicate over use and asset characteristics, required factors, protection needs by security property, consequence criteria and evidence requirements. Each extension declares its typed values, meaning, resolution rule and mapping to the common policy, or explicitly requires separate review. An unsupported material extension blocks a final decision. Profiles MUST NOT assert observed deployment conditions.

Medical use is the initial focus. For example, a diagnostic workflow may require integrity of results and a separate assessment of patient harm. A profile for an unrelated service could instead consider loss of work or service interruption. These examples do not establish obligations or supply validated profiles.

Obligations are independent of domain membership. Each rule records its source, applicability conditions (such as jurisdiction, intended use or contract), effective interval, owner, revision and required action or priority floor. The applicability assessment MUST distinguish an approved empty set from an unresolved set. An unregulated use can have contractual or internal obligations. A domain label alone neither imposes nor waives a rule. Unresolved applicability requires review. Apply all compatible actions and the most urgent applicable floor. Route incompatible actions to the accountable owner without silently dropping either.

For overlapping profiles retain all applicable requirements. For the same asset, use and property, combine comparable minimum requirements by taking the highest minimum. Preserve incomparable scales or disputed applicability as a conflict pending review. A local observation cannot waive a protection requirement.


## 6. Semantic mapping and prepopulation

A mapping is a versioned partial function from a source record and its scope to zero or more canonical assertions. Each mapping declares its source schema, target factor, transformation, assumptions and relationship type: exact, partial, derived or unsupported. Exact means semantic equivalence under declared conditions, not merely identical labels.

| Source metric | Canonical target | Mapping constraint |
|---|---|---|
| CVSS AV | Attack vector | Does not establish actual exposure |
| CVSS AC, AT | Complexity, attack requirements | Preserve version-specific meaning; AT absent in v3.1 |
| CVSS PR, UI | Privilege and interaction prerequisites | Do not infer actual IAM or user population |
| CVSS impact metrics | Technical consequences | Do not infer business damage directly |
| CVSS CR/IR/AR | Security requirements | Context-specific; preserve source scope |
| CVSS E / SSVC Exploitation | Exploitation evidence | Version-specific mapping; preserve distinctions |
| CVSS AU / SSVC Automatable | Automation potential | Related, not universally equivalent |
| SSVC Technical Impact | Technical consequences | Partial mapping; retain original decision point |
| SSVC mission or well-being points | Mission or safety context | Tree-specific; no automatic equivalence to local requirements |
| EPSS probability and percentile | Threat indicators | Preserve date and distinct units |
| KEV membership | Known exploitation evidence | Absence means not listed |
| VEX status | Applicability candidate | Validate exact product and justification |

A final CVSS score or SSVC action alone MUST NOT be reverse-engineered into underlying factors. Unsupported mappings produce no invented values. Mapping coverage and semantic loss SHOULD be measured.

## 7. Context resolution and uncertainty

For a context k = κ, time t and factor f, let `A_f(k,t)` be the set of eligible assertions matching the scope and validity interval. A versioned resolver `R_f(A_f, k, t)` returns an effective value or explicit unresolved state, supporting assertion IDs, conflict status and rationale.

Resolution MUST apply factor-specific authority rules. Public facts favor authoritative sources for the fact; actual deployment state favors verified deployment evidence over product defaults. Inheritance is allowed only when scope and assumptions match. Estimates may fill gaps but may not silently override verified evidence. Material contradictions MUST remain visible and trigger review. Expired evidence remains in history but is not eligible as current evidence.

Prepopulation is the process of acquiring, mapping and resolving assertions before human review. Reviewers receive only missing, disputed or policy-required questions, with existing evidence visible. Estimates use anchored ordinal scales and documented assumptions. For example, exposure high means broadly accessible through a relevant attack path; low means a demonstrably restricted path, not merely an undocumented one.

The effective vector and any conservative policy substitutions MUST be stored separately. A provisional high-risk assumption is not a verified high-risk fact.

### 7.1 Specialization and composition

Let `M(s)` be the set of concrete contexts satisfying scope predicate s, including the authorized tenant boundary for private evidence. A context k specializes s when `M(k) ≠ ∅` and `M(k) ⊆ M(s)`. Missing information does not prove containment. A product assessment without a deployment can supply conditional product facts. It makes no claim that all installations satisfy a deployment condition.

```text
eligible(a,k,t) =
    current(a,t) AND permitted(a,k) AND specializes(k,a.scope)
    AND proven(a.assumptions,k,t) AND allowed(a.factor,a.method,k)
A = union by (assertion ID, revision) of authorized team contributions
A_f(k,t) = { a in A | a.factor = f AND eligible(a,k,t) }
```

Only proven predicates pass. Record failed and unknown predicates separately. Current excludes expired, superseded and rejected assertions. Drafts and estimates may inform provisional review but MUST NOT satisfy a requirement for verified evidence. A contradiction between verified claims about the same condition requires review. A verified local observation differing from a declared default specializes that default.

| Evidence | Reuse condition |
|---|---|
| Component and architecture | Matching build, instance and relevant paths, or documented equivalence |
| Conditional product mitigation | Required feature state and assumptions independently established |
| Domain requirement | Matching approved profile, asset and use |
| Actual exposure or local control | Matching deployment and relevant configuration revision |
| Approval or risk acceptance | Exact authorized scope and decision revision only |

Component teams supply code facts, architects supply paths, product owners confirm build coverage, and domain and deployment owners supply consequences and local state. The reviewer resolves the union against required contributions for the declared scope. Missing contributions and unresolved material conflicts block final approval. Submission order MUST NOT affect resolution. Store dependency links to supporting revisions and assumptions. A material change invalidates dependent approvals pending reevaluation while preserving prior decisions and unrelated scopes.


## 8. Formal evaluation model

Let `z = R(A,k,t)` denote the effective vector. Let `πs` and `πi` be versioned severity and importance policies. Define:

```text
S = πs(z)                  contextual severity
I = πi(z, S, obligations)  remediation importance
Q = review_policy(z)       review requirements
W = planning_policy(I, effort, constraints)  treatment plan
```

The source-native technical severity is retained separately. S is a contextual severity class; I is an action priority. Neither is necessarily a probability or monetary loss. In the reference policy, threat indicators affect I but not S. A threat-inclusive risk policy MAY be defined as a distinct output with explicit semantics. Effort and confidence do not reduce computed severity.

### 8.1 Reference ordinal policy

This section restates the companion revision 0.2 policy and identifies refinements for approval. Applicability is affected, verified not affected, fixed, or under investigation. Verified not affected or fixed produces not-applicable severity for the verified scope. A separately authorized workflow may close that scope with supporting evidence and retained history. Confirmed exploitation of the deployment independently triggers incident response even if remediation is already closed.

Exposure and exploitability are classified low, medium or high. Contextual likelihood is high when both are high, low when both are low, and medium otherwise. Here likelihood is an ordinal feasibility proxy, not a calibrated probability. Impact is classified low, medium, high or critical using technical consequences and security requirements; the proposed derivation in [DEC-05](mCVAF-specification-en.md) requires validation. Evaluate each affected asset and property against its applicable protection needs and operational consequences before selecting the highest scenario impact. Credit each control mechanism once. Unknown material inputs receive conservative provisional substitutions under an approved policy.

| Contextual likelihood / impact | Low | Medium | High | Critical |
|---|---|---|---|---|
| Low | Low | Low | Medium | High |
| Medium | Low | Medium | High | Critical |
| High | Medium | High | Critical | Critical |

Base importance: Low=P3; Medium=P2; High or Critical=P1. Confirmed exploitation of the deployment triggers P0 and incident response. Credible active exploitation or KEV plus high exposure imposes P1 minimum. High threat imposes P1 for Medium or greater severity and P2 for Low severity. Approved regulatory and safety obligations may impose further floors. Choose the most urgent applicable floor. Unknown applicability cannot justify closure. Exceptions to deadlines are separate accountable decisions, not changes to computed severity.

Threat thresholds, factor classification anchors, impact derivation and service-level agreements (SLAs) remain configurable and require approval. The reference policy is not a validated risk model. Numerical scoring is optional; a 0–10 index would require explicit scale semantics, aggregation, sensitivity analysis and calibration. Ordinal classes must not be treated as interval measurements without justification.

### 8.2 Worked example

Two deployments share CVSS 9.8 and EPSS 0.65. Both are affected, with high exploitability and high potential impact after considering security requirements. Deployment A has high exposure; B has low exposure. A has high contextual likelihood and Critical severity; B has medium contextual likelihood and High severity. Both receive P1 under the reference policy. This illustrates that severity can differ while action priority remains equal. EPSS is not interpreted as a 65% chance of either deployment being compromised. A change to EPSS alone does not alter severity under this policy.

### 8.3 Installed-base coverage

Freeze the supported releases, relevant component instances, uses, deployments and scenarios at evaluation time. Let K be the expected contexts at the declared reporting scope and E the contexts with current evaluations. Report `K − E` as missing and distinguish unknown inventory coverage from an empty set. A release summary cannot establish installed-base coverage without a deployment inventory.

For each release retain affected, fixed, verified unaffected, unresolved and missing contexts, review status and contributing decision IDs. Report the highest applicable severity and most urgent priority separately with their originating contexts under comparable policies. Keep incomparable policies separate. A summary MUST NOT confer approval or risk acceptance. Claim complete coverage only for a known inventory with every required context reviewed and no material gaps. Coverage of assessments does not imply remediation.

## 9. Required properties and verification

| ID | Property | Verification approach |
|---|---|---|
| F-01 | Source fidelity: native values remain unchanged | Round-trip and provenance tests |
| F-02 | Scope isolation: unrelated deployment evidence cannot affect a finding | Cross-scope tests |
| F-03 | Determinism: identical snapshots and policy versions yield identical outputs and traces | Replay tests |
| F-04 | Missingness safety: missing evidence cannot alone justify lower priority or closure | Unknown/expiry tests |
| F-05 | Explainability: every output identifies effective inputs, substitutions and rules | Trace completeness tests |
| F-06 | Policy independence: policy changes do not mutate source assertions | Version migration tests |
| F-07 | Monotonicity: worsening a severity input cannot lower severity with other effective inputs fixed under the reference matrix | Exhaustive ordinal enumeration |
| F-08 | Threat separation: threat-only updates do not alter reference severity | Metamorphic tests |
| F-09 | Non-discounting: effort or lower confidence cannot reduce computed severity | Metamorphic tests |
| F-10 | Conflict visibility: contradictory material assertions cannot be silently resolved as verified | Conflict fixtures |
| F-11 | Inherit only on proven assumptions | CT-01, CT-02 |
| F-12 | Specialization preserves parent evidence | CT-02 |
| F-13 | Local conclusions remain local | CT-02 |
| F-14 | Isolate domain requirements | CT-03, CT-04 |
| F-15 | Invalidate dependent decisions on material change | CT-05 |
| F-16 | Compose independently of submission order | CT-06 |
| F-17 | Account for every supported context | CT-07 |
| F-18 | Preserve distinct material scenarios | CT-08 |
| F-19 | Bind approval to scope and revisions | CT-05 |
| F-20 | Credit each control effect once | CT-09 |
| F-21 | Keep acceptance within its authorized scope | CT-10 |
| F-22 | Keep affected and unresolved findings visible and owned at every priority | CT-16, CT-17 |
| F-23 | Require separate evidence and authorization for fixed or not-affected status | CT-18 |

See the [context acceptance cases](validation/mcvaf-context-cases.md) for worked inputs and expected results.

Monotonicity is conditional on fixed applicability and comparable factor values; it does not assert that every new piece of evidence must increase risk. A validated correction can legitimately reduce a previously conservative assessment. Missingness safety requires explicit handling of expiry and unresolved conflicts, not just a default value.

## 10. Governance and operational semantics

Public intelligence providers supply source facts; product teams own release-specific applicability and architecture; deployment owners own actual configuration and business owners approve security requirements. Analysts estimate unresolved factors and document evidence. Policy owners approve mappings, thresholds and escalation rules. Risk acceptance requires separate authorization, justification and expiry.

Evaluation records MUST include finding identity, source and evidence revisions, mapping/resolver/policy versions, evaluation time, effective values, provisional assumptions, output and rule trace. Changes to evidence, deployment or policies trigger reevaluation. Historical decisions remain reproducible. Access controls must protect sensitive deployment information and prevent unauthorized overrides.

## 11. Validation and research methodology

The following are proposed hypotheses, not established results:

- H1: prepopulation reduces reviewer effort without degrading assessment quality.
- H2: anchored factors improve inter-reviewer agreement compared with unstructured judgment.
- H3: contextual policies improve prioritization utility relative to CVSS-only or EPSS-only baselines under a fixed remediation capacity.
- H4: provenance and rule traces improve reproducibility and auditability.

Use a retrospective dataset of findings with time-stamped public evidence, product/deployment context, historical decisions and available outcomes. Freeze evidence as of each decision to avoid future-information leakage. Compare against CVSS-only, EPSS-only, an applicable SSVC tree and existing organizational practice. Include prospective shadow-mode evaluation before operational adoption.

Measure prepopulation coverage (eligible factors resolved automatically / eligible factors), reviewer time, correction rate, missingness, conflict rate, ordinal agreement (weighted kappa or suitable multi-rater statistic), urgent-case recall, precision at fixed remediation capacity, and time to action. Evaluate decision utility using explicitly agreed costs of missed urgent cases and unnecessary remediation. Report confidence intervals, missing outcomes and subgroup performance. Historical remediation affects observed exploitation; absence of an incident is not proof of low risk. Do not treat reviewer consensus as objective ground truth.

Perform sensitivity analysis of thresholds and conservative substitutions, test mapping correctness against source definitions, and audit correlated factors for double counting. If numerical probabilities are later introduced, use held-out calibration and proper scoring rules appropriate to the target event. No such validation has yet been performed.

## 12. Limitations and open design questions

- Canonical mappings may lose information; raw records and mapping limitations must remain available.
- Product reachability and deployment controls can be incomplete or stale.
- Expert estimates can be biased and inconsistent; confidence is not a statistical probability.
- The reference likelihood proxy and matrix are policy choices, not empirical risk estimates.
- Security requirements and technical consequences need a fully anchored impact derivation; the companion baseline is a starting point.
- Incident response and remediation closure require independent workflow validation.
- A single universal severity or importance policy may be unsuitable across enterprise IT, product security and safety-critical operational technology (OT).
- External schema mappings and current source versions require verification before production.

Open research decisions include factor granularity, proof of equivalence across builds, evidence authority, threat threshold calibration, treatment of correlated indicators, comparison across independent policy scales and whether a numerical index adds decision value beyond ordinal classes.

## 13. Concept paper development roadmap

Extend this specification into a paper with a systematic related-work review (including CVSS Environmental metrics, SSVC, VEX, risk-based vulnerability management and organizational risk methods), explicit research gap, formal model, implementation prototype, evaluation dataset and methodology, results, threats to validity, discussion and conclusion. Establish novelty only after literature review. Publish anonymized fixtures, policy definitions and mapping versions where permissible to support reproducibility. Reserve the results section until evidence is collected.

## 14. Conclusion

mCVAF proposes a separation between vulnerability intelligence, contextual evidence, normalized assessment semantics and organizational decisions. Its intended value is reusable evidence and explainable policy evaluation, not the creation of an unsupported universal risk number. The framework is ready for conceptual review and prototype design; production adoption depends on semantic verification, governance approval and empirical evaluation.

## References

The entries below provide primary source documentation.

<span id="ref-1"></span>[1] FIRST. [Common Vulnerability Scoring System v4.0 Specification](https://www.first.org/cvss/v4.0/specification-document).

<span id="ref-2"></span>[2] FIRST. [Common Vulnerability Scoring System v3.1 Specification](https://www.first.org/cvss/v3.1/specification-document).

<span id="ref-3"></span>[3] FIRST. [Exploit Prediction Scoring System](https://www.first.org/epss/).

<span id="ref-4"></span>[4] CISA. [Stakeholder-Specific Vulnerability Categorization](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc).

<span id="ref-5"></span>[5] CISA. [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

<span id="ref-6"></span>[6] OASIS. [Common Security Advisory Framework Version 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html).

<span id="ref-7"></span>[7] CISA. [When to Issue VEX Information](https://www.cisa.gov/sites/default/files/2023-11/When-to-Issue-a-VEX-508c.pdf).

<span id="ref-8"></span>[8] CVE Program. [Common Vulnerabilities and Exposures](https://www.cve.org/).

<span id="ref-9"></span>[9] MITRE. [Common Weakness Enumeration](https://cwe.mitre.org/).

<span id="ref-10"></span>[10] NIST. [National Vulnerability Database](https://nvd.nist.gov/).

<span id="ref-11"></span>[11] OSV. [Open Source Vulnerabilities](https://osv.dev/).

<span id="ref-12"></span>[12] BSI. [IT-Grundschutz](https://www.bsi.bund.de/grundschutz).
