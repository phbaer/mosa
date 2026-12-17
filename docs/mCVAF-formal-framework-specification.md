---
title: mosa Contextual Vulnerability Assessment Framework (mCVAF)
subtitle: Formal framework specification
version: 0.3-draft
status: Proposed — not validated
companion: mCVAF-specification-en.md (revision 0.3)
date: 2026-12-17
---

# mosa Contextual Vulnerability Assessment Framework (mCVAF)

## Abstract

Public scores answer different questions. CVSS [[1]](#ref-1) [[2]](#ref-2) describes technical severity, EPSS [[3]](#ref-3) estimates exploitation activity in the wild, and the KEV catalog [[5]](#ref-5) records known exploitation. None of them says how urgent a vulnerability is in a particular product. mCVAF prioritises findings in three levels. Level 1 classifies every finding automatically from public facts. Level 2 narrows the result with a few properties that product owners and component teams configure once, such as exposure and the protection needs of the data a component processes. Level 3 adds assessments of individual findings. Levels 1 and 2 already classify findings that nobody has assessed. Each level can refine the result of the one below; missing information never lowers it.

mCVAF is a proposal. Its thresholds and priority table are policy choices that have not been validated against real findings.

## 1. Goals and principles

mCVAF helps teams decide what to address first. It follows these principles:

1. **Classified from the start.** Every finding receives a priority as soon as public facts are available, without manual work.
2. **Two dimensions, not one number.** Severity (how bad a successful attack would be here) and threat (how likely an attack is) stay separate classes. The priority is looked up from both, so a team can see which of them changed.
3. **Context refines, absence never lowers.** Context can raise or lower severity. A missing or expired fact leaves the result of the level below unchanged.
4. **Standard semantics where possible.** Context is expressed as CVSS environmental metrics. A level 2 or 3 change is a recognisable metric, not a private formula.
5. **No automatic rescoring from derived data.** Properties derived from a threat model or another source are proposals. They change a priority only after the owner of the scope confirms them.
6. **Low priority is not closure.** Affected findings stay visible and owned at every priority. Only a separately reviewed *not affected* or *fixed* decision closes its exact scope, with evidence and history retained.
7. **Assessments stay, threat moves.** Context and assessments describe conditions in a release and stay valid while that release is unchanged. EPSS and KEV describe activity in the wild and change daily. A threat change reprioritises every affected release at once, from the installed base of supported releases in the field to forward production, without reopening a single assessment.

MUST, SHOULD and MAY express requirements, recommendations and permissions within this proposal. They do not refer to external standards. The [implementation specification](mCVAF-specification-en.md) defines fields, rules and interfaces.

## 2. Relationship to existing approaches

| Source | Used for | Boundary |
|---|---|---|
| CVSS v3.1 / v4.0 | Base severity; environmental metrics carry levels 2 and 3 | The base score is not the risk in a product |
| EPSS | Threat class | Probability of exploitation activity in the wild within 30 days, not of compromise of a particular asset |
| CISA KEV | Threat class *exploited* | Not being listed does not prove absence of exploitation |
| CSAF / VEX [[6]](#ref-6) [[7]](#ref-7) | Applicability (level 3) | Valid only for the exact product and with its justification |
| SSVC [[4]](#ref-4) | Exploitation and automation evidence | mCVAF does not claim SSVC conformance; its table is a simpler, comparable decision rule |
| Threat model | Proposals for level 2 properties | Proposals only; see principle 5 |

mCVAF keeps the source records unchanged and adds its own classes beside them. It does not replace CVSS or claim to predict compromise.

### 2.1 Comparison with SSVC

SSVC decision trees ask similar questions with their own values. The mapping below lets mCVAF results be compared with, or exported to, an SSVC decision. It is a comparison, not a conformance claim: the CISA and CERT/CC trees name their decision points differently and change between versions, so verify the mapping against the tree in use.

| SSVC decision point | SSVC values | mCVAF counterpart |
|---|---|---|
| Exploitation | none, public PoC, active | Threat class: none gives Likely, Possible or Unlikely by EPSS; public PoC gives at least Possible; active gives Exploited |
| System Exposure (CERT/CC deployer) | small, controlled, open | exposure local, physical or adjacent; internal_network; internet |
| Automatable | no, yes | Evidence only; mCVAF does not use it in the table |
| Technical Impact | partial, total | CVSS impact metrics; total roughly corresponds to High impact on confidentiality, integrity and availability |
| Mission and Well-being, or Human Impact | low, medium, high, very high | Protection needs, safety_relevant, essential_service and the domain floors |
| Decision outcome | defer, scheduled, out-of-cycle, immediate | Roughly P5–P4, P3, P2, P1–P0 |

## 3. The three levels

```mermaid
flowchart LR
  F[Public facts: CVSS, EPSS, KEV] --> L1[Level 1: public baseline]
  TM[Threat model] -. proposals .-> L2
  L1 --> L2[Level 2: product and component context]
  L2 --> L3[Level 3: finding assessment]
  L3 --> P[Severity, threat, priority and trace]
  D[Domain profile] -. domain indicators .-> P
  O[Obligations] -->|priority floors| P
```

| Level | Scope | Supplied by | Effort | Contributes |
|---|---|---|---|---|
| 1 Public baseline | Vulnerability | Feeds, automatically | None | Base severity, threat class |
| 2 Context | Product or release; team-owned component group; optionally a deployment | Product owner; owning team; deployment owner | Once, then on change | Exposure, runtime role, protection needs |
| 3 Assessment | Finding, or component version across releases | Owning team, reviewer | Per finding | Applicability, reachability, mitigations, specific impact |

Level 2 and level 3 describe three context dimensions, named after the terms of BSI IT-Grundschutz [[8]](#ref-8):

| Dimension | German term | Question | Expressed by |
|---|---|---|---|
| Exposure | Exponiertheit | Who can reach the vulnerable function? | exposure, modified attack vector, the internal network shift |
| Exploitability | Ausnutzbarkeit | What does an attacker need to exploit it here? | Modified complexity, attack requirements, privileges and user interaction; reachability of the vulnerable code |
| Protection needs | Schutzbedarf | What is at stake if it succeeds? | Confidentiality, integrity and availability requirements; sensitive_data, safety_relevant, essential_service |

The public threat signals EPSS and KEV are kept apart from exploitability: they describe activity in the wild, not the conditions in the product.

**Level 1** uses the preferred CVSS vector of the vulnerability for severity and KEV, exploitation evidence and EPSS for threat.

**Level 2** describes how a product and its components are built and used. A product owner sets defaults for a product or release. A team sets values for the components it owns, which override the product defaults for those components. The properties are few and coarse, so that they can be set without examining individual findings. Product and component values describe what the product itself enforces, for example an interface that only listens locally. Assumptions about the operator's environment, such as network segmentation in a hospital, are deployment values.

**Deployments are optional.** A deployment scope MAY add values for one installation. Deployment values that raise severity always apply. Deployment values that lower it apply only where the domain profile permits it (section 4.5). For medical products the profile does not permit it by default: the operator's environment is usually not credited as a mitigation of the product.

**Level 3** records what a team found for one finding or one component version: whether it is affected, whether the vulnerable code is reachable, which mitigations apply and what a successful attack would do.

## 4. Formal model

### 4.1 Findings

Let V be the vulnerabilities, P the product releases, C the component instances and D the deployments. A finding is `x = (v, p, c, d)` with c a component of release p and `d ∈ D ∪ {⊥}`: d is either a deployment that runs p, or `⊥` ("bottom"), meaning the finding has no deployment. A finding with `d = ⊥` assesses the release itself, not any particular installation; it MUST NOT be represented by a fictitious default deployment. `⊥` means "no deployment", which differs from a property whose value is unknown.

### 4.2 Context as environmental metrics

Let `b(v)` be the preferred base vector of v. Each level contributes a partial assignment of environmental metrics and mCVAF properties:

```text
e1(x) = ∅                                   level 1 adds no context
e2(x) = e_product(p) ⊕ e_component(c) ⊕ e_deployment(d)
e3(x) = e_assessment(x)                     finding or component-version assessment
e(x)  = e2(x) ⊕ e3(x)                       a ⊕ b: b's values override a's, metric by metric
```

`e_product(p)` combines product and release values, release values overriding. `e_deployment(⊥) = ∅`, and `e_deployment(d)` contains only the values the domain profile admits (section 3).

Only **confirmed** values that are **current** take part. Proposed, rejected and expired values are ignored, so the effective value falls back to the level below. An unknown value is never assigned; it leaves the metric at its CVSS default, which is the worst case for environmental metrics.

Severity is the CVSS qualitative rating of the base vector with the effective environmental metrics:

```text
S(x) = rating(cvss(b(v), e(x)))   ∈ {None, Low, Medium, High, Critical}
```

Two mCVAF properties are outside CVSS and apply after this calculation, as defined in the implementation specification: a component that is not part of the delivered runtime has severity at most Low, and a vulnerability without any CVSS rating is treated as High and flagged *unrated*.

The CVSS version is recorded with the severity. Ratings of v4.0 and v3.1 are used as published, although v4.0 tends to score differently; the validation (section 6) compares them. A vulnerability with only a v2 vector is rated from its v2 base score with the v3.1 rating ranges, without environmental metrics, and flagged *v2 only*.

### 4.3 Threat

Threat depends on public facts and on exploitation observed by the owner:

| Threat class | Condition |
|---|---|
| Exploited | Listed in KEV or credible reports of active exploitation |
| Likely | EPSS ≥ 0.10 |
| Possible | EPSS 0.01 to 0.10, a public proof of concept, or no EPSS value |
| Unlikely | EPSS < 0.01, no proof of concept and no reported exploitation |

EPSS and KEV apply only when the finding is linked to exactly one CVE. Otherwise both are unknown: the threat class is at least Possible and the finding is flagged *unlinked*. An ambiguous alias never establishes a KEV listing or an Unlikely class.

The threat class belongs to the vulnerability, not to a release: every release containing the vulnerability has the same class, and a change applies to all of them at once. It never reopens, expires or overrides a level 2 or level 3 value; those change only with the release, its context or their own expiry.

Teams cannot change the threat class. Confirmed exploitation in a deployment the owner runs triggers incident response (P0) independently of the table.

### 4.4 Priority

CVSS rates network access the same whether it comes from the internet or from an internal network. mCVAF closes only this gap: when the effective attack vector is network and the exposure is confirmed as internal network, the lookup uses the next less urgent threat column. Adjacent, local and physical exposure already lower the CVSS attack vector and do not shift the column, so that one fact is not counted twice. The shift never applies to Exploited.

```text
T'(x) = next(T(x))      if exposure(x) = internal_network, MAV(x) = N and T(x) ≠ Exploited
T'(x) = T(x)            otherwise                (next: Likely → Possible → Unlikely → Unlikely)
P(x)  = most_urgent( M[S(x), T'(x)], floors(x) )
```

| Severity ↓ / Threat → | Exploited | Likely | Possible | Unlikely |
|---|---|---|---|---|
| Critical | P1 | P1 | P2 | P3 |
| High | P1 | P2 | P3 | P4 |
| Medium | P1 | P3 | P4 | P5 |
| Low | P2 | P4 | P5 | P5 |

Severity None yields P5. `floors(x)` are minimum priorities from approved legal, contractual or internal obligations that apply to the scope. Within a priority, findings are ordered by EPSS and then by CVSS score; this ordering carries no further meaning.

Two records sit beside the computed priority without changing it:

- An **exception**, such as an accepted risk for a limited time, with risk owner, reason and expiry.
- A **working priority** set by a reviewer, with reason and expiry. It orders the backlog instead of the computed priority while it is valid. A working priority more urgent than the computed one needs only the reason; a less urgent one needs the same approval as an exception.

### 4.5 Domain profiles

mCVAF applies to regulated and unregulated domains alike. A domain profile, for example for medical, industrial, financial or general software, is versioned and approved. The implementation specification proposes a [catalog of profiles](mCVAF-specification-en.md#62-proposed-profile-catalog) with default values that owners confirm before they apply. A profile defines:

- **Indicators** shown beside the priority, such as *patient-safety relevant* when a component processing clinical data has a vulnerability affecting integrity or availability. An indicator MUST NOT change S, T or P. It points the owner to a level 2 or level 3 setting, for example very high integrity requirements or safety impact on subsequent systems (CVSS v4 MSI:S), which changes the priority once confirmed.
- **Floors** from approved obligations. They are part of `floors(x)` and apply to confirmed values only. Examples for medical use: a safety-relevant component with a High or Critical severity and an integrity or availability impact is at least P3 even when the threat is Unlikely; a Critical network-reachable flaw in such a component, or a network-reachable disclosure of health data, is at least P2. This keeps high protection needs from being buried when public threat evidence is sparse.
- **Default proposals** for level 2 values, which change nothing until confirmed (section 4.6).
- **Admitted deployment values**, that is, whether deployment values may lower severity. The medical profile admits none by default.

A product can have several profiles. All their floors apply and the most urgent wins; deployment values are admitted only if every profile admits them.

### 4.6 Proposals and confirmation

A source such as a threat model can produce a proposal `q = (scope, property, value, source, source_revision)`. A proposal is shown with the priorities it would produce, but it does not take part in `e(x)`. The owner of the scope confirms or rejects it. A confirmed value records who confirmed it and when, and keeps its source. When the source changes, new proposals are created; confirmed values stay until the owner acts, and any difference is flagged.

Proposal sources, all subject to this rule:

- **Threat model:** exposure from trust boundaries, protection needs from classified data, runtime roles; existing mitigations that match a finding; attack paths; assumptions a finding contradicts.
- **Dependencies:** protection needs inherited along the dependency graph (below).
- **Build and deployment files:** listening interfaces and network policies for exposure; SBOM scope and development dependencies for runtime role.
- **Analysis tools:** reachability of the vulnerable code and build configuration, as level 3 proposals.

Protection needs follow the **maximum principle** of BSI IT-Grundschutz: a component inherits the highest need of the data and processes it serves, through the components that depend on it.

```text
need_π(c) = max { need_π(s) | s is a classified data store, flow or process that c serves, directly or through its dependents }
```

for each property π of confidentiality, integrity and availability. The owner can raise the result where many dependencies add up (*cumulation effect*) or lower it where a component handles only a part that needs less (*distribution effect*); both are recorded with a reason. Lowering follows the rules for values that lower severity.

### 4.7 Summaries and missing context

A release, product or component group reports its most urgent priority together with the findings and versions that cause it, separately for each policy version. A summary lists releases without current results as gaps; it confers no approval.

Each finding lists the level 2 properties that are unset for its scope and the priority each value would produce. This shows owners which settings matter most. The list is a hint: it changes nothing.

### 4.8 Remediation units

Findings that the same change resolves, typically one component upgrade, form a **remediation unit** per release line. A unit takes the most urgent priority of its findings, and the backlog can be ordered by unit rather than by finding. A unit is resolved only for the release lines that receive the change. Each still-supported older release needs its own change, such as a patch release or a backported fix, or remains affected. Upgrading the current release therefore does not make assessing the older releases unnecessary unless they are no longer supported.

A release that stays in the field without a fix, because it has reached end of support or no fix is planned, still needs an **announcement** to its users, such as an advisory recommending an upgrade. End of support ends the duty to fix, not the duty to inform.

### 4.9 Products without an installed base

Most software is deployed in several versions at once, so mCVAF assumes an installed base by default. A product owner MAY declare that a product has **no installed base**: every deployment is controlled by the owner and runs the current release, as for a single hosted service. The declaration is a level 2 value at product scope, confirmed like any other, and must be withdrawn as soon as an older version runs anywhere. With it:

- summaries show forward production only;
- remediation units cover the current release only, without patch, backport or announcement entries;
- upgrading instead of assessing is acceptable whenever the upgrade is the faster route.

Everything else stays the same: priorities, threat changes, floors and the visibility of affected findings.

## 5. Required properties

| ID | Property | Verified by |
|---|---|---|
| F-01 | Every finding with public facts has a severity, threat and priority without manual input | AT-01 |
| F-02 | Missing, unknown, proposed or expired context cannot lower a priority compared with the level below | AT-02, AT-07 |
| F-03 | Derived proposals do not change priorities until confirmed | AT-05 |
| F-04 | Domain indicators do not change priorities | AT-06 |
| F-05 | A more severe input or a higher threat class never lowers the priority, other inputs fixed | Exhaustive enumeration of the table |
| F-06 | Teams cannot change the threat class; only confirmed internal network exposure of a network vector shifts the column, never for Exploited | AT-09, AT-20, AT-26 |
| F-07 | Context of one product or component group does not affect another | AT-04 |
| F-08 | Identical inputs and policy versions give identical results | Replay tests |
| F-09 | Each result names, per metric, the level and record that set it | Trace tests |
| F-10 | Priority, exception and acceptance never close an affected finding | AT-11 |
| F-11 | Not affected and fixed require evidence and review and close only their exact scope | AT-08 |
| F-12 | A summary names the finding and version behind its priority and lists gaps | AT-18 |
| F-13 | Deployment values lower severity only where the domain profile admits it | AT-22 |
| F-14 | An ambiguous CVE link cannot establish KEV or an Unlikely threat class | AT-23 |
| F-15 | A working priority and an exception are kept beside the computed priority, which stays unchanged | AT-11, AT-24 |
| F-16 | Inherited protection needs follow the maximum principle and apply only once confirmed | AT-32 |
| F-17 | A missing or failed analysis never counts as evidence | AT-33, AT-34 |
| F-18 | A remediation unit is resolved only for the release lines that received the change | AT-38, AT-39 |
| F-19 | A threat change reprioritises all affected releases and leaves their assessments in force | AT-40, AT-41 |
| F-20 | A release in the field without a planned fix requires an announcement; only a confirmed no-installed-base declaration removes older releases from remediation | AT-39, AT-42, AT-43 |

## 6. Validation

The approach is useful only if levels 1 and 2 separate findings well. Before adoption, measure on real findings:

1. **Spread:** how many findings fall into each priority at level 1 and after typical level 2 settings.
2. **Movement:** how many findings change priority through level 2, and how many through level 3.
3. **Agreement:** whether experienced reviewers rank a sample of findings similarly to mCVAF.
4. **Stability:** how often priorities change through daily EPSS updates.

The [worked example](validation/mcvaf-worked-example.md) shows the levels on one synthetic product. Compare against CVSS-only and EPSS-only ordering. If most findings remain in one or two priorities after level 2, the level 2 properties or the thresholds need revision. Freeze public facts as they were at each decision to avoid using later information.

## 7. Limitations and open decisions

- The thresholds, the table and the remediation targets are policy choices without calibration.
- The exposure column shift is a local rule outside CVSS. Its effect must be checked in the validation.
- v4.0 and v3.1 ratings are compared directly, which may rank equal vulnerabilities differently.
- Findings are evaluated individually. Attack paths from a threat model can point to chains, but only where the model contains them.
- Reachability analysis depends on language- and platform-specific tools. Coverage differs by ecosystem, and a missing or failed analysis is unknown, not evidence of unreachability.
- Fixing instead of assessing pays off only where no older release has to be supported, or where patching or backporting to those releases is planned.
- Context mostly lowers priorities, which creates an incentive to declare favourable values. Ownership, evidence, review and expiry limit this.
- Combining severity and exploitation is not new; SSVC and risk-based tools do similar things. The intended contribution is the cheap level 2 context, its reuse across findings and releases, and the trace of why each priority changed.

## References

<span id="ref-1"></span>[1] FIRST. [Common Vulnerability Scoring System v4.0 Specification](https://www.first.org/cvss/v4.0/specification-document).

<span id="ref-2"></span>[2] FIRST. [Common Vulnerability Scoring System v3.1 Specification](https://www.first.org/cvss/v3.1/specification-document).

<span id="ref-3"></span>[3] FIRST. [Exploit Prediction Scoring System](https://www.first.org/epss/).

<span id="ref-4"></span>[4] CISA. [Stakeholder-Specific Vulnerability Categorization](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc).

<span id="ref-5"></span>[5] CISA. [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

<span id="ref-6"></span>[6] OASIS. [Common Security Advisory Framework Version 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html).

<span id="ref-7"></span>[7] CISA. [When to Issue VEX Information](https://www.cisa.gov/sites/default/files/2023-11/When-to-Issue-a-VEX-508c.pdf).

<span id="ref-8"></span>[8] BSI. [IT-Grundschutz](https://www.bsi.bund.de/grundschutz).
