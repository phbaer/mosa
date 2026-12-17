Implementation specification \| VM-SPEC-001 \| Version 0.3 \| 17 December 2026

Status: Proposed baseline for engineering and security governance approval.

# 1. Purpose and scope

Implement the three-level prioritisation of the [formal framework](mCVAF-formal-framework-specification.md): an automatic public baseline (level 1), product and component context (level 2) and finding assessments (level 3). Each finding receives a severity class, a threat class and a priority P0–P5, with a trace of the level and record behind every input. The [acceptance cases](validation/mcvaf-context-cases.md) define the expected results.

All thresholds, targets and tables in this document are proposed local policy, not requirements of CVSS, EPSS, KEV or SSVC. Approve and version them before production use. MUST denotes required behaviour, SHOULD recommended behaviour.

## Abbreviations

- CVSS: Common Vulnerability Scoring System [[1]](#ref-1) [[2]](#ref-2). EPSS: Exploit Prediction Scoring System [[3]](#ref-3).
- KEV: Known Exploited Vulnerabilities catalog [[5]](#ref-5) of the Cybersecurity and Infrastructure Security Agency (CISA).
- SSVC: Stakeholder-Specific Vulnerability Categorization [[4]](#ref-4). CSAF: Common Security Advisory Framework [[6]](#ref-6). VEX: Vulnerability Exploitability eXchange [[7]](#ref-7).
- Exposure (*Exponiertheit*), exploitability (*Ausnutzbarkeit*) and protection needs (*Schutzbedarf*) are the three context dimensions of the [formal framework](mCVAF-formal-framework-specification.md#3-the-three-levels).
- CVE: Common Vulnerabilities and Exposures. OSV: Open Source Vulnerabilities. SBOM: software bill of materials. PoC: proof of concept.

# 2. Level 1: public baseline

Level 1 runs without manual input for every finding.

| Field | Values | Source |
|---|---|---|
| cvss_vectors | Version, vector, score, issuer; several per vulnerability | CNA or vendor, NVD, OSV, GHSA |
| epss, epss_percentile | Decimal [0, 1], score date, may be missing | FIRST EPSS |
| kev_listed | true / false, catalog date | CISA KEV |
| exploit_evidence | active / poc / none_reported | KEV, vendor, trusted reports |
| vex_status | affected / not_affected / fixed / under_investigation, with justification | Supplier CSAF or VEX |

**L1-01 Preferred vector.** Use the vector of the vendor or CNA, then NVD, then other sources; prefer CVSS v4.0 over v3.1 over v2 from the same issuer. Keep all vectors and show disagreements. Never reconstruct a vector from a score.

**L1-02 Unrated.** Without any CVSS vector, use a qualitative severity published by an advisory source. Without that, treat severity as High and flag the finding *unrated*.

**L1-02a v2 only.** With only a v2 vector, rate the v2 base score with the v3.1 ranges (Critical from 9.0), apply no environmental metrics and flag the finding *v2 only*. runtime_role and the exposure column shift still apply.

**L1-02b CVE link.** Use EPSS and KEV only when the finding's identifiers resolve to exactly one CVE. Otherwise treat both as unknown, use at least threat class Possible and flag the finding *unlinked*, naming the candidate identifiers.

**L1-03 Threat class.** Exploited: KEV-listed or active exploitation reported. Likely: EPSS ≥ 0.10. Possible: EPSS 0.01–0.10, a public PoC, or no EPSS value. Unlikely: EPSS < 0.01 and no PoC or reported exploitation.

**L1-04 Stability.** A higher threat class applies at once. A lower class applies only after the lower EPSS value has held for 14 days.

**L1-05 Freshness.** Fetch EPSS and KEV daily and other feeds at least daily. Keep the raw record, issuer, retrieval time and content hash. On a failed import keep the last values and flag them stale (EPSS and KEV after 48 hours, other feeds after 7 days). Stale values cannot lower a threat class.

**L1-07 Threat changes.** When the threat class of a vulnerability changes, re-evaluate every release that contains it, in the installed base and in forward production. Keep all level 2 and level 3 values in force; do not reopen, expire or re-request assessments. Notify the owners of the releases whose priority rose, starting with releases in the field.

**L1-06 Supplier VEX.** A supplier's *not_affected* or *fixed* status is shown as a proposal for level 3. It closes nothing by itself.

# 3. Level 2: product and component context

## 3.1 Scopes

| Scope | Owner | Applies to |
|---|---|---|
| Product | Product owner | All releases of the product |
| Release | Product owner | One release; overrides product values |
| Component group | Owning team | The components the team owns, in all products or in named products; overrides product and release values |
| Deployment (optional) | Deployment owner | One installation of a release; overrides the other scopes, subject to CTX-06 |

When the component groups of two teams cover the same component with different values, apply the value giving the higher severity and flag the conflict to both teams.

## 3.2 Properties

| Property | Values | Effect |
|---|---|---|
| runtime_role | delivered / build_only / test_only / unknown | build_only or test_only: severity at most Low, unless the scope is marked supply-chain relevant |
| exposure | internet / internal_network / adjacent / local / physical / unknown | Modified attack vector: N, N, A, L, P. Lowers MAV only, never raises it above the base vector |
| confidentiality_need, integrity_need, availability_need | normal / high / very_high / unknown | CR, IR, AR: L, M, H |
| safety_relevant | yes / no / unknown | A failure could harm people or the environment. Used by indicators and floors (section 6) |
| essential_service | yes / no / unknown | The component supports a service others depend on, such as supply, care or payment. Used by floors |
| sensitive_data | none / personal / health / financial / credentials / unknown, several allowed | Data the component processes. Used by floors |
| release_model | installed_base (default) / no_installed_base | Product scope only. no_installed_base: every deployment is controlled by the owner and runs the current release (DEC-09) |
| domains | One or more domain profile IDs | Selects indicators, floors, default proposals and deployment credit |

`unknown` assigns nothing; the metric stays *Not Defined*.

Exposure internal_network also shifts the priority lookup by one threat column for network vectors (DEC-02); the other values act through MAV only, so that one fact is not counted twice. Product, release and component values describe what the product enforces, such as an interface bound to localhost or a protocol only reachable on a local bus. A restriction that depends on the operator, such as network segmentation, is a deployment value.

## 3.3 Rules

**CTX-01 Confirmation.** A value takes effect only when the owner of its scope confirms it. Each value records owner, confirmer, time, reason, source and review date.

**CTX-02 Impact preview.** Before confirmation, show how many findings would change priority and in which direction.

**CTX-03 Lowering values.** A value that lowers severity requires a reason. The policy MAY require a second confirmer for exposure local or physical and for runtime roles other than delivered.

**CTX-04 Review.** Values are due for review after 12 months by default and flagged 30 days before. An overdue value that lowers severity stops applying; a value that raises severity stays.

**CTX-05 History.** Changes are revisioned. A change re-evaluates the affected findings and keeps their earlier decisions.

**CTX-06 Deployment values.** A deployment value that raises severity always applies. One that lowers severity applies only if every domain profile of the product admits deployment credit. The medical and automotive profiles admit none by default; such values are kept and shown, but not credited.

## 3.4 Proposals from a threat model

A threat model can propose level 2 values. Proposals never change a priority by themselves (formal framework, section 4.6).

**TM-01 Mapping.** Map threat model elements to components by package identifier or by the patterns of the team mapping. Unmapped elements produce no proposals and are listed.

**TM-02 Derivation.** An element reachable across an internet trust boundary proposes exposure internet. An element reached only by internal flows proposes internal_network. Classified data stores and flows propose the protection needs of the data they hold or carry, taking the highest per property. Elements used only to build or test propose the matching runtime role.

**TM-03 Review.** Show each proposal with its source element, threat model revision and impact preview. The owner confirms, edits or rejects it.

**TM-04 Changes.** A new threat model revision creates new proposals. Confirmed values stay until the owner acts; differences from the new proposals are flagged.

**TM-05 Mitigations.** Match a finding's CWE and impact to the threats of the elements its component maps to. A threat the model records as mitigated proposes that mitigation as level 3 evidence, naming the metric it would change. The team confirms or rejects it under ASM-01.

**TM-06 Attack paths.** When findings lie on one path of the model from an entry point to an asset, show an *attack path* indicator on each, naming the others. The indicator may propose a higher severity for the path's last finding; it never lowers anything.

**TM-07 Assumptions.** When a finding contradicts an assumption recorded in the model, such as "the parser only receives trusted input", flag the threat model element for review and name the finding.

## 3.5 Inherited protection needs

**INH-01 Graph.** Build the graph from the classified data stores, flows and processes of the threat model to the components that serve them, then along the SBOM dependency tree to their dependencies.

**INH-02 Maximum.** Propose for each component and property the highest need found along the graph (maximum principle). sensitive_data, safety_relevant and essential_service are inherited the same way.

**INH-03 Adjustments.** The owner may raise a proposal for many dependencies adding up (cumulation effect) or lower it for a component handling only a less sensitive part (distribution effect), with a reason. Lowering follows CTX-03.

**INH-04 Other sources.** Listening interfaces and network policies in container and deployment files propose exposure. SBOM scope (CycloneDX `required`, `optional`, `excluded`) and lockfile development dependencies propose runtime_role.

# 4. Level 3: finding assessment

Level 3 values come from teams or are proposed by analysis tools (section 4.1).

| Field | Values |
|---|---|
| scope | finding / component version in one release / component version in all releases |
| applicability | affected / not_affected / fixed / under_investigation, with VEX justification |
| environmental metrics | Modified base metrics of the vector's CVSS version, for example MAV, MAC, MAT, MPR, MUI, MVC, MVI, MVA, MSC, MSI, MSA |
| mitigations | Description, the metric each one affects, evidence |
| rationale, evidence_refs | Text, links |
| confidence | assumption / indirect evidence / verified |
| expires_at | Date |

**ASM-01 Credit once.** Each metric change names its reason. One mitigation changes one metric.

**ASM-02 Closure.** *not_affected* and *fixed* require evidence and a second person, and close only the stated scope. The finding and its history remain.

**ASM-03 Lowering.** A level 3 change that lowers severity below the level 2 result requires review. Raising does not.

**ASM-04 Expiry.** Assumptions expire after 90 days, other values after 12 months or on a material change of the component, release or level 2 value they depend on. On expiry the finding falls back to level 2.

## 4.1 Automated evidence

**AUT-01 Proposals only.** Reachability analysis, build configuration and supplier VEX produce level 3 proposals. A team confirms them; *not_affected* still needs evidence and a second person (ASM-02).

**AUT-02 Tool record.** Record the tool, its version, the ecosystem, the analysed build and the result: reachable, not reachable, not compiled in, or not analysed. Reachability needs language- and platform-specific tools, for example call-graph analysis for Go, Java or JavaScript; for many ecosystems, native code and vendored binaries no tool may be available.

**AUT-03 No result is unknown.** A missing, failed or unsupported analysis leaves the finding unchanged and is shown as *not analysed*. Analysis coverage per ecosystem is reported.

**AUT-04 Justification.** A confirmed *not reachable* result becomes *not_affected* with the VEX justification *vulnerable code not in execute path*; *not compiled in* becomes *vulnerable code not present*. Both are tied to the analysed build and expire with it.

**ASM-05 Reuse.** An assessment of a component version applies in another release only when the component version and the level 2 values it relies on match. Otherwise it is shown there as a suggestion.

# 5. Decision

**DEC-01** Compute severity from the preferred vector with the effective environmental metrics (levels 2 and 3, confirmed and current), then apply L1-02 and runtime_role.

**DEC-02** If the confirmed exposure is internal_network, the effective attack vector is network and the threat class is not Exploited, use the next less urgent threat column. Look up the priority in the table of the formal framework (section 4.4) and apply the most urgent obligation floor.

**DEC-03** Confirmed exploitation in an owned deployment opens a P0 incident, also when the finding is closed.

**DEC-04** Order findings within a priority by EPSS, then CVSS score. A finding without EPSS sorts as EPSS 0.01, the lower bound of Possible, and keeps its flag.

**DEC-05** Record exceptions (risk owner, reason, measures, expiry) beside the priority without changing it.

**DEC-06 Working priority.** A reviewer may set a working priority with reason and expiry. It orders the backlog while valid; the computed priority stays visible. A less urgent working priority needs the approval required for an exception. On expiry or a change of the computed priority, the working priority is flagged for review.

**DEC-07 Summaries.** Report the installed base (supported releases in the field) and forward production (releases in development) separately. For a release, product and component group, report the most urgent priority with the findings and versions behind it, per policy version. List releases without current results as gaps.

**DEC-08 Missing context.** For each finding, list the unset level 2 properties of its scope and the priority each possible value would give. Order the list by the largest possible change.

**DEC-09 Remediation units.** Group the findings of a release line that one change resolves, typically an upgrade of one component to a version fixing all of them, into a remediation unit. A unit takes the most urgent priority of its findings and orders the backlog when the view groups by unit. For each still-supported release line that contains the findings, show whether a fix is planned (upgrade, patch release or backport) or the line stays affected. A unit is resolved per release line; resolving it for the current release changes nothing for the older ones. A quick upgrade instead of an assessment is sensible only where no supported older release contains the finding, or where the change is planned for all of them.

For each release line in the field that will not receive the change, because it has reached end of support or no fix is planned, create an **announcement** action: an advisory to its users naming the finding and the recommended upgrade. The finding stays affected for that line.

With release_model no_installed_base, a unit covers the current release only, and no patch, backport or announcement entries are created. The value lowers effort, so it needs a reason under CTX-03 and must be withdrawn as soon as an older version is deployed anywhere.

See the [worked example](validation/mcvaf-worked-example.md) for these rules applied to one synthetic product.

Proposed remediation targets: P0 24 hours, P1 7 days, P2 30 days, P3 90 days, P4 180 days, P5 with the next planned update. Targets start when the finding is first classified. A higher priority may shorten a target, never extend it.

# 6. Domain profiles

mCVAF is not specific to one domain. A domain profile has an ID, revision, owner and approval date, and defines:

- **Default proposals** for level 2 values. They are proposals like those of a threat model (TM-03): they change nothing until the owner of the scope confirms them.
- **Indicators** shown beside the priority, such as *patient-safety relevant*. An indicator links to the level 2 or 3 setting that would reflect it, such as integrity_need very_high or MSI:S, and does not change the priority.
- **Floors** for confirmed values, chosen from the templates in 6.1.
- **Deployment credit**: whether deployment values may lower severity (CTX-06).
- **Obligations**, each with source, applicability, validity, owner and the floor or action it requires, such as a reporting duty. An unresolved applicability flags the finding for review; it does not lower anything.

A product may have several profiles. All their floors and actions apply, the most urgent floor wins, default proposals take the highest protection need, and deployment credit applies only if every profile admits it.

## 6.1 Floor templates

All templates require a severity of High or Critical, computed with the effective metrics, and confirmed level 2 values.

| Template | Condition | Purpose |
|---|---|---|
| SAFE-1 | safety_relevant, integrity or availability impact | Keeps safety-relevant findings out of the lowest priorities |
| SAFE-2 | safety_relevant, severity Critical, effective attack vector network | Network-reachable critical flaws in safety-relevant components |
| DATA-1 | sensitive_data includes a category named by the profile, confidentiality impact High, effective attack vector network | Disclosure of regulated or sensitive data |
| ESS-1 | essential_service, availability impact High, effective attack vector network | Loss of a service others depend on |

## 6.2 Proposed profile catalog

The catalog is a starting point. Each profile and its regulatory context MUST be reviewed by the accountable owner before use; naming a regulation here claims no compliance with it.

| Profile | Typical products | Regulatory context | Default proposals | Floors | Deployment credit |
|---|---|---|---|---|---|
| medical | Medical devices, in-vitro diagnostics, clinical software | EU MDR and IVDR, FDA premarket cybersecurity guidance, IEC 81001-5-1 | confidentiality high; integrity very_high where safety relevant; sensitive_data health | SAFE-1 P3, SAFE-2 P2, DATA-1 (health) P2 | No |
| industrial | Machine and plant control, OT software | IEC 62443, EU Machinery Regulation | integrity and availability very_high where safety relevant | SAFE-1 P3, SAFE-2 P2, ESS-1 P3 | Yes, with documented zone and conduit evidence |
| automotive | Vehicle and charging software | UN R155 and R156, ISO/SAE 21434 | integrity and availability very_high where safety relevant | SAFE-1 P3, SAFE-2 P2 | No |
| essential-services | Energy, water, transport, telecommunications | NIS2, national critical infrastructure rules | availability very_high; essential_service yes | ESS-1 P2 | Yes |
| financial | Banking, payment, insurance | DORA, PCI DSS | confidentiality high, integrity very_high; sensitive_data financial, credentials | DATA-1 (financial, credentials) P2 | Yes |
| personal-data | HR, customer and consumer software | GDPR | confidentiality high; sensitive_data personal | DATA-1 (personal) P3 | Yes |
| general | Other software and internal tools | EU Cyber Resilience Act for products with digital elements | None | None | Yes |

Cross-domain obligation: for products with digital elements placed on the EU market, an Exploited finding may trigger the reporting duties of the Cyber Resilience Act. Model it as an action (report, with deadline) beside the priority after legal confirmation; it adds no floor because Exploited findings are already P1 or P2.

# 7. Data model

| Entity | Key contents |
|---|---|
| PublicFacts | Vulnerability, raw records, preferred vector, EPSS history, KEV, exploit evidence, freshness |
| ContextValue | Scope, property, value, status (proposed, confirmed, rejected, expired), source and source revision, owner, confirmer, reason, review date, revision |
| Assessment | Scope, applicability, metric changes, mitigations, evidence, confidence, reviewer, expiry, revision |
| DomainProfile | ID, revision, indicators, obligations |
| Decision | Finding, input revisions, effective metrics with the level and record per metric, severity, threat, priority, floors, indicators, exceptions, policy version, time |
| Exception | Finding scope, risk owner, reason, measures, expiry |
| WorkingPriority | Finding, priority, reviewer, approver if less urgent, reason, expiry |
| AnalysisResult | Finding, tool, version, ecosystem, build, result, time |
| RemediationUnit | Release line, change, findings, priority, planned fix or announcement per release line in the field |

# 8. Interfaces

- Findings filtered by priority, severity, threat, level reached and flags (unrated, stale, overdue context, conflict).
- Context values per scope: list, propose, confirm, reject, with impact preview.
- Threat model import: upload a revision and receive proposals.
- Decision trace per finding, with the unset properties that would change it.
- Summaries per release, product and component group.
- Backlog grouped by remediation unit, with the supported release lines each unit covers.
- Analysis results import, with coverage per ecosystem.

# 9. Mapping to mosa (proposed, unverified)

| mCVAF | mosa |
|---|---|
| Product, release | Project, project version |
| Deployment | Not modelled yet; optional |
| Component group | Team mapping entries of a team |
| Level 1 facts | CVSS vectors of the findings; KEV from SSVC enrichment; EPSS where the source provides it |
| Level 3 | Assessments, including their CVSS rescoring |
| Dependency graph for INH-01 | SBOM dependency tree of a project version |
| First threat model to test TM-01 to TM-07 | mosa's own [threat model](threat-model/README.md) |

# 10. Delivery sequence

1. Level 1 classification and priority for all findings, shown beside the existing data.
2. Level 2 values per product, release and team, with impact preview.
3. Threat model proposals and inherited protection needs.
4. Remediation units across supported release lines.
5. Level 3 metric changes and applicability on top of existing assessments, then analysis tool proposals for the ecosystems with tools.
6. Domain profiles, indicators and obligation floors.

Measure the spread of priorities after steps 1 and 2 before continuing (formal framework, section 6).

## Open decisions

Approve the EPSS thresholds, the priority table, the exposure column shift, the medical floor, the remediation targets and the review periods.

# References

<span id="ref-1"></span>[1] FIRST. [Common Vulnerability Scoring System v4.0 Specification](https://www.first.org/cvss/v4.0/specification-document).

<span id="ref-2"></span>[2] FIRST. [Common Vulnerability Scoring System v3.1 Specification](https://www.first.org/cvss/v3.1/specification-document).

<span id="ref-3"></span>[3] FIRST. [Exploit Prediction Scoring System](https://www.first.org/epss/).

<span id="ref-4"></span>[4] CISA. [Stakeholder-Specific Vulnerability Categorization](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc).

<span id="ref-5"></span>[5] CISA. [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

<span id="ref-6"></span>[6] OASIS. [Common Security Advisory Framework Version 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html).

<span id="ref-7"></span>[7] CISA. [When to Issue VEX Information](https://www.cisa.gov/sites/default/files/2023-11/When-to-Issue-a-VEX-508c.pdf).
