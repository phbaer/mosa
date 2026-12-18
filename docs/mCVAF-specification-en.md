Implementation specification \| VM-SPEC-001 \| Version 0.5 \| 18 December 2026

Status: Proposed baseline for engineering and security governance approval.

# 1. Purpose and scope

Implement the three-level prioritisation of the [formal framework](mCVAF-formal-framework-specification.md): an automatic public baseline (level 1), product and component context (level 2) and the results of the assessment workflow (level 3). Each finding receives a severity class, a threat class, a fix priority P0–P5 with its release action, and a communication priority, with a trace of the level and record behind every input. mCVAF prioritises; it does not assess or close findings. The [acceptance cases](validation/mcvaf-context-cases.md) define the expected results.

All thresholds, deadlines and tables in this document are proposed local policy, not requirements of CVSS, EPSS, KEV or SSVC. Regulatory deadlines are summaries for orientation. Approve and version them before production use. MUST denotes required behaviour, SHOULD recommended behaviour. Section 7 of the formal framework separates the core from later extensions.

## Abbreviations

- CVSS: Common Vulnerability Scoring System [[1]](#ref-1) [[2]](#ref-2). EPSS: Exploit Prediction Scoring System [[3]](#ref-3).
- KEV: Known Exploited Vulnerabilities catalog [[5]](#ref-5) of the Cybersecurity and Infrastructure Security Agency (CISA).
- SSVC: Stakeholder-Specific Vulnerability Categorization [[4]](#ref-4). CSAF: Common Security Advisory Framework [[6]](#ref-6). VEX: Vulnerability Exploitability eXchange [[7]](#ref-7).
- Exposure (*Exponiertheit*), exploitability (*Ausnutzbarkeit*) and protection needs (*Schutzbedarf*) are the three context dimensions of the [formal framework](mCVAF-formal-framework-specification.md#3-the-three-levels).
- CRA: EU Cyber Resilience Act. CVE: Common Vulnerabilities and Exposures. OSV: Open Source Vulnerabilities. SBOM: software bill of materials. PoC: proof of concept.

# 2. Level 1: public baseline

Level 1 runs without manual input for every finding.

| Field | Values | Source |
|---|---|---|
| cvss_vectors | Version, vector, score, issuer; several per vulnerability | CNA or vendor, NVD, CISA Vulnrichment [[8]](#ref-8), OSV, GHSA |
| epss, epss_percentile | Decimal [0, 1], score date, model version, may be missing | FIRST EPSS |
| kev_listed | true / false, catalog date, known ransomware use | CISA KEV |
| ssvc_points | Exploitation, Automatable, Technical Impact | CISA Vulnrichment |
| exploit_evidence | active / poc / none_reported, with source | KEV, national CERT advisories (for example CERT-Bund), vendor reports |
| public_attention | National CERT warning, notable media coverage, customer enquiries | CERT advisories, support tickets |
| vex_status | affected / not_affected / fixed / under_investigation, with justification | Supplier CSAF or VEX |

**L1-01 Preferred vector.** Use the vector of the vendor or CNA, then NVD, then CISA Vulnrichment, then other sources; prefer CVSS v4.0 over v3.1 over v2 from the same issuer. Keep all vectors and show disagreements. Never reconstruct a vector from a score.

**L1-02 Unrated.** Without any CVSS vector, use a qualitative severity published by an advisory source. Without that, treat severity as High and flag the finding *unrated*.

**L1-02a v2 only.** With only a v2 vector, rate the v2 base score with the v3.1 ranges (Critical from 9.0), apply no environmental metrics and flag the finding *v2 only*. runtime_role and the exposure column shift still apply.

**L1-02b CVE link.** Use EPSS, KEV and Vulnrichment only when the finding's identifiers resolve to exactly one CVE. Otherwise treat them as unknown, use at least threat class Possible and flag the finding *unlinked*, naming the candidate identifiers.

**L1-03 Threat class.** Exploited: KEV-listed, SSVC Exploitation *active*, or active exploitation reported by a national CERT or the vendor. Likely: EPSS ≥ 0.10. Possible: EPSS 0.05–0.10, or no EPSS value. Unlikely: otherwise. The thresholds are those of L1-09 for the EPSS model in use. A public PoC and SSVC Automatable *yes* do not change the threat class; they order findings within a priority (DEC-04). In the [level 1 backtest](validation/mcvaf-level1-backtest.md) both enlarged the Possible class without catching more later-exploited vulnerabilities.

**L1-04 Stability.** A higher threat class applies at once. A lower class applies only after the lower EPSS value has held for 14 days.

**L1-05 Freshness.** Fetch EPSS, KEV and Vulnrichment daily and other feeds at least daily. Keep the raw record, issuer, retrieval time and content hash. On a failed import keep the last values and flag them stale (EPSS and KEV after 48 hours, other feeds after 7 days). Stale values cannot lower a threat class.

**L1-06 Supplier VEX.** A supplier's *not_affected* or *fixed* status is passed to the assessment workflow as a proposal. It closes nothing by itself.

**L1-07 Threat changes.** When the threat class of a vulnerability changes, re-evaluate every release that contains it, in the installed base and in forward production. Keep all level 2 and level 3 values in force; do not reopen, expire or re-request assessments. Notify the owners of the releases whose priority rose, starting with releases in the field.

**L1-08 Minimum threat class.** Apply the highest minimum threat class of the product's domain profiles to findings whose effective attack vector is network, before the exposure shift (DEC-02).

**L1-09 EPSS model version.** Store the EPSS thresholds per EPSS model version, as stated in the header of the EPSS data, and record the model version with every threat class. For model v2025.03.14 the proposed thresholds are 0.10 for Likely and 0.05 for Possible; for the earlier model v2023.03.01 the backtest supported 0.01 for Possible. When a new model appears, keep the previous thresholds, flag affected threat classes *thresholds uncalibrated*, and rerun the backtest before approving new ones. Never compare EPSS scores across model versions, also not for L1-04.

**L1-10 Reaction time.** Measure, for every vulnerability that becomes Exploited, the time from the source's listing date to the moment when every affected release in the installed base and in forward production shows the new priority and its owners are notified. Report the distribution per month. The target is one feed cycle (L1-05) plus recomputation; a longer time is an operational defect. Most exploited vulnerabilities are new when they are listed, so this time matters more than the order of the existing backlog.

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
| domains | One or more domain profile IDs | Selects indicators, floors, minimum threat class, obligations, default proposals and deployment credit |

`unknown` assigns nothing; the metric stays *Not Defined*.

Exposure internal_network also shifts the priority lookup by one threat column for network vectors (DEC-02); the other values act through MAV only, so that one fact is not counted twice. Product, release and component values describe what the product enforces, such as an interface bound to localhost or a protocol only reachable on a local bus. A restriction that depends on the operator, such as network segmentation, is a deployment value.

## 3.3 Rules

**CTX-01 Confirmation.** A value takes effect only when the owner of its scope confirms it. Each value records owner, confirmer, time, reason, source and review date.

**CTX-02 Impact preview.** Before confirmation, show how many findings would change priority and in which direction.

**CTX-03 Lowering values.** A value that lowers severity requires a reason. The policy MAY require a second confirmer for exposure local or physical and for runtime roles other than delivered.

**CTX-04 Review.** Values are due for review after 12 months by default and flagged 30 days before. An overdue value that lowers severity stops applying; a value that raises severity stays.

**CTX-05 History.** Changes are revisioned. A change re-evaluates the affected findings and keeps their earlier decisions.

**CTX-06 Deployment values.** A deployment value that raises severity always applies. One that lowers severity applies only if every domain profile of the product admits deployment credit. Such values are otherwise kept and shown, but not credited.

## 3.4 Proposals from a threat model

A threat model can propose level 2 values. Proposals never change a priority by themselves (formal framework, section 4.7).

**TM-01 Mapping.** Map threat model elements to components by package identifier or by the patterns of the team mapping. Unmapped elements produce no proposals and are listed.

**TM-02 Derivation.** An element reachable across an internet trust boundary proposes exposure internet. An element reached only by internal flows proposes internal_network. Classified data stores and flows propose the protection needs of the data they hold or carry, taking the highest per property. Elements used only to build or test propose the matching runtime role.

**TM-03 Review.** Show each proposal with its source element, threat model revision and impact preview. The owner confirms, edits or rejects it.

**TM-04 Changes.** A new threat model revision creates new proposals. Confirmed values stay until the owner acts; differences from the new proposals are flagged.

**TM-05 Mitigations (extension).** Match a finding's CWE and impact to the threats of the elements its component maps to. A threat the model records as mitigated is passed to the assessment workflow as a proposed mitigation, naming the metric it would change.

**TM-06 Attack paths (extension).** When findings lie on one path of the model from an entry point to an asset, show an *attack path* indicator on each, naming the others. The indicator may propose a higher severity for the path's last finding; it never lowers anything.

**TM-07 Assumptions (extension).** When a finding contradicts an assumption recorded in the model, such as "the parser only receives trusted input", flag the threat model element for review and name the finding.

## 3.5 Inherited protection needs (extension)

**INH-01 Graph.** Build the graph from the classified data stores, flows and processes of the threat model to the components that serve them, then along the SBOM dependency tree to their dependencies.

**INH-02 Maximum.** Propose for each component and property the highest need found along the graph (maximum principle). sensitive_data, safety_relevant and essential_service are inherited the same way.

**INH-03 Adjustments.** The owner may raise a proposal for many dependencies adding up (cumulation effect) or lower it for a component handling only a less sensitive part (distribution effect), with a reason. Lowering follows CTX-03.

**INH-04 Other sources.** Listening interfaces and network policies in container and deployment files propose exposure. SBOM scope (CycloneDX `required`, `optional`, `excluded`) and lockfile development dependencies propose runtime_role.

# 4. Level 3: assessment results

Level 3 reads the results of the [assessment workflow](assessment-model.md). mCVAF does not decide them.

| Input | Use |
|---|---|
| Applicability: affected / not_affected / fixed / under_investigation, with scope | not_affected and fixed remove the finding from that scope only; the others keep it |
| Rescored CVSS metrics, with reason | Part of e3 (formal framework, section 4.2) |
| Mitigations, each with the metric it changes | Part of e3, each credited once |
| Expiry of the result | On expiry the finding falls back to level 2 |
| Exception, risk acceptance, working priority | Shown beside the computed priority; they do not change it |

**ASM-01 Requirements on inputs.** mCVAF uses a result only if it names its scope, evidence and expiry, and only *not_affected* and *fixed* results that the workflow has reviewed. Each metric change names its reason; one mitigation changes one metric.

**ASM-02 Reuse.** A result for a component version applies in another release only when the component version and the level 2 values it relies on match. Otherwise it is shown there as a suggestion.

## 4.1 Analysis tool proposals (extension)

**AUT-01 Proposals only.** Reachability analysis and build configuration produce proposals for the assessment workflow.

**AUT-02 Tool record.** Record the tool, its version, the ecosystem, the analysed build and the result: reachable, not reachable, not compiled in, or not analysed. Reachability needs language- and platform-specific tools, for example call-graph analysis for Go, Java or JavaScript; for many ecosystems, native code and vendored binaries no tool may be available.

**AUT-03 No result is unknown.** A missing, failed or unsupported analysis leaves the finding unchanged and is shown as *not analysed*. Analysis coverage per ecosystem is reported.

**AUT-04 Justification.** A confirmed *not reachable* result supports *not_affected* with the VEX justification *vulnerable code not in execute path*; *not compiled in* supports *vulnerable code not present*. Both are tied to the analysed build.

# 5. Decision

**DEC-01** Compute severity from the preferred vector with the effective environmental metrics (levels 2 and 3, confirmed and current), then apply L1-02 and runtime_role.

**DEC-02** Apply the minimum threat class (L1-08). Then, if the confirmed exposure is internal_network, the effective attack vector is network and the threat class is not Exploited, use the next less urgent threat column. Look up the priority in the table of the formal framework (section 4.4) and apply the most urgent floor.

**DEC-03** Confirmed exploitation in a deployment opens a P0 incident, also when the finding is closed.

**DEC-04 Ordering.** Within a priority, order by EPSS (a finding without EPSS sorts as the lower threshold of Possible), then a public PoC before none, then Automatable yes before no, then by the number of releases in the field containing the finding, then by CVSS score. Flag a finding *overdue* when it is past the deadline of its release action; the flag does not change the priority.

**DEC-05 Release action.** Show the release action of the priority (formal framework, section 4.4). Where a domain profile sets a deadline (section 6.2), show it with its source.

**DEC-06 Verification first.** Flag a finding *match unverified* when its component match does not rest on a package identifier and version, for example a product-name match against a CPE, or when the matcher marks it uncertain. At P1 or P2, put it in a verification queue ahead of fixing.

**DEC-07 Summaries.** Report the installed base (supported releases in the field) and forward production (releases in development) separately. For a release, product and component group, report the most urgent priority with the findings and versions behind it, per policy version. List releases without current results as gaps.

**DEC-08 Missing context.** For each finding, list the unset level 2 properties of its scope and the priority each possible value would give. Order the list by the largest possible change.

**DEC-09 Remediation units.** Group the findings of a release line that one change resolves, typically an upgrade of one component to a version fixing all of them, into a remediation unit. A unit takes the most urgent priority of its findings and orders the backlog when the view groups by unit. For each still-supported release line that contains the findings, show whether a fix is planned (upgrade, patch release or backport) or the line stays affected. A unit is resolved per release line; resolving it for the current release changes nothing for the older ones. A quick upgrade instead of an assessment is sensible only where no supported older release contains the finding, or where the change is planned for all of them.

For each release line in the field that will not receive the change, because it has reached end of support or no fix is planned, create an **announcement** action: an advisory to its users naming the finding and the recommended upgrade. The finding stays affected for that line.

With release_model no_installed_base, a unit covers the current release only, and no patch, backport or announcement entries are created. The value lowers effort, so it needs a reason under CTX-03 and must be withdrawn as soon as an older version is deployed anywhere.

**DEC-10 Communication priority.** For each vulnerability that occurs in a component of a released product, compute the communication class of the formal framework (section 4.5) independently of applicability and of the fix priority:

- *Report* when an obligation of a domain profile applies, such as the CRA for an actively exploited vulnerability or the medical profile's uncontrolled risk. Show its deadlines.
- *Statement* when the vulnerability is Critical or Exploited, has public attention, or several customers asked about it, also when the finding is not affected. The statement is a VEX or CSAF document; without a fix it names mitigations.
- *Routine* for other affected findings.
- *Announcement* from DEC-09.

Record when each statement or report was published and to whom.

See the [worked example](validation/mcvaf-worked-example.md) for these rules applied to one synthetic product.

# 6. Domain profiles

mCVAF is not specific to one domain. A domain profile has an ID, revision, owner and approval date, and defines:

- **Default proposals** for level 2 values. They change nothing until the owner of the scope confirms them.
- **Indicators** shown beside the priority, such as *patient-safety relevant*. An indicator links to the setting that would reflect it, such as integrity_need very_high or MSI:S, and does not change the priority.
- **Floors** for confirmed values, chosen from the templates in 6.1.
- **Minimum threat class** for network vectors (L1-08).
- **Obligations**, each with source, applicability, validity, owner, deadlines and the communication action it requires. An unresolved applicability flags the finding for review; it does not lower anything.
- **Deployment credit**: whether deployment values may lower severity (CTX-06).

A product may have several profiles. All their floors and obligations apply, the most urgent floor wins, the highest minimum threat class applies, default proposals take the highest protection need, and deployment credit applies only if every profile admits it.

## 6.1 Floor templates

All templates require a severity of High or Critical, computed with the effective metrics, and confirmed level 2 values.

| Template | Condition | Purpose |
|---|---|---|
| SAFE-1 | safety_relevant, integrity or availability impact | Keeps safety-relevant findings out of the lowest priorities |
| SAFE-2 | safety_relevant, severity Critical, effective attack vector network | Network-reachable critical flaws in safety-relevant components |
| DATA-1 | sensitive_data includes a category named by the profile, confidentiality impact High, effective attack vector network | Disclosure of regulated or sensitive data |
| ESS-1 | essential_service, availability impact High, effective attack vector network | Loss of a service others depend on |

## 6.2 Proposed profile catalog

The catalog is a starting point. Each profile and its regulatory context MUST be reviewed by the accountable owner against the current texts before use; naming a regulation here claims no compliance with it. Sources checked on 2026-12-17 are marked *checked*; the others are summaries to confirm.

| Profile | Typical products | Regulatory context | Default proposals | Floors | Minimum threat | Deployment credit |
|---|---|---|---|---|---|---|
| medical | Medical devices, in-vitro diagnostics, clinical software | EU MDR and IVDR with MDCG 2019-16; FDA postmarket guidance [[9]](#ref-9) (*checked*); IEC 81001-5-1 | confidentiality high; integrity very_high where safety relevant; sensitive_data health | SAFE-1 P3, SAFE-2 P2, DATA-1 (health) P2 | Possible | No |
| industrial | Machine and plant control, OT software | IEC 62443 (patch management in IEC TR 62443-2-3); EU Machinery Regulation | integrity and availability very_high where safety relevant | SAFE-1 P3, SAFE-2 P2, ESS-1 P3 | Possible | Yes, with documented zone and conduit evidence |
| automotive | Vehicle and charging software | UN R155 and R156, ISO/SAE 21434 | integrity and availability very_high where safety relevant | SAFE-1 P3, SAFE-2 P2 | Possible | No |
| essential-services | Energy, water, transport, telecommunications | NIS2, national critical infrastructure rules | availability very_high; essential_service yes | ESS-1 P2 | None | Yes |
| financial | Banking, payment, insurance | DORA, PCI DSS | confidentiality high, integrity very_high; sensitive_data financial, credentials | DATA-1 (financial, credentials) P2 | None | Yes |
| personal-data | HR, customer and consumer software | GDPR | confidentiality high; sensitive_data personal | DATA-1 (personal) P3 | None | Yes |
| general | Other software and internal tools | CRA for products with digital elements | None | None | None | Yes |

Domain notes:

- **Medical.** The FDA guidance (section VII.B, *checked*) distinguishes controlled from uncontrolled risk of patient harm, judged from exploitability and the severity of patient harm. For uncontrolled risk it expects customer communication with interim compensating controls and a remediation plan within 30 days, and a validated, distributed fix within 60 days, as conditions under which it does not enforce 21 CFR 806 reporting (with ISAO participation and no known serious adverse events). mCVAF does not decide whether a risk is uncontrolled: under the medical profile, P1 and P2 findings in safety-relevant components open that assessment in the workflow, and an uncontrolled result triggers the *Report* class with these deadlines. Where the probability of exploitation cannot be estimated, the guidance refers to a reasonable worst-case estimate (section VI.A), which the minimum threat class reflects.
- **Industrial.** Asset owners qualify patches before installing them (IEC TR 62443-2-3), so announcements and statements should include compatibility and qualification information. EPSS rarely observes attacks on industrial controllers, hence the minimum threat class.
- **Automotive.** ISO/SAE 21434 rates attack feasibility by attack potential, attack vector or a CVSS-based approach. A feasibility rating from the item's threat analysis (TARA) can be passed in as a level 3 result; the CVSS-based approach maps directly onto the exploitability metrics.
- **Financial.** PCI DSS v4.0.1 requirement 6.3.3 expects patches for critical vulnerabilities within one month of release at the customer, which makes P1 and P2 the realistic actions for critical findings in payment software. Confirm against the standard.
- **Cross-domain: CRA.** From 11 September 2026, manufacturers of products with digital elements on the EU market report actively exploited vulnerabilities through the ENISA single reporting platform: an early warning within 24 hours of becoming aware, a notification within 72 hours, and a final report within 14 days after a corrective or mitigating measure is available; they also inform affected users [[10]](#ref-10). Apply it as an obligation of every profile for products on the EU market. Confirm the wording against Regulation (EU) 2024/2847.

# 7. Data model

| Entity | Key contents |
|---|---|
| PublicFacts | Vulnerability, raw records, preferred vector, EPSS history with model version, KEV with ransomware flag, SSVC points, exploit evidence, public attention, freshness |
| ContextValue | Scope, property, value, status (proposed, confirmed, rejected, expired), source and source revision, owner, confirmer, reason, review date, revision |
| AssessmentResult | Reference to the assessment workflow record: scope, applicability, metric changes, mitigations, expiry, review state |
| DomainProfile | ID, revision, indicators, floors, minimum threat class, obligations with deadlines, deployment credit |
| Decision | Finding, input revisions, effective metrics with the level and record per metric, severity, threat, priority, release action, floors, indicators, flags, communication class, policy version, time |
| Communication | Vulnerability, class, obligation, deadline, published statement or report, recipients, time |
| AnalysisResult | Finding, tool, version, ecosystem, build, result, time |
| RemediationUnit | Release line, change, findings, priority, planned fix or announcement per release line in the field |

# 8. Interfaces

- Findings filtered by priority, release action, severity, threat, level reached and flags (unrated, unlinked, stale, match unverified, overdue, conflict).
- Communication queue by class and deadline, including not-affected statements.
- Verification queue for P1 and P2 findings with uncertain matches.
- Context values per scope: list, propose, confirm, reject, with impact preview.
- Threat model import: upload a revision and receive proposals.
- Decision trace per finding, with the unset properties that would change it.
- Summaries per release, product and component group, separately for installed base and forward production.
- Backlog grouped by remediation unit, with the supported release lines each unit covers.
- Analysis results import, with coverage per ecosystem.

# 9. Mapping to mosa (proposed, unverified)

| mCVAF | mosa |
|---|---|
| Product, release | Project, project version |
| Deployment | Not modelled yet; optional |
| Component group | Team mapping entries of a team |
| Level 1 facts | CVSS vectors of the findings; KEV from SSVC enrichment; CSAF advisories such as CERT-Bund from the feed mirror; EPSS where the source provides it |
| Level 3 | Assessments, including their CVSS rescoring, exceptions and review state |
| Match confidence for DEC-06 | Uncertain checks of the vulnerability matcher |
| Dependency graph for INH-01 | SBOM dependency tree of a project version |
| First threat model to test TM-01 to TM-07 | mosa's own [threat model](threat-model/README.md) |

# 10. Delivery sequence

1. Level 1 classification, fix priority and release action for all findings, shown beside the existing data, with the verification queue and the reaction time (L1-10).
2. Level 2 values per product, release and team, with impact preview; domain profiles with floors and minimum threat class.
3. Communication priority.
4. Remediation units across supported release lines.
5. Level 3 from existing assessment results.
6. Extensions: threat model proposals, inherited protection needs, analysis tools, attack paths, deployment scope.

Measure the spread of priorities after steps 1 and 2 before continuing (formal framework, section 6).

## Open decisions

Approve the EPSS thresholds per model version (the [backtest](validation/mcvaf-level1-backtest.md) supports those of L1-09 for level 1 only), the priority table, the exposure column shift, the floors, the minimum threat classes, the release actions and their deadlines per profile, and the review periods.

# References

<span id="ref-1"></span>[1] FIRST. [Common Vulnerability Scoring System v4.0 Specification](https://www.first.org/cvss/v4.0/specification-document).

<span id="ref-2"></span>[2] FIRST. [Common Vulnerability Scoring System v3.1 Specification](https://www.first.org/cvss/v3.1/specification-document).

<span id="ref-3"></span>[3] FIRST. [Exploit Prediction Scoring System](https://www.first.org/epss/).

<span id="ref-4"></span>[4] CERT/CC. [SSVC supplier decision model](https://certcc.github.io/SSVC/howto/supplier_tree/); CISA. [SSVC](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc).

<span id="ref-5"></span>[5] CISA. [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

<span id="ref-6"></span>[6] OASIS. [Common Security Advisory Framework Version 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html).

<span id="ref-7"></span>[7] CISA. [When to Issue VEX Information](https://www.cisa.gov/sites/default/files/2023-11/When-to-Issue-a-VEX-508c.pdf).

<span id="ref-8"></span>[8] CISA. [Vulnrichment](https://github.com/cisagov/vulnrichment).

<span id="ref-9"></span>[9] FDA. [Postmarket Management of Cybersecurity in Medical Devices](https://www.fda.gov/media/95862/download), 2016.

<span id="ref-10"></span>[10] European Commission. [Cyber Resilience Act reporting obligations](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting); ENISA. [CRA Single Reporting Platform factsheet](https://www.enisa.europa.eu/sites/default/files/2026-07/ENISA_CRA_SRP_Factsheet_v1.0_0.pdf).
