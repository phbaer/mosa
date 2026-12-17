Implementation handover \| VM-SPEC-001 \| Version 0.2 \| 17 December
2026

Status: Proposed baseline for engineering and security governance
approval. Language: English.

## 1. Purpose and scope

Implement an auditable service that converts public vulnerability
intelligence, product evidence, intended use and deployment conditions
into contextual severity and remediation priority so teams can decide what to address first. Affected and unresolved findings remain visible, owned and subject to follow-up regardless of priority, approval, mitigation or risk acceptance. Only separately authorized, evidence-backed fixed or not-affected decisions can close their exact scope, with evidence and history retained. Apply the
[formal context and inheritance rules](mCVAF-formal-framework-specification.md)
and [context acceptance cases](validation/mcvaf-context-cases.md).
Medical use is the initial application. Regulated and unregulated uses
share the same engine. Domain profiles supply requirements and consequence
criteria. Separately scoped obligations supply actions and priority floors.
Product approval covers the declared release scope only.

## Abbreviations

The [formal framework](mCVAF-formal-framework-specification.md#3-relationship-to-existing-approaches) explains the role and limits of these inputs.

- CVSS means Common Vulnerability Scoring System [[1]](#ref-1).
- EPSS means Exploit Prediction Scoring System [[3]](#ref-3).
- SSVC means Stakeholder-Specific Vulnerability Categorization [[4]](#ref-4).
- KEV means the Known Exploited Vulnerabilities catalog [[5]](#ref-5), maintained by the Cybersecurity and Infrastructure Security Agency (CISA).
- CSAF means Common Security Advisory Framework [[6]](#ref-6). VEX means Vulnerability Exploitability eXchange [[7]](#ref-7).
- CVE means Common Vulnerabilities and Exposures [[8]](#ref-8). CWE means Common Weakness Enumeration [[9]](#ref-9). NVD means National Vulnerability Database [[10]](#ref-10).
- SBOM means software bill of materials. CMDB means configuration management database. OSV means Open Source Vulnerabilities [[11]](#ref-11).
- CIA means confidentiality, integrity and availability. SLA means service-level agreement. PoC means proof of concept. BSI means Germany's Federal Office for Information Security [[12]](#ref-12).

## Normative conventions

MUST denotes a required behavior; SHOULD denotes a recommended behavior.
All thresholds, SLAs and decision rules in this document are proposed
local policy, not requirements of EPSS, CVSS, BSI or SSVC. Approve and
version them before production use.

## Core dimensions

| Dimension                         | Definition                                                               |
|-----------------------------------|--------------------------------------------------------------------------|
| Applicability     | Whether the affected code and required conditions exist in scope.        |
| Exposure          | Accessibility of the vulnerable functionality to a plausible attacker.   |
| Exploitability   | Feasibility of successful exploitation given prerequisites and controls. |
| Threat landscape           | Observed or predicted exploitation activity; EPSS belongs here.          |
| Security requirements   | Required confidentiality, integrity and availability of the asset.       |
| Potential impact        | Plausible consequences and propagation if exploitation succeeds.         |
| Remediation effort         | Cost and constraints of remediation; not a risk reducer.                 |
| Assessment confidence | Quality and completeness of evidence; not a risk reducer.                |

Non-goals: predict the exact probability of compromise of a particular
asset, replace business impact analysis, or claim compliance with a
named standard.

# 2. Public intelligence contract

Ingest raw records and normalize them without discarding source-specific
values. Public data describes the vulnerability, not the actual
deployment.

| Field(s)                      | Type / allowed values                                        | Preferred source             |
|-------------------------------|--------------------------------------------------------------|------------------------------|
| vulnerability_id, aliases     | CVE string; alias array                                      | CVE, OSV, GHSA               |
| affected_ranges, fixed_ranges | Package identity + version range arrays                      | Vendor, OSV, CSAF            |
| cvss_vectors                  | Array: version, vector, score 0–10, issuer                   | CNA/vendor, NVD              |
| attack prerequisites          | Structured AV, AC, AT, PR, UI where supported; advisory text | CVSS / vendor                |
| technical_impact              | CVSS impact metrics; CWE identifiers                         | CNA, NVD                     |
| epss, epss_percentile         | Decimal \[0,1\]; score date; nullable                        | FIRST EPSS                   |
| kev_listed                    | true / false / unknown; catalog date                         | CISA KEV                     |
| exploit_evidence              | active / poc / none_reported / unknown                       | Vendor, KEV, trusted reports |
| automatable                   | yes / no / unknown                                           | SSVC enrichment or reviewer  |
| patch_status, workarounds     | available / unavailable / unknown; text + links              | Vendor                       |
| published_at, modified_at     | UTC timestamps                                               | CVE / vendor                 |

## Ingestion requirements

INT-01: Fetch EPSS and KEV daily; poll CVE/OSV/vendor feeds daily or on
notification. Preserve raw payload, issuer, retrieval time, source
timestamp and content hash. Upsert idempotently; keep history. Match
components by ecosystem and package identifier (prefer purl), then
evaluate native version ranges. Never match by name alone.

INT-02: Keep conflicting CVSS vectors and advisory claims; prefer
authoritative product/vendor applicability for the exact release, but
route material conflicts to review. KEV absence means not listed, not
proof of no exploitation. EPSS is a 30-day probability of exploitation
activity in the wild, not an asset-specific probability.

INT-03: Failed imports MUST retain last known data with stale flag.
Proposed freshness limits: EPSS/KEV 48 hours; other feeds 7 days since
successful check. Missing or stale values cannot justify a lower
priority. Support retry, backoff, dead-letter queue and ingestion health
metrics.

# 3. Product and deployment field catalog

P = product/release owner; D = deployment or business owner. Values are
inherited only within their declared scope. All fields permit unknown
unless otherwise stated.

| Owner / field key                      | Type / values                                         | Meaning                                       |
|----------------------------------------|-------------------------------------------------------|-----------------------------------------------|
| P: component_present, code_present     | yes / no / unknown                                    | Component and vulnerable code included        |
| P: code_reachable, feature_used        | yes / no / conditional / unknown                      | Reachable in supported product configurations |
| P: default_enabled                     | yes / no / unknown                                    | Default feature state                         |
| P: input_control, interfaces           | yes / no / conditional; list                          | Attacker-controlled input and entry points    |
| P: auth_required, process_privilege    | none / user / admin; restricted / user / root         | Design prerequisites and privilege            |
| P: built_in_controls, trust_boundaries | Evidence-linked text / list                           | Security design and possible impact           |
| P: vex_status                          | affected / not_affected / fixed / under_investigation | Release-specific applicability assertion      |
| P: intended_cia                        | Three protection levels                               | Intended protection requirements              |
| D: installed_version, feature_enabled  | Version string; yes / no / unknown                    | Actual runtime state                          |
| D: access_scope                        | public / partner / internal / isolated / unknown      | Reachability including indirect paths         |
| D: segmentation, actual_auth           | none / partial / strong; list                         | Actual access restrictions                    |
| D: controls, runtime_privilege         | Control list; restricted / user / root                | Runtime mitigations and permissions           |
| D: actual_cia                          | Three protection levels                               | Business-approved security requirements            |
| D: blast_radius, affected_count        | local / multiple / systemic; integer                  | Propagation and scale                         |
| D: recovery, monitoring                | weak / adequate / strong                              | Operational resilience                        |
| D: regulatory_tags, patch_window       | List; duration or schedule                            | Compliance and operational constraints        |

Protection levels: normal / high / very_high / unknown, separately for
C, I and A. Product values are defaults only; actual business-approved
values take precedence. A reduction from the intended baseline requires
documented approval. Use CMDB, SBOM, runtime configuration and business
impact analysis where available.

# 4. Reviewer assessment and evidence

Reviewers fill gaps or resolve conflicts; they MUST NOT overwrite
imported facts. Each estimate is scoped, reasoned, timestamped and
independently reviewable. Default value is unknown, never medium.

| Estimate key          | Scale and anchors                                                                                                |
|-----------------------|------------------------------------------------------------------------------------------------------------------|
| reachability          | low: restricted plausible path; medium: constrained path; high: readily reachable                                |
| exploit_feasibility   | low: substantial prerequisites; medium: feasible with constraints; high: straightforward under actual conditions |
| attacker_effort       | low: routine; medium: specialist; high: exceptional resources                                                    |
| target_attractiveness | low: little incentive; medium: plausible; high: strong targeted incentive                                        |
| weaponization         | low: substantial barriers; medium: plausible; high: likely reusable exploit                                      |
| chain_potential       | low: no plausible chain identified; medium: plausible; high: credible chain with major effect                    |
| control_effectiveness | none / partial / strong; strong requires validated coverage                                                      |
| bypass_likelihood     | low / medium / high; justify against specific control                                                            |
| blast_radius          | local / multiple / systemic                                                                                      |
| detectability         | low / medium / high: likelihood of detection                                                                     |
| recovery_difficulty   | low / medium / high: restoration effort                                                                          |
| business_damage       | low: limited; medium: material; high: severe; critical: catastrophic                                             |
| threat_relevance      | low / medium / high: relevance to organization                                                                   |
| confidence            | low: assumption; medium: indirect evidence; high: verified, current evidence                                     |

## Evidence envelope (required for contextual assertions)

assertion_id; subject_type; subject_id; factor_key; value (typed);
source_type (public, inventory, product_owner, deployment_owner,
analyst); source_ref; evidence_refs\[\]; rationale; assumptions\[\];
confidence; observed_at; recorded_at; expires_at; actor_id; status
(draft, approved, superseded, rejected). Unknown values require a reason
and follow-up owner when material.

REV-01: Require evidence and second-person approval for not_affected,
fixed, strong mitigation used to lower priority, and any downward
override. Proposed expiry: analyst estimates 30 days; verified
assertions until material change or 90 days, whichever comes first.
Expired assertions become unknown for decision purposes.

# 5. Decision engine: proposed policy v0.2

DEC-01: Evaluate applicability first. A separate authorized workflow may close the exact scope only when approved evidence
proves not affected or fixed for the exact scope. A disabled feature is
not automatically not affected: configuration must be verified and
stable. Otherwise classify as affected or under investigation; unknown
applicability proceeds conservatively.

DEC-02: Derive exposure E: high for public or untrusted indirect access;
medium for partner/internal access; low for verified isolation with no
plausible indirect path; unknown maps to high provisionally. Derive
feasibility F: high for straightforward exploitation, medium for
constrained but feasible, low only for verified substantial barriers.
Unknown maps to high provisionally. Use product prerequisites, actual
deployment and approved reviewer evidence; CVSS is supporting input, not
a direct mapping.

DEC-03: Threat T = high if active exploitation or KEV listed, or fresh
EPSS ≥ 0.10; medium if fresh EPSS ≥ 0.01 or credible PoC; low only if
fresh EPSS \< 0.01 and no known active exploitation or PoC, with current
evidence checks. Otherwise unknown maps to high provisionally. Active
exploitation takes precedence. These thresholds are tunable, not FIRST
recommendations.

DEC-04: Derive contextual likelihood using §9.4. Credit each control
mechanism once, against exposure or feasibility. Independently trigger
P0 incident response for confirmed deployment exploitation, including
when vulnerability remediation has already closed.

DEC-05: Impact I: use the maximum relevant CIA protection requirement
(normal→low, high→medium, very_high→high) for the CIA properties
plausibly affected. Raise to high for severe business damage or systemic
blast radius; critical for credible catastrophic damage or direct severe
safety impact. Unknown relevant impact maps to high provisionally. A
property may be excluded only with evidence of no plausible impact.

DEC-06: Use the severity matrix and importance rules in §9.4. Record
all rule IDs, inputs, substitutions and policy versions.

Proposed remediation targets: P0 24 hours; P1 7 days; P2 30 days; P3 90
days. Start at first actionable finding; escalation may shorten but not
extend the existing due date. Exceptions require risk-owner approval,
compensating measures and expiry. Targets are calendar time, subject to
governance approval.

# 6. Data model and service interfaces

| Entity / key                | Required relationships and fields                                                                             |
|-----------------------------|---------------------------------------------------------------------------------------------------------------|
| Vulnerability / vuln_id     | Aliases, raw source records, normalized intelligence history                                                  |
| ProductRelease / release_id | Product ID, version, SBOM revision, owner                                                                     |
| Component / component_id    | Release ID, purl, version, dependency path                                                                    |
| Deployment / deployment_id  | Release ID, environment, tenant, owner, configuration revision                                                |
| Finding / finding_id | Vulnerability, release, component instance and optional deployment. Enforce uniqueness including absent deployment. |
| DomainProfile / profile_id + revision | Owner, validity, approval, use and asset predicates, required evidence, protection needs and consequence criteria |
| Scenario / scenario_id | Path, prerequisites, asset, technical and operational consequences |
| Context / context_id | Finding, optional intended use and scenario, applicable profile revisions, obligations assessment revision and reporting scope |
| ObligationsAssessment / revision | Scope, applicable rules, sources, owners, validity, actions, floors and unresolved applicability. Distinguish verified empty from unknown. |
| Assertion / assertion_id | Evidence envelope, scope predicate, assumptions and supporting revision IDs |
| Decision / decision_id | Context revision, input revisions, policy versions, E/F/T/L/I, severity, priority, provisional flag, explanation, due date |
| Exception / exception_id    | Context and decision revision, approver, reason, measures, expiry; original priority retained                                    |

## API contract (illustrative REST resources)

GET /v1/vulnerabilities/{id} — normalized intelligence and source
timestamps. GET /v1/findings/{id} — per-context effective values, conflicts,
decision and provenance. POST /v1/assertions — typed assertion, evidence
and scope; returns 201 or 422. POST /v1/assertions/{id}/approve —
authorized reviewer only. POST /v1/findings/{id}/evaluate — idempotent
evaluation for context revision, evidence snapshot, time and policy versions. GET
/v1/findings?priority=P0&provisional=true — filtered work queue. POST
/v1/exceptions — risk-owner workflow.

## Example decision payload

```json
{
  "finding_id": "F-104",
  "context_id": "CTX-104",
  "policy_version": "0.2",
  "applicability": "affected",
  "exposure": "high",
  "feasibility": "medium",
  "threat": "high",
  "likelihood": "medium",
  "impact": "high",
  "severity": "high",
  "priority": "P1",
  "provisional": false,
  "rules": [
    "DEC-02",
    "DEC-03",
    "DEC-04",
    "DEC-05",
    "DEC-06"
  ],
  "input_assertion_ids": [
    "A-1",
    "A-2",
    "A-3"
  ]
}
```

API-01: Validate enums, dates, numeric ranges and scope relationships.
Use UTC ISO 8601 timestamps, immutable IDs, pagination, optimistic
concurrency and tenant-scoped authorization. Return structured error
codes. Publish OpenAPI and JSON Schema before integration.

# 7. Workflow, ownership and operations

| Role                           | Accountability                                                   |
|--------------------------------|------------------------------------------------------------------|
| Intelligence service           | Import, normalize, deduplicate and monitor feeds                 |
| Product security / engineering | SBOM, release applicability, architecture and VEX evidence       |
| Deployment owner               | Inventory, runtime configuration, exposure and controls          |
| Business / asset owner         | Actual security requirements, business consequences and risk acceptance   |
| Analyst / reviewer             | Gap estimates, evidence review, conflicts and escalation         |
| Security governance            | Policy thresholds, SLAs, approval rules and periodic calibration |

## Lifecycle and triggers

WF-01: New advisory or inventory change creates or updates findings.
State progression: open → triage → assessed → remediation → verification
→ closed. Under-investigation is an applicability value, not closure.
Risk acceptance is an exception state with expiry, not a fix. Reopen on
invalidated evidence, recurrence or changed applicability.

WF-02: Recompute on feed update, SBOM/release change, deployment
configuration change, assertion approval/expiry, policy change or
exception expiry. Preserve previous decisions. Notify owners on priority
escalation, overdue action and material unknowns. Deduplicate
notifications by finding and decision revision.

WF-03: Reviewer UI MUST show public facts read-only, inherited versus
actual values, source freshness, confidence, rationale, unknowns,
conflicts and the decision trace. Require reason for overrides; display
original computed priority alongside approved operational priority.
Provide export for audit and VEX generation only where supported by
evidence.

## Security and operational requirements

OPS-01: Enforce role-based and tenant-scoped access, separation of
approval duties, encrypted transport/storage and append-only audit
events. Do not execute public PoCs or fetch arbitrary evidence URLs from
privileged networks. Restrict feed connectors and sanitize advisory
text. Retention and deletion policy require governance approval.

OPS-02: Proposed service objectives: 99% of successful feed updates
evaluated within 1 hour; configuration changes within 15 minutes; daily
reconciliation. Track feed age, unmatched components, unknown fields,
review backlog, overdue SLAs, override rates and decision latency. Alert
on failures; do not silently drop findings.

# 8. Acceptance tests and rollout

| Test                                  | Input / expected outcome                                                                                                                              |
|---------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------|
| AT-01 Same CVE, different deployments | EPSS .20, F high, I high. Public E high → Critical, isolated E low → High. Both P1. |
| AT-02 Low EPSS, KEV                   | EPSS .001, KEV true, E high, F medium, I low → Low severity, P1 floor. |
| AT-03 Missing data                    | Unknown E/F/T/I → provisional Critical, P1 and review. |
| AT-04 Not affected                    | Approved exact-scope evidence → closed; draft or expired evidence → under investigation and evaluation.                                               |
| AT-05 Mitigation                      | E low, T low, F high, I high → High, P1. Verified barrier lowers F to low → Medium, P2. E unchanged. |
| AT-06 Feed failure                    | Last score retained, stale flag set; stale low cannot lower threat.                                                                                   |
| AT-07 Protection change               | L medium, T low, I low → Low, P3. I high → High, P1. Retain history and shorten deadline. |
| AT-08 Override and isolation          | Unauthorized approval rejected; cross-tenant read denied; approved exception preserves original risk.                                                 |
| AT-09 Idempotency                     | Same context, time, inputs and policy produce same decision; no duplicate notification.                                                                     |

## Delivery sequence

M1: data contracts, feed ingestion, component matching and provenance.
M2: product/deployment profiles, reviewer UI and approval workflow. M3:
versioned decision engine, notifications, SLAs and audit export. M4:
pilot against historical findings; measure false negatives, workload and
reviewer agreement; adjust policy before production.

## Decisions required before production

Approve EPSS thresholds, matrix, conservative unknown handling, SLA
clock, evidence expiry, ownership, retention and escalation routes.
Validate source coverage, API schemas and mapping against actual feeds.
Define business impact anchors and safety/regulatory escalation criteria
for the organization. The proposed heuristic is deliberately
conservative and may over-prioritize incomplete findings; pilot
calibration is required.

# 9. Canonical abstraction layer (revision 0.2)

This section extends the baseline above and takes precedence where definitions conflict. The framework is an internal policy engine, not a new CVSS or SSVC standard.

## 9.1 Architecture

```mermaid
flowchart TD
  A[CVSS / SSVC / EPSS / KEV / VEX / advisories] --> B[Source adapters and normalization]
  B --> C[Canonical assertions]
  D[Product profiles] --> C
  K[Domain profiles and intended use] --> C
  O[Applicable obligations] --> I
  E[Deployment profiles] --> C
  F[Reviewer estimates] --> C
  C --> G[Context resolver]
  G --> H[Versioned severity policy]
  G --> I[Versioned importance policy]
  H --> I
  H --> J[Decision trace]
  I --> J
```

ABS-01: Adapters MUST retain original vectors, metric versions, issuers, SSVC decision-tree identity and raw decision points. A final CVSS score or SSVC decision alone MUST NOT be reverse-engineered into individual factors.

ABS-02: Canonical factors MUST be independent of external schema names. Mappings MUST be versioned and identify whether a mapping is exact, partial, derived or unsupported.

## 9.2 Mapping registry

| Canonical factor | CVSS | SSVC | Other/context | Mapping constraint |
|---|---|---|---|---|
| Applicability | None | None | VEX, inventory, reachability | Exact release and configuration required |
| Attack vector | AV | None | Advisory | Direct; not actual network exposure |
| Attack complexity | AC | None | Advisory | Direct within CVSS version |
| Attack prerequisites | AT (v4) | None | Product configuration | Preserve unknown for v3 |
| Required privileges | PR | None | IAM | Not equivalent to authentication mechanism |
| User interaction | UI | None | Product | Preserve version-specific semantics |
| Actual exposure | MAV (partial) | None | Deployment topology | Requires contextual evidence |
| Exploitation status | E (version-specific) | Exploitation | KEV, advisories | Preserve source distinctions; absence is not negative evidence |
| Exploitation likelihood | None | None | EPSS probability and percentile | Global 30-day prediction, not local probability |
| Automation | Supplemental AU (v4) | Automatable | Analyst | Related; validate decision-point definitions |
| Technical consequences | C/I/A (v3); VC/VI/VA/SC/SI/SA (v4) | Technical Impact | Architecture | Partial; do not infer business damage directly |
| Security requirements | CR/IR/AR | Mission Prevalence (related) | Business owner | Local classification authoritative |
| Safety consequences | Safety-related metrics (v4) | Public Well-being Impact | Safety owner | Partial, requires local validation |
| Control effectiveness | Modified metrics (related) | None | Deployment, analyst | Evidence specific to attack mechanism |
| Blast radius | Subsequent system impacts (related) | None | Architecture | Estimate separately |
| Confidence | None | None | Evidence metadata | Never a risk discount |

SSVC decision points vary by stakeholder and tree version. Unsupported mappings remain unknown. Preserve CVSS v3 and v4 semantics separately, especially exploit maturity and interaction.

## 9.3 Prepopulation and resolution

For each factor, retain all candidate assertions and a resolved value. Acquisition methods: imported, derived, inherited, discovered, estimated, confirmed, unknown. Confirmation is a review state and may apply to any acquisition method.

Resolution algorithm:

1. Apply §7.1 of the formal framework to the union of authorized contributions. Check scope, intended use, scenario, profile revisions and assumptions.
2. Exclude expired, rejected and superseded assertions from effective resolution, retaining them for audit.
3. For public facts, select the authoritative source for that fact; preserve disagreements. For contextual facts, prefer verified deployment evidence over product defaults, and product evidence over generic assumptions.
4. An estimate may fill a gap but must not silently override verified evidence. Material contradictions create a review task and conservative provisional decision.
5. Store the effective value, candidate assertion IDs, mapping version, resolution rule and confidence. Recompute dependent factors on change.

Example: AV:N establishes a network attack vector; a product profile establishes a REST interface; deployment evidence establishes internal-only access. The resolved exposure is internal, not public. The source vector remains unchanged.

## 9.4 Output contract and default policy

Return three distinct outputs: original technical severity (source CVSS), contextual severity (local ordinal risk class), and remediation importance (local action priority). The default policy uses ordinal classes rather than an uncalibrated decimal score.

Contextual severity uses the likelihood and impact derivations in DEC-02 through DEC-05. For this revision, derive contextual likelihood from exposure and feasibility only: high when both are high, low when both are low, medium otherwise. Threat intelligence influences importance, not contextual severity.

| Contextual likelihood / impact | Low | Medium | High | Critical |
|---|---|---|---|---|
| Low | Low | Low | Medium | High |
| Medium | Low | Medium | High | Critical |
| High | Medium | High | Critical | Critical |

Base importance: Low=P3, Medium=P2, High=P1, Critical=P1. Apply these rules in order, choosing the most urgent applicable result:

- Verified not affected or fixed: contextual severity not applicable. A separately authorized workflow may close the exact scope with evidence and history retained.
- Confirmed exploitation of this deployment triggers a separate P0 incident even after remediation closure.
- Credible active exploitation or KEV plus high effective exposure: P1 minimum.
- High threat plus Medium or greater contextual severity: P1 minimum.
- High threat plus Low contextual severity: P2 minimum.
- Mandatory regulatory or safety escalation: apply approved policy floor.
- Unknown applicability or material unknowns: mark provisional, substitute conservative values as defined in the baseline, and create review tasks. Do not close.

Effort affects scheduling and mitigation selection, not the computed severity. Confidence affects review requirements, not the severity. Preserve approved operational exceptions separately from computed priority.

Optional numeric scores require a separately approved, versioned calibration policy. Do not label internal scores as CVSS or claim they predict compromise probability.

## 9.5 Example normalized result

```json
{
  "finding_id": "F-104",
  "context_id": "CTX-104",
  "policy_version": "0.2",
  "mapping_version": "0.2",
  "source_metrics": {"cvss": {"version": "3.1", "score": 9.8}, "epss": 0.65, "kev_listed": false},
  "effective_factors": {"applicability": "affected", "exposure": "medium", "feasibility": "high", "threat": "high", "impact": "high"},
  "result": {"contextual_likelihood": "medium", "contextual_severity": "high", "importance": "P1", "provisional": false},
  "trace": ["likelihood: mixed exposure and feasibility", "severity: medium likelihood x high impact", "importance: high severity base P1"]
}
```

The example assumes verified context; production payloads MUST include evidence references and input revision IDs. EPSS does not change the original CVSS or contextual severity in this policy.

## 9.6 Reviewer experience

The UI MUST present prepopulated values, their source and scope, unresolved questions and conflicting evidence. Ask only for missing or disputed factors. Use anchored ordinal estimates and an explicit unknown option. Capture rationale, evidence, confidence and expiry. Display the calculated severity, importance and rule trace before approval. Show completeness separately from confidence.

## 9.7 Additional acceptance criteria

| ID | Test | Expected outcome |
|---|---|---|
| ABS-T01 | Import AV:N with no deployment data | Attack vector network; exposure unknown |
| ABS-T02 | Import only CVSS score | No invented vector metrics |
| ABS-T03 | Import unsupported SSVC tree | Raw record retained; unsupported factors unknown |
| ABS-T04 | Change EPSS from 0.001 to 0.65 for a medium-severity finding | Severity unchanged; importance rises P2 to P1 |
| ABS-T05 | Change deployment exposure with fixed CVSS | Contextual result recalculated; CVSS unchanged |
| ABS-T06 | Expire a mitigation assertion | Recompute conservatively and request review |
| ABS-T07 | Conflicting verified assertions | Conflict visible; provisional decision |
| ABS-T08 | Reevaluate same inputs and policy version | Identical decision and rule trace |
| ABS-T09 | Verified not affected | Closed, severity not applicable |
| ABS-T10 | Confirm exploitation of deployment | P0 and incident workflow |

## 9.8 Open decisions

Approve the mapping registry, severity matrix, importance floors, evidence precedence, expiry and SLA rules before production. Validate mappings against actual CVSS and SSVC versions and available feeds. Pilot against historical cases and measure reviewer agreement, missed urgent findings and workload. The proposed ordinal policy is not empirically calibrated. This revision intentionally separates threat-driven urgency from contextual severity; organizations wanting threat-inclusive risk should define a separate policy and output name.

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
