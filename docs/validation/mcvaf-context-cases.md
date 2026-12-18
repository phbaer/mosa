# mCVAF acceptance cases

**Proposed, synthetic and unexecuted.** These cases check
[the formal framework](../mCVAF-formal-framework-specification.md) and the
[implementation specification](../mCVAF-specification-en.md); the
[worked example](mcvaf-worked-example.md) applies them to one product. All values,
products and rules are fictional.

## Shared example

Product *Viewer*, release 5.2, contains the component `parser` owned by team
Import. Vulnerability CVE-X has the CVSS v3.1 vector
`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8, Critical), EPSS 0.06 under EPSS model v2025.03.14 and no KEV
entry, so its threat class is *Possible*. Start each case from these facts
unless it says otherwise. Scores are CVSS v3.1 environmental scores.
Product and component exposure values describe what the product enforces.

| Case | Given or change | Expected result |
|---|---|---|
| AT-01 | No level 2 or level 3 data. | Critical, Possible, P2, classified automatically. The trace shows only level 1. |
| AT-02 | The product owner sets exposure unknown and leaves the protection needs unset. | Unchanged: Critical, P2. |
| AT-03 | The product owner confirms exposure adjacent for Viewer. Team Import confirms integrity_need, confidentiality_need and availability_need normal for `parser`. | Product value alone: 8.8, High, P3; adjacent acts through MAV only, without a column shift. With the team values: 6.9, Medium, P4. The trace names the record behind MAV and CR/IR/AR. |
| AT-04 | Team Import's values are scoped to Viewer. Product *Archive* also contains `parser`. | Archive's finding keeps its own result (P2 without context). |
| AT-05 | A threat model revision proposes exposure local for `parser`. | The proposal is shown with its impact preview (8.4, High, P3). The priority stays P2 until team Import confirms it. |
| AT-06 | Viewer uses the medical domain profile, and team Import sets safety_relevant yes. | The finding shows *patient-safety relevant* with a link to integrity_need. The priority stays P2. |
| AT-07 | After AT-03, the review date of exposure adjacent passes without review. | The value stops applying and is flagged; the finding returns to the team values on the base vector (8.0, High, P3). |
| AT-08 | The assessment workflow records not affected for the finding, based on an unverified assumption and not yet reviewed. Repeat after review with evidence for release 5.2. | The first stays open and affected in mCVAF. The second removes the finding from 5.2 only; other releases and products are unchanged and the history remains in the workflow. |
| AT-09 | CVE-X is added to KEV. A team member tries to set the threat class to Unlikely. | Threat Exploited and P1 at once. The threat class cannot be edited. |
| AT-10 | After AT-03 (Medium, P4), CVE-X is added to KEV. | Medium, Exploited, P1. |
| AT-11 | A finding is P5, and another is P1 with a 30-day risk acceptance. | Both stay visible, owned and open. The P1 finding keeps P1, with the exception and its expiry recorded beside it. |
| AT-12 | EPSS rises to 0.12, then falls to 0.05 for 10 days, then stays at 0.05. | Likely and P1 at once; back to Possible and P2 only after 14 days at 0.05. |
| AT-13 | A vulnerability has no CVSS vector and no advisory severity. | High, flagged *unrated*, P3 with threat Possible. |
| AT-14 | The component is marked build_only. Repeat with the scope marked supply-chain relevant. | Low, P5. Supply-chain relevant: Critical, P2. |
| AT-15 | A level 3 assessment for `parser` 2.1 sets MAC:H. Release 5.3 contains `parser` 2.1 with the same level 2 values; release 6.0 has exposure internet instead of adjacent. | Applied in 5.3. Shown only as a suggestion in 6.0. |
| AT-16 | An approved contractual rule for Viewer requires at least P2 for Critical base severity. After AT-03 the finding is P4. | P2, naming the obligation. Severity stays Medium. |
| AT-17 | Team Import sets exposure local for `parser`; team Platform, whose group also covers `parser`, sets adjacent. | Adjacent applies (higher severity). Both teams see the conflict. |
| AT-18 | Release 5.2 has CVE-X at P2, release 5.3 has it at P4, and release 6.0 has no current results. | The Viewer summary is P2, naming CVE-X in 5.2, and lists 6.0 as a gap. |
| AT-19 | No level 2 values are set. | The finding lists the unset properties by possible change: runtime_role build_only (P5), then exposure internal_network, adjacent or local and protection needs normal (each P3). The priority stays P2. |
| AT-20 | The product owner confirms exposure internal_network. Repeat with CVE-X in KEV. | 9.8, Critical; the Unlikely column gives P3. With KEV: P1, no shift. |
| AT-21 | CVE-X has EPSS 0.004 (Unlikely). Viewer uses the medical profile. Team Import confirms safety_relevant yes and exposure local for `parser`. | 8.4, High, P4 by the table; the medical floor raises it to P3 and is named. |
| AT-22 | Viewer uses the medical profile. A hospital deployment owner sets exposure adjacent because of network segmentation. Repeat with the product value availability_need normal and the deployment value very_high. | The finding for that deployment stays P2; the exposure value is shown as not credited. In the repeat, the deployment's very_high applies. |
| AT-23 | The finding's advisory resolves to two CVEs, one of them in KEV. | Threat Possible, flagged *unlinked* with both CVEs. No KEV listing is applied. |
| AT-24 | The assessment workflow records a working priority P1 on a P3 finding, and P5 on a P2 finding with exception approval. | mCVAF orders the first at P1 with P3 shown beside it, and the second at P5 with P2 shown beside it. Both are flagged on expiry. Neither changes the computed priority. |
| AT-25 | A vulnerability has only the v2 vector `AV:N/AC:L/Au:N/C:C/I:C/A:C` (10.0). Repeat with team Import's protection needs normal, then with runtime_role build_only. | Critical, flagged *v2 only*, P2. The protection needs change nothing. build_only gives Low, P5. |
| AT-26 | Exposure internal_network is confirmed for a component whose vulnerability has a local vector (AV:L) and EPSS 0.004. | No column shift, because the effective vector is not network: Unlikely column. |
| AT-27 | CVE-X has EPSS 0.004 (Unlikely). Viewer uses the medical profile and team Import confirms safety_relevant yes. | The minimum threat class Possible gives 9.8, Critical, P2 by the table; SAFE-2 also requires P2. Under the general profile the same finding is P3. |
| AT-28 | Vulnerability CVE-Y in `parser` has `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (7.5) and EPSS 0.002. Team Import confirms sensitive_data health under the medical profile. Repeat with only the personal-data profile and sensitive_data personal. | Medical: minimum threat Possible gives High, P3; DATA-1 raises it to P2. Personal-data: Unlikely, P4; DATA-1 raises it to P3. |
| AT-29 | Viewer uses the medical and personal-data profiles. A deployment owner sets exposure adjacent. | All floors of both profiles apply. The deployment value is not credited, because the medical profile admits no deployment credit. |
| AT-30 | The medical profile proposes integrity_need very_high for the components of team Import. | The proposal is shown with its impact preview. Nothing changes until team Import confirms it. |
| AT-31 | Viewer uses only the general profile. Team Import sets safety_relevant yes. | No floor applies; CVE-X stays P2. No safety indicator is shown. |

## Derived evidence and remediation

| Case | Given or change | Expected result |
|---|---|---|
| AT-32 | The threat model classifies diagnostic results as integrity very_high and reports as confidentiality high. `parser` serves both through the report service. | `parser` receives proposals integrity_need very_high and confidentiality_need high (maximum principle), with the path that gave them. Nothing changes until team Import confirms. |
| AT-33 | No reachability tool exists for the ecosystem of `parser`. | The finding is shown as *not analysed*; its priority is unchanged. Coverage lists the ecosystem as not covered. |
| AT-34 | A call-graph tool reports the vulnerable function of CVE-X as not reachable in build 5.2.0. Repeat with the tool failing. | A *not_affected* proposal with justification *vulnerable code not in execute path*, tied to build 5.2.0, awaiting confirmation and a second person. On failure: *not analysed*, unchanged. |
| AT-35 | The threat model records input validation as a mitigation of the import threat. CVE-X's CWE matches that threat. | A level 3 proposal naming the mitigation and the metric it would change. No change until confirmed. |
| AT-36 | The model has a path from the portal to the image store. Medium findings exist in the portal and in `parser` on that path. | Both show the *attack path* indicator naming the other. A proposal to raise the `parser` finding is shown; neither priority is lowered. |
| AT-37 | The model assumes that `parser` only receives trusted input; CVE-X is exploited by untrusted input. | The threat model element is flagged for review, naming CVE-X. |
| AT-38 | Upgrading `parser` to 2.4 fixes CVE-X and two other findings in release 6.0. Releases 5.2 and 4.8 are still supported and contain the same findings. | One remediation unit for 6.0 at the most urgent priority of the three. 5.2 and 4.8 each show *fix not planned* and stay affected. |
| AT-39 | After AT-38, a patch release 5.2.1 with the upgrade is planned; 4.8 reaches end of support but is still in the field. | The unit shows the fix planned for 5.2 and an announcement for 4.8 recommending an upgrade. The 5.2 findings stay open until 5.2.1 is released; the 4.8 findings stay affected. |
| AT-40 | Releases 4.8 and 5.2 are in the field and 6.0 is in development; all contain CVE-X and have approved level 3 assessments. CVE-X is added to KEV. | All three releases become P1 at once. Every assessment stays in force and is not reopened. The owners of 4.8 and 5.2 are notified first. The summary shows the installed base and forward production separately. |
| AT-41 | After AT-40, CVE-X's KEV entry is withdrawn and EPSS stays at 0.06 for 14 days. | All three releases return to their earlier priorities together. The assessments are unchanged throughout. |
| AT-42 | The product owner of a hosted service confirms release_model no_installed_base, with a reason. Upgrading `parser` fixes CVE-X. | The remediation unit covers the current release only, with no patch, backport or announcement entries. The summary shows forward production only. |
| AT-43 | After AT-42, a customer turns out to run an older version on premises. | The declaration is withdrawn; the older version becomes part of the installed base and needs a fix or an announcement. |

## Threat, communication and verification

| Case | Given or change | Expected result |
|---|---|---|
| AT-44 | Viewer uses the medical profile. CVE-X has EPSS 0.004. Repeat with the general profile, then with a local vector (AV:L) under the medical profile. | Medical: threat Possible, P2. General: Unlikely, P3. Local vector: no minimum applies, Unlikely. |
| AT-45 | CVE-Z is Critical and in KEV. It occurs in `zlib-like` in released Viewer 5.2, which the workflow has reviewed as not affected. | No fix priority for 5.2. Communication class *Statement*: a not-affected VEX statement for 5.2. No *Report*, because the product is not affected while the result stands. |
| AT-46 | CVE-X is added to KEV while released Viewer 5.2, sold in the EU, is affected. | Fix priority P1 with release action *immediate*. Communication class *Report* with the CRA deadlines (early warning 24 hours, notification 72 hours, final report 14 days after a corrective measure is available) and a duty to inform users. |
| AT-47 | A Critical KEV-listed vulnerability is matched to `parser` only by product name against a CPE. | P1 and flagged *match unverified*; the finding is in the verification queue ahead of fixing. |
| AT-48 | CVE-X has EPSS 0.004, and Vulnrichment records SSVC Automatable *yes* and Exploitation *public PoC*. A second Critical finding has the same EPSS and neither value. | Both are Unlikely and P3; PoC and Automatable do not change the threat class. Within P3 CVE-X is ordered first. |
| AT-49 | Two P3 findings have the same EPSS, proof-of-concept and Automatable values. The first occurs in three releases in the field, the second in one. | The first is ordered before the second. |
| AT-50 | Viewer uses the medical profile. A safety-relevant finding is P2. The workflow then assesses its risk of patient harm as uncontrolled. | The P2 finding opens an uncontrolled-risk assessment in the workflow. After the result: communication class *Report* with the profile's deadlines (customer communication within 30 days, fix within 60 days); the fix priority stays P2 unless the table or a floor raises it. |
| AT-51 | FIRST publishes a new EPSS model, for which no thresholds are approved. CVE-X's score under the new model is 0.04. | The thresholds of v2025.03.14 apply: after 14 days at 0.04 (L1-04) Unlikely, P3, flagged *thresholds uncalibrated* with the model version. The score is not compared with scores of the previous model. |
| AT-52 | CVE-X is added to KEV in the morning; the feed import runs daily at night. Releases 4.8, 5.2 and 6.0 contain it. | After the next import all three releases show P1 and their owners are notified. The reaction time from the KEV date to the last notification is recorded and lies within one feed cycle. |
