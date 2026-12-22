---
type: Guide
title: Device cybersecurity review assurance
description: Proposed site assurance protocol, engineering checks, and evidence for device cybersecurity reviews.
---

# Device cybersecurity review assurance

**Proposed assessment and protocol, 2026-12-12.** Engineering checks are implemented.
Site qualification, process risk acceptance and authorization for use are pending.
Proposed owners are the device cybersecurity lead (workflow), Quality (approval)
and IT (deployment and recovery). Assign people and document identifiers in the QMS.

## Intended use and applicability

An analyst reviews Dependency-Track findings for a device software version, records
rationale and evidence, and submits for review. A reviewer challenges or accepts
that assessment. A separate controlled QMS holds the final release decision.
mosa is the working assessment record. An assessment approval in mosa has no
assigned release-signature function. No patient data, autonomous disposition,
clinical use or automated device release is in scope.

W1–W7 start with findings supplied by Dependency-Track. [Future SBOM intake
and matching](#future-sbom-intake-and-matching) adds a separate validation
scope before mosa can replace that source of findings.

**Preliminary conclusion** — Treat the configured workflows as quality-affecting
software. A missing finding or misleading approval could affect remediation and
device safety even with another release system. Before reliance, map where each
required record is created, changed, retained and retrieved, including assessment
history, evidence files, source results and exports. Identify the authoritative
copy and retention schedule for each. If the QMS retains only a link, document
how the linked version remains retrievable after edits, upgrades and restores.

- **EU** — Assumes MDR devices. Map use to the manufacturer's quality and risk
  processes under [Regulation (EU) 2017/745, Article 10(2) and (9)](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=celex%3A32017R0745).
  Confirm market, product class, applicable amendments, post-market use and
  notified-body commitments. Reassess separately for IVDs or medicinal products.
- **US** — Evaluate the [FDA QMSR](https://www.fda.gov/medical-devices/postmarket-requirements-devices/quality-management-system-regulation-qmsr)
  and ISO 13485:2016 clause 4.1.6 under the site's licensed standard. Apply
  [FDA software assurance guidance, sections V.A–V.D](https://www.fda.gov/media/188844/download)
  by function. Use the actual record inventory to decide
  [21 CFR Part 11 scope](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/part-11-electronic-records-electronic-signatures-scope-and-application)
  with Quality. A separate release signature alone does not settle applicability.
  Review applicable device cybersecurity obligations separately using
  [FDA cybersecurity guidance](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-management-system-considerations-and-content-premarket).

## Pick the evidence path before testing

1. **Manual primary evidence** — Execute W1–W7 below on an isolated installation
   of the candidate image. Record observations directly in the controlled QMS.
   Run the automated suite for engineering feedback if useful. Base acceptance
   on independently observed outcomes. This path avoids reliance on a custom
   report generator for disposition.
2. **Automated supporting evidence** — Identify which steps will rely on scripts,
   qualify the relevant tools and scripts below, and retain the original outputs.
   Still exercise the site's real identity, storage, integrations and QMS handoff.
   Browser checks intercept the API. Backend tests use disposable fixtures.
   Neither exercises the deployed system end to end.

## Site protocol

Quality should approve scope, acceptance criteria, risk ratings and deviations
before use. Record protocol revision, operator and verifier, UTC start and end,
candidate image digest and source revision, proxy, database migration level,
sanitized settings, export mode, identity provider, browser versions, Dependency-Track
version and fixture identifiers. Use independent analyst and reviewer identities.
Keep service credentials out of evidence. Use a disposable restore target.

Prepare a controlled BOM and an independently reconciled source list for two
versions of one test product. Include one common finding, one present only in
the second version, two teams and a known file with a recorded checksum. Freeze
the source data for comparison. Record the expected IDs and counts before
looking at mosa. The following priorities are provisional process-impact
judgments, subject to the site's hazard analysis and independent controls.

| ID | Potential failure and priority | Action and acceptance criteria |
|---|---|---|
| W1 | Omitted finding, high | Sync both versions. Compare IDs, components and version coverage against the approved list. Interrupt a read and verify the reviewer can distinguish stale or failed data from a clean result. Remove and reintroduce a finding. Reconcile history and status. |
| W2 | Lost or misattributed evidence, high | As analyst, attach the known file, save rationale and reopen. Verify author, time, team, version and file checksum. A draft remains pending. Verify another team’s saved content is preserved. |
| W3 | Unauthorized or incomplete disposition, high | Try approval as analyst and with incomplete coverage. Verify refusal and unchanged records. As reviewer request changes, verify approval is blocked, resubmit as analyst and explicitly approve as reviewer. Verify both identities and times against independent observations. |
| W4 | Concurrent overwrite, high | Open the same record in two sessions. Save in one and attempt stale approval in the other. Expect a conflict, no forced approval and the first edit intact. Reload and verify persisted revisions. |
| W5 | Incorrect QMS handoff, high | Reconcile the approved revision, history, file hashes, release-specific finding list and unresolved items with the controlled QMS package. Edit rationale and verify prior approval is invalidated and the original QMS package is unchanged. Record the separate release disposition only in the QMS. |
| W6 | Incorrect downstream state, conditional high | In a sandbox export one selected item, reconcile the target and untouched item. Interrupt the target, verify a visible pending failure, then retry and reconcile. For disabled export, verify no write and retained local queue instead. |
| W7 | Loss of records or access control, high | Revoke access and verify the next protected read and open updates stop. Restore a verified backup to a separate instance. Reconcile records, history and attachment hashes. Confirm old sessions fail and record observed recovery time against site limits. |

For each row record actual observations, expected versus actual identifiers,
evidence reference, pass/fail or justified exclusion, deviations, corrective
action, retest reference, reviewer and date. Preserve failed attempts. Block
reliance on affected functions for unexplained discrepancies or incomplete
evidence. Record residual risks, compensating controls and Quality's decision
in the QMS. A second reviewer is a procedural control here. Verify local
separation of duties rather than assuming the product enforces it.

### W2 and W5 evidence handoff

**Proposed for site execution.** Use the two-version fixture above. Give the
reviewer the independently approved finding list and expected file hashes
before opening mosa. Retain each observation in the controlled record.

| Step | Operator action | Independent check |
|---|---|---|
| W2.1 | Upload a known file, select the evidence for one team and save the assessment. Reopen it. | Compare the original and downloaded SHA-256, attachment ID, version, uploader, team, finding IDs, author, pending status and saved revisions. Confirm the other team's selections are unchanged. |
| W2.2 | Replace the file with a second known version. Edit only the rationale, then explicitly remove the evidence and save. | Check both file versions and the predecessor link. Verify the rationale edit retained the selection and only the later revision records deselection. |
| W2.3 | Select the intended evidence again and save. Download its ZIP. | Compare the listed uses in `evidence.json` against each expected finding, team and revision. Verify the manifest covers every other file exactly once and check sizes and SHA-256 values against the bytes. Compare attachments to the independent originals. |
| W5.1 | Have a separate reviewer approve the pending assessment. Capture the saved history and a fresh ZIP for each evidence record. | Reconcile the approved revision per finding, approvals, reviewer and times, selected evidence and version IDs. Distinguish the revision author from each approver. Recheck the revision after download. If it moved, retain the attempt and repeat reconciliation. |
| W5.2 | Transfer the reconciled records, release inventory, unresolved findings and package digests to the controlled QMS. Then change the approved team's rationale in the fixture. | Recalculate digests from the transferred files. Confirm the changed team's approval is withdrawn in mosa, a carried approval is not counted twice and the earlier QMS copy remains unchanged. Record the release decision separately in the QMS. |

A package captures the evidence database at download time. It can contain
versions added after assessment and does not establish which file a reviewer
read. Record the exact reviewed attachment IDs, versions and hashes separately.
The displayed history covers the latest 50 revisions per finding. Record any
missing earlier context as a gap. Do not infer a review date from a save date.

If mosa reports incomplete evidence history, preserve the saved revision and
warning, pause handoff and reconcile all intended associations. Do not repeat
the save blindly. Treat missing links or divergent records as deviations even
when no warning appeared. Record any correction as a new revision and repeat
the affected checks before Quality accepts the package.

#### Proposed site challenge for W2, W5 and W7

1. In an isolated test instance, use a controlled fixture to interrupt link
   delivery after saving a known selection. Preserve the expected IDs, team,
   author, revision and time independently. Confirm History flags that revision
   and capture an offline [backup](backup-and-restore.md) while work is pending.
2. Restore access and restart without saving again. Use **Reload history** and
   verify the warning clears. Compare the actual links and attribution with
   the fixture. Require exactly one link per intended association and no
   additional assessment or export caused by recovery. Check inherited choices
   and an explicit removal on subsequent revisions.
3. For W7, restore the pending backup separately with remote exports disabled.
   Repeat the comparison after [recovery](runtime.md#evidence-link-recovery).
   Keep the observations with the run record. A cleared warning alone cannot
   establish completeness.

The proposed baseline starts with the version deployed for validated use.
The [historical audit](backup-and-restore.md#audit-historical-evidence-links)
is an optional operational diagnostic. Pre-baseline records are outside this
protocol unless explicitly brought into scope. Historical scan results do
not determine W7 acceptance. The recovery challenge above still applies to
in-scope records.

### W4 two-session protocol

**Proposed for site execution.** Use two independent browser profiles on the
isolated candidate. Choose a pending finding with complete team coverage and
a second affected component. Agree on a distinctive, non-sensitive change to
the rationale before execution. Use the record below for each step.

| Step | Operator action | Independent check |
|---|---|---|
| W4.1 | Analyst A and reviewer B open the same version and finding. B prepares Global approval without confirming. | Record the original rationale, finding and sibling IDs, revisions and pending state in both sessions. Stop if the starting records differ. |
| W4.2 | A saves the agreed change. Leave B's view untouched. | Reopen in A and record the saved rationale, new revision, author and pending state. Confirm the change reached storage before proceeding. |
| W4.3 | Observe B. If confirmation remains armed against the old revision, attempt to confirm once. | A stale submission must conflict with no forced approval. If live updates cancel confirmation first, record that prevention separately. Leave the server conflict check open until exercised. |
| W4.4 | Reload both profiles and compare history with A's saved record. | Verify A's edit is intact, no approval by B was recorded and no sibling revision changed because of the stale attempt. Record any unexpected write as a deviation. |

If live updates prevent a stale submission, repeat on a fresh fixture with
only B's live updates paused using a site-approved test facility. Retain the
configuration difference and the original run. Verify B still sees the old
revision before confirming and restore live updates afterwards. If the
condition cannot be reproduced, document the gap for Quality review.
Capture sanitized observations only. Exclude session cookies and tokens.

### Record for each site check

Copy once per check into the controlled record. Keep the approved expected
results separate from the observed outcome.

| Field | Entry |
|---|---|
| Protocol revision, case ID and step | |
| Device software version, fixture and environment ID | |
| Expected result and independent basis | |
| Actual result, counts and record IDs | |
| Evidence location and revision | |
| Pass, fail or approved exclusion with rationale | |
| Deviation, resolution and retest ID | |
| Executed by and UTC timestamp | |
| Reviewed by and date | |

## Automated checks

From the repository root with frozen Python dependencies, installed frontend
lockfile dependencies and Playwright browsers, run:

```sh
uv run --frozen python scripts/validate_workflows.py
```

For a focused rerun, append `--workflow W3` (or any one ID from W1 to W7).
The summary and `run.json` identify the scope. A pass applies only to the
selected cases. Omit the option for all workflows. W1, W6 and W7 run
individually with Python and Git alone and produce no browser report.

On Linux with Docker and matching Linux frontend dependencies, append
`--docker` to run the browsers in the locally cached Playwright Noble image
matching the installed Playwright version. The browser container uses loopback
only. Python tests run on the host. See [development](development.md) for the
toolchain. The hosted mock UI defaults to port 5197 (`MOSA_E2E_PORT`).

The [case list](../scripts/validate_workflows.py) links W1–W7 to specific
pytest cases and W2–W5 to selected Chromium, Firefox and WebKit journeys.
These cover subsets of the site criteria. The WebKit mock can omit the upload
request body, so perform the real checksum comparison in W2.

### Coverage and independent checks

Use the [site protocol](#site-protocol) as the acceptance baseline. For
each affected workflow, compare the selected checks with the observations
still needed from the candidate installation.

| Workflow | Automated observations | Independent site comparison |
|---|---|---|
| W1 | Watched product import order, backfill, retained assessment when a finding disappears and returns | Frozen source inventory, version counts, interrupted sync and stale status |
| W2 | Pending analyst saves, selection and removal, post-save link failure and replay after lost acknowledgement, cross-team evidence protection, attachment permissions, download bytes and digest, package versions and integrity during concurrent uploads, mocked browser transfer | Original file hash after reopening, author, timestamps and other team's records |
| W3 | Review permissions, scope and resubmission as detailed below | Distinct identities, refused writes and final assessment history |
| W4 | Revision conflicts and concurrent read protection as detailed below | [Two-session protocol](#w4-two-session-protocol) |
| W5 | Reviewer and time, approval invalidation after edits, mocked history and pending link reload, local assessments in the VDR before export | Controlled release package, file hashes, unresolved items and separate QMS disposition |
| W6 | Selected exports, simulated downstream failures and immediate manual retry | Actual target and untouched item, or disabled export and local queue |
| W7 | Logout across sessions, restore and replay of pending links, invalidation of restored sessions | Live connection termination, identity provider, restored attachment hashes and recovery time |

For W3, use the following split when a review rule changes. Maintain each
assertion at the layer that can observe the failure.

| Evidence | What to check |
|---|---|
| W3 application tests | Reviewer role, incomplete coverage, forced approval during an open request, resubmission scope and revision checks |
| W3 HTTP tests | Analyst denial, task ownership, findings outside the group, missing siblings, stale requests, withdrawal and preservation of the technical decision |
| W3 browser journey with mocked responses | The reviewer can return an assessment and the UI waits for resubmission |
| Related workflows | Run W4 for concurrent edits and W5 for attribution and history when affected |
| Site acceptance | Use distinct accounts against the configured deployment. Compare persisted records before and after refused writes, then confirm the resubmission, final approval, identities and times independently. |

For W4 the HTTP test groups a Dependency-Track matrix finding, submits two
edits based on revision zero and compares the 409 conflict with the stored
first revision. The application tests exercise explicit finding IDs, a save
without a client revision, a race on a sibling during approval and a late source read. The browser test supplies
a simulated conflict and checks that approval offers no forced retry. Run the
two-session site check to establish the behavior across the deployed stack.

### Reviewing the evidence

Open the printed folder under `test-results/`. Review `summary.md`, the raw
`backend.xml`, `browser/browser.json` when applicable, logs and `run.json`. Check `sha256sum -c SHA256SUMS`
from inside that folder, then transfer the original evidence to controlled
storage. Local checksums detect accidental changes only. A dirty checkout or
unclear image provenance requires reconciliation before reliance. The source
fingerprint covers selected code, tests, lockfiles and web inputs. It cannot
establish the deployed image identity. A missing summary, nonzero exit,
unexpected skip or missing case is incomplete evidence.

## Assurance of the tests and tools

FDA's [software assurance guidance, pp. 6–7 and 17–18](https://www.fda.gov/media/188844/download#page=9)
includes software supporting automated testing. Scale assurance to the effect
of an undetected false pass. Before using these outputs as evidence:

1. Inventory the runner, test scripts, fixtures, mocks, Python, pytest, Node,
   Playwright, browsers and image versions. Record intended use, supplier
   evidence, limitations and the independent reviewer's rationale for the
   verification depth. Freeze reviewed inputs and retain the revision.
2. Have a domain reviewer derive expected results independently of the code.
   Inspect each relied-on test's setup, assertions and cleanup. Confirm it would
   reject a plausible wrong result. Review mock fidelity against the configured
   service. A mock approval response alone cannot establish authorization.
3. On a disposable copy, deliberately change a known expected outcome, such as
   the expected reviewer identity. Verify the case fails, the process exits
   nonzero and the report identifies the case. Restore reviewed inputs and
   repeat. Independently compare a known pass and fail with the raw reports.
4. Run `uv run pytest -q tests/test_workflow_evidence.py` to challenge the reader
   with known good, missing, duplicate, skipped and failed cases. Independently
   check that all planned IDs and browsers appear exactly once in the originals.
   On a disposable output copy alter a file and confirm checksum verification
   fails. Document what was challenged and what the reviewer observed.
5. Approve or restrict reliance in the QMS. Assess changes to requirements,
   rules, identity, migrations, integrations, tests, fixtures, tools or reports
   before reuse. Recheck affected cases and repeat relevant challenges after
   changes. Preserve prior baselines and deviations.

## Future SBOM intake and matching

The outlook includes separate proposed acceptance sets for [product-to-package
mapping](validation/product-package-mapping-cases.md) and [vulnerability
prioritization](validation/prioritization-cases.md). Use their agreed outcomes
as independent evidence when those capabilities are ready for validation.

**Proposed, unimplemented and untested.** The current evidence runner does
not cover F1–F5. [ADR 0009](adr/0009-native-vulnerability-matcher.md) records
the accepted matching design. Direct intake of device SBOMs and eventual
operation without Dependency-Track also need an approved input contract and
cutover plan. Confirm supported formats, ecosystems, feeds and device families
before defining the qualified scope.

Reassess process risk before relying on mosa to identify vulnerabilities.
A missed component or match may never reach a human reviewer. Treat this as
potentially high impact. A vulnerability tag links an advisory to a component.
The reviewer still determines device applicability and the separate QMS
retains the release decision.

For each supported ecosystem, have a domain reviewer prepare a small reference
set from controlled build inventories, original SBOMs and dated publisher
advisories. Record expected component IDs, versions, tags, exclusions and
unknowns with reasons before running either system. Include at least one
known affected case both systems could miss. Use the site record above for
each case and qualify any automated comparisons under the same tool protocol.

| ID | Challenge | Proposed acceptance evidence |
|---|---|---|
| F1 | Import a batch for two releases with a shared component, a nested dependency, duplicate input and a malformed SBOM. | Reconcile every file and component to the intended release and independent build inventory. Repeat intake without duplication. Report rejected or partial input explicitly and preserve the last complete inventory. Record the original file hashes. |
| F2 | Tag components at affected and fixed version boundaries. Include a distribution backport, aliases, a same-name package in another ecosystem and an unknown version. | Compare exact component–advisory pairs against the reference set. Account for missed and extra tags separately. Keep unknowns visible with reasons. Verify that aliases do not double-count a vulnerability or merge unrelated findings. |
| F3 | Interrupt a feed refresh, provide stale or corrupt data, then restore service and introduce a corrected or withdrawn advisory. | Record feed identity, snapshot hash, age and coverage. Incomplete coverage must remain distinguishable from a completed scan with zero findings. Reconcile changes after recovery and preserve earlier decisions and their history. |
| F4 | Repeat a scan with frozen inputs, then change only one rule or feed snapshot. | Reproduce the original findings and reasons using the SBOM, advisory snapshots, matcher build, rules and configuration. Explain the changed pairs and route affected assessments for review. Retain the inputs needed for replay independently of a rebuildable index. |
| F5 | Run alongside Dependency-Track, then rehearse operation without it and rollback on a disposable instance. | Reconcile common, single-source and jointly missed findings against independent expectations. Verify assessment and evidence links, history, exports and recovery through identity migration. Repeat applicable W1–W7 steps and reconcile the QMS package. |

Before cutover, Quality and cybersecurity should approve the acceptance limits
and treatment of unresolved cases by ecosystem and matching tier. Use the
[proposed engineering measures](vulnerability-matcher-investigation.md#9-measuring-quality)
as supporting evidence. Agreement with Dependency-Track alone cannot detect
shared omissions. Hold affected uses for any unexplained miss in the approved
reference set. Record residual coverage gaps, monitoring, fallback and the
decision to retire each Dependency-Track dependency in the QMS.
