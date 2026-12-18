# mCVAF worked example

**Proposed, synthetic and unverified against real data.** This example applies
the [implementation specification](../mCVAF-specification-en.md) (revision 0.5)
to one fictional medical product, to show where each level helps to classify
and order incoming vulnerabilities. Products, components, vulnerabilities and
EPSS values are invented but modelled on common cases and read with the
thresholds for EPSS model v2025.03.14. Scores are CVSS v3.1;
the [acceptance cases](mcvaf-context-cases.md) define the rules in isolation.

## The product

*Lumen Workstation* 5.2 is a diagnostic image viewer. It receives images over
DICOM, shows them on the workstation, offers a web portal for reports and
runs a local update agent. It uses the medical domain profile; the end of
this page shows what changes under the general profile.

| Component group | Team | Components | What the product enforces |
|---|---|---|---|
| Imaging | Imaging | `dicom-net` (DICOM receiver), `j2k-codec` (image decoder), `zlib-like` | The DICOM port listens on the network; segmentation is up to the hospital |
| Device | Device | `update-agent` | Binds to localhost only |
| Portal | Portal | `template-engine`, `tls-lib`, `ui-widgets`, `yaml-loader` | Web portal, assumed reachable from anywhere |
| Telemetry | Platform | `metrics-exporter` | Sends to an internal collector; the port is firewalled by the product image |
| Build | Platform | `bundler-devserver` | Used only to build the portal |
| Test | Platform | `test-runner-plugin` | Used only in tests |

## Level 2 settings

The product owner and the teams set these once, starting from the medical
profile's default proposals. In total there are eighteen values, none of them
per vulnerability.

| Scope | Values | Reason |
|---|---|---|
| Product Lumen | domains medical; confidentiality, integrity and availability need high | Patient data and diagnostic results |
| Imaging | integrity_need very_high, safety_relevant yes, sensitive_data health | Altered images can lead to a wrong diagnosis; images carry patient data |
| Device | exposure local, integrity_need very_high, safety_relevant yes | The agent installs software on the device |
| Portal | exposure internet, sensitive_data health | Nothing in the product restricts access; reports carry patient data |
| Telemetry | exposure internal_network; all protection needs normal | Operational metrics without patient data |
| Build | runtime_role build_only | Not shipped |
| Test | runtime_role test_only | Not shipped |

A hospital deployment owner states that DICOM runs on an isolated modality
network. Under the medical profile this is a deployment value that would
lower severity, so it is shown but not credited.

## Incoming vulnerabilities

| ID | Component | Kind | CVSS v3.1 | Score | EPSS | KEV |
|---|---|---|---|---|---|---|
| V01 | dicom-net | Remote code execution in the receiver | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 | 0.004 | no |
| V02 | j2k-codec | Memory corruption from a crafted image file | `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` | 7.8 | 0.03 | no |
| V03 | tls-lib | Denial of service in the handshake | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | 7.5 | 0.15 | no |
| V04 | template-engine | Template injection by a signed-in user | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 | 0.62 | yes |
| V05 | ui-widgets | Cross-site scripting | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 | 0.002 | no |
| V06 | update-agent | Local privilege escalation | `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 7.8 | 0.0005 | no |
| V07 | zlib-like | Memory corruption in an optional function | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 | 0.012 | no |
| V08 | metrics-exporter | Denial of service | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | 7.5 | 0.001 | no |
| V09 | yaml-loader | Denial of service; advisory with two candidate CVEs | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | 7.5 | unknown | unknown |
| V10 | bundler-devserver | Source disclosure from the development server | `AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N` | 5.3 | 0.05 | no |
| V11 | test-runner-plugin | Code execution from a crafted test file | `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` | 7.8 | 0.0008 | no |
| V12 | dicom-net | Information disclosure | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | 0.002 | no |

## Level 3: assessment results

The assessment workflow has results for four findings:

| Finding | Team | Assessment | Metric change |
|---|---|---|---|
| V01 | Imaging | The vulnerable code runs only after an authenticated DICOM association | MPR:L |
| V02 | Imaging | Confirmed: an operator must import the file | None; confirms UI:R |
| V03 | Portal | Exploitable only with a non-default cipher configuration | MAC:H |
| V07 | Imaging | The optional function is not compiled into this build; evidence and second reviewer | not_affected for 5.2 |

## Results

The medical profile sets the minimum threat class Possible for network
vectors and uses the floors SAFE-1 (P3), SAFE-2 (P2) and DATA-1 for health
data (P2) of the [implementation specification](../mCVAF-specification-en.md#61-floor-templates).
Level 2 includes the profile, so its effects appear from level 2 on.

| ID | Level 1 | Level 2 | Level 3 | What changed |
|---|---|---|---|---|
| V04 | High, Exploited, **P1** | P1 | P1 | KEV decides at once; no setting can lower it |
| V01 | Critical, Unlikely, **P3** | Possible, **P2** | High (8.8), **P2** (DATA-1) | The minimum threat class raises it; after level 3 the health data floor holds it |
| V12 | High, Unlikely, **P4** | Possible, P3 → **P2** (DATA-1) | P2 | Disclosure of health data |
| V07 | Critical, Unlikely, **P3** | Possible, **P2** | **removed** for 5.2 | The minimum threat class raises it; then reviewed as not affected |
| V03 | High, Likely, **P2** | P2 | Medium (5.9), **P3** | Level 3: non-default configuration |
| V02 | High, Unlikely, **P4** | **P3** (SAFE-1) | P3 | Safety-relevant component; local vector, so no minimum threat. The result confirms the base vector |
| V09 | High, Possible, **P3**, *unlinked* | P3 | P3 | Waits for the CVE link |
| V06 | High, Unlikely, **P4** | **P3** (SAFE-1) | P3 | Safety-relevant component; local vector, so no minimum threat |
| V05 | Medium, Unlikely, **P5** | Possible, **P4** | P4 | The minimum threat class raises it |
| V08 | High, Unlikely, **P4** | Medium (5.7), **P5** | P5 | Normal protection needs; the internal network shift offsets the minimum |
| V10 | Medium, Possible, **P4** | Low, **P5** | P5 | Build only |
| V11 | High, Unlikely, **P4** | Low, **P5** | P5 | Test only |

Priorities across the twelve findings:

| | P1 | P2 | P3 | P4 | P5 | Removed |
|---|---|---|---|---|---|---|
| Level 1 | 1 | 1 | 3 | 6 | 1 | |
| Level 2 | 1 | 4 | 3 | 1 | 3 | |
| Level 3 | 1 | 2 | 4 | 1 | 3 | 1 |

By CVSS rating alone the twelve are 2 Critical, 8 High and 2 Medium, with no
order within a rating.

Backlog order after level 3 (DEC-04: EPSS, then proof of concept, Automatable,
breadth and CVSS score; V09 sorts as EPSS 0.05, the lower threshold of
Possible), with the release action:

1. P1, immediate: V04
2. P2, out of cycle: V01, V12
3. P3, next planned release: V03, V09, V02, V06
4. P4, a later release: V05
5. P5, with the next component update: V10, V08, V11

## Communication

| Class | Findings | Why |
|---|---|---|
| Report | V04 | Exploited and affected in a released product sold in the EU: CRA early warning within 24 hours |
| Statement | V07, V01 | V07 is Critical and customers' scanners will report it: a not-affected VEX statement. V01 is Critical and affected: a statement with mitigations until the fix ships |
| Routine | The other affected findings | Next regular advisory or release notes |

Under the medical profile, V01 and V12 (P2, safety-relevant component group)
also open an uncontrolled-risk assessment in the workflow. If the result is
uncontrolled, V01 moves to *Report* with the FDA's 30- and 60-day expectations.

The V07 statement is the most urgent work that involves no fix at all: by the
fix priority alone it would not appear.

## Where it helps

- **Without manual work**, level 1 places the one exploited vulnerability
  (V04) first. By CVSS alone it would be third, behind two 9.8 findings.
- **Eighteen level 2 values** move nine of twelve findings without anyone
  looking at a vulnerability. Build and test tools and telemetry drop to P5.
  The DICOM code execution, the patient data disclosure, the compression
  flaw, the image decoder, the update agent and the portal's cross-site
  scripting rise under the medical profile.
- **Level 3 effort goes where it counts.** Two of the four results change the
  outcome (V03, V07). The missing-context list (DEC-08) shows teams which
  values would move a finding before they start.
- **The medical rule holds.** The hospital's isolated network does not lower
  the DICOM findings; only facts the product enforces or a reviewed result do.
- **Communication gets its own queue.** The not-affected statement for V07 and
  the CRA report for V04 are visible on day one.

## Where it does not help yet

These points are open questions for the policy, not settled results:

1. **P3 still holds four of eleven open findings.**
2. **Some assessment work has no visible effect.** On V01 the result lowers the
   severity from Critical to High, but the health data floor keeps P2. The
   trace must show which floor holds a finding.
3. **Protection need *high* has no effect** in CVSS v3.1, because a Medium
   requirement is neutral. Only *normal* (lower) and *very_high* (higher, but
   capped for scores near 10) move a score.
4. **Unlinked advisories wait.** V09 stays P3 until its CVE link is resolved.

## The same product under the general profile

Without the medical profile there is no minimum threat class and no floor:
V01 and V07 stay P3 (V07 is removed at level 3 either way), V02, V12 and V06
stay P4 and V05 stays P5; every other result is the same, and V04 still needs the CRA report. The hospital's network statement
could then be credited for that deployment. The difference between the two
runs is exactly what the medical profile adds, which is the part its owner
has to justify.

The next check is the same comparison on mosa's current findings (formal
framework, section 6).
