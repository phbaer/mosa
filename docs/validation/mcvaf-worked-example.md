# mCVAF worked example

**Proposed, synthetic and unverified against real data.** This example applies
the [implementation specification](../mCVAF-specification-en.md) (revision 0.3)
to one fictional medical product, to show where each level helps to classify
and order incoming vulnerabilities. Products, components, vulnerabilities and
EPSS values are invented but modelled on common cases. Scores are CVSS v3.1;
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

## Level 3 assessments

Teams assess four findings:

| Finding | Team | Assessment | Metric change |
|---|---|---|---|
| V01 | Imaging | The vulnerable code runs only after an authenticated DICOM association | MPR:L |
| V02 | Imaging | Confirmed: an operator must import the file | None; confirms UI:R |
| V03 | Portal | Exploitable only with a non-default cipher configuration | MAC:H |
| V07 | Imaging | The optional function is not compiled into this build; evidence and second reviewer | not_affected for 5.2 |

## Results

The medical profile uses the floors SAFE-1 (P3), SAFE-2 (P2) and DATA-1 for
health data (P2) of the [implementation specification](../mCVAF-specification-en.md#61-floor-templates).

| ID | Level 1 | Level 2 | Level 3 | What changed |
|---|---|---|---|---|
| V04 | High, Exploited, **P1** | P1 | P1 | KEV decides at once; no setting can lower it |
| V01 | Critical, Unlikely, **P3** | **P2** (SAFE-2) | High (8.8), **P2** (DATA-1) | Level 2 raises it; after level 3 the health data floor still holds |
| V12 | High, Unlikely, **P4** | **P2** (DATA-1) | P2 | Level 2: disclosure of health data |
| V07 | Critical, Possible, **P2** | P2 | **closed** for 5.2 | Not affected, with evidence |
| V03 | High, Likely, **P2** | P2 | Medium (5.9), **P3** | Level 3: non-default configuration |
| V02 | High, Possible, **P3** | P3 | P3 | Confirmation changes nothing |
| V09 | High, Possible, **P3**, *unlinked* | P3 | P3 | Waits for the CVE link |
| V06 | High, Unlikely, **P4** | **P3** (SAFE-1) | P3 | Level 2: safety-relevant component |
| V08 | High, Unlikely, **P4** | Medium (5.7), **P5** | P5 | Level 2: normal protection needs |
| V10 | Medium, Possible, **P4** | Low, **P5** | P5 | Level 2: build only |
| V11 | High, Unlikely, **P4** | Low, **P5** | P5 | Level 2: test only |
| V05 | Medium, Unlikely, **P5** | P5 | P5 | Cross-site scripting with low confidentiality impact; no floor |

Priorities across the twelve findings:

| | P1 | P2 | P3 | P4 | P5 | Closed |
|---|---|---|---|---|---|---|
| Level 1 | 1 | 2 | 3 | 5 | 1 | |
| Level 2 | 1 | 4 | 3 | 0 | 4 | |
| Level 3 | 1 | 2 | 4 | 0 | 4 | 1 |

By CVSS rating alone the twelve are 2 Critical, 8 High and 2 Medium, with no
order within a rating.

Backlog order after level 3 (DEC-04: EPSS, then CVSS score; V09 sorts as
EPSS 0.01):

1. P1: V04
2. P2: V01, V12
3. P3: V03, V02, V09, V06
4. P5: V10, V05, V08, V11

## Where it helps

- **Without manual work**, level 1 places the one exploited vulnerability
  (V04) first. By CVSS alone it would be third, behind two 9.8 findings.
- **Eighteen level 2 values** move six of twelve findings without anyone
  looking at a vulnerability. Build and test tools and telemetry drop to P5.
  The DICOM code execution, the patient data disclosure and the update agent
  rise, because the medical floors apply.
- **Level 3 effort goes where it counts.** Two of the four assessments change
  the result (V03, V07). The missing-context list (DEC-08) shows teams which
  values would move a finding before they start.
- **The medical rule holds.** The hospital's isolated network does not lower
  the DICOM findings; only facts the product enforces or a team proves do.

## Where it does not help yet

These points are open questions for the policy, not settled results:

1. **P3 still holds four of eleven open findings**, ordered by EPSS alone.
2. **Some team work has no visible effect.** On V01 the assessment lowers the
   severity from Critical to High, but the health data floor keeps P2. The
   trace must show which floor holds a finding, or teams will see the effort
   as wasted.
3. **Protection need *high* has no effect** in CVSS v3.1, because a Medium
   requirement is neutral. Only *normal* (lower) and *very_high* (higher, but
   capped for scores near 10) move a score.
4. **Unlinked advisories wait.** V09 stays P3 until its CVE link is resolved.

## The same product under the general profile

Without a domain profile's floors, level 2 only lowers: V01 stays P3, V12 and
V06 stay P4, and every other result is the same. The hospital's network
statement could then be credited for that deployment. The difference between
the two runs is exactly what the medical profile adds, which is the part its
owner has to justify.

The next check is the same comparison on mosa's current findings (formal
framework, section 6).
