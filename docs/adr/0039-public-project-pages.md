---
type: Decision
title: "ADR 0039: Public project pages"
description: Publishing vulnerability status and finished assessments of selected projects without sign-in, with each project's home link, license and logo.
---

# ADR 0039: Public project pages

[Project overview](../../README.md) · [ADR index](README.md)

| | |
| :--- | :--- |
| Decision status | Proposed (2026-12-21). The product owner has agreed to the publication levels, sysadmin control and live updates, and asked for the home link, license and logo. On 2026-12-22 the product owner moved the pages to the portal of ADR 0041 (decision 10). The remaining decisions await review |
| Implementation status | Not started |
| Related | [ADR 0014](0014-lifecycle-decision-table.md) (lifecycle), [ADR 0021](0021-user-management.md) (roles), [ADR 0033](0033-version-scoped-assessment-records.md) (dedicated assessments), [ADR 0040](0040-project-advisories.md) (project advisories shown on these pages), [ADR 0041](0041-vulnerability-report-intake.md) (the portal that serves these pages, and reporting from them) |
| Threat model | Must be updated in the same change as the first implementation step; see [Security](#security) |

## Context

Every mosa data route needs a signed-in user. A project that publishes its SBOMs lets anyone look up the known vulnerabilities of its components, but not whether the project is affected. mosa holds that answer.

mosa should be able to show it on a public page for each selected project, as a transparency measure. The expected use is open source projects, or internal projects when mosa is deployed in an intranet. "Public" means anyone who can reach the page without signing in: on an intranet, that is everyone on the network.

Assessment records are written for internal readers. They can contain names, tickets, code details and exploit reasoning. The [VDR export](../cyclonedx-export.md#what-the-vdr-contains) carries assessors, tickets, team states and historical assessments, so it is not suitable for publication as it is.

## Decision

1. **Publication is per project and off by default.** There are three levels:

   | Level | Content |
   | :--- | :--- |
   | Off | None. The response is the same 404 as for an unknown page |
   | Summary | For each published version: counts by status, and by severity within a status, with the time of the data |
   | Detailed | Also each vulnerability: ID and aliases, severity, affected component and version, status, justification category, response and fixed version |

2. **Sysadmins control publication.** They set the level, the public name, the page address (slug) and the published versions. A preview shows exactly what will be public. Turning a page on requires confirming that the project may be disclosed. Each change is recorded with its user and time. mosa cannot tell who can reach the page or whether the project may be shown to them, so it does not check.
3. **All versions are published unless excluded.** A sysadmin can exclude versions, such as internal builds, and mark versions as unsupported. A new version appears automatically, and the settings say so.
4. **Only finished assessments are published as an outcome.**

   | Assessment of the version | Public status |
   | :--- | :--- |
   | Assessed, Exploitable | Affected |
   | Assessed, Resolved | Fixed |
   | Assessed, Not affected | Not affected |
   | Assessed, False positive | False positive |
   | Anything else: open, incomplete, conflicting, awaiting review, legacy or in triage | Under investigation |

   Completeness is decided from the findings of that version alone. Otherwise, unassessed findings in a new release would turn finished older versions back to "Under investigation". A conflict anywhere in the vulnerability still applies to every version it covers.
5. **Internal analysis is never published, at any level.** This covers rationale, team names, team states, people, tickets, evidence, code references, dependency paths, SSVC records and historical assessments. No setting enables them.
6. **Reviewers can withhold an entry until a date.** This is for an affected version without a fix. A withheld entry appears only in a "withheld" count for its version, without severity. The end date is required, and the entry is published when it passes. mosa shows reviewers which entries are due soon.
7. **Vulnerabilities from non-public sources are never identified.** A source not on a fixed list of public advisory sources counts as withheld, without an end date. Dependency-Track can hold internally defined vulnerabilities.
8. **Updates go live automatically.** A finished assessment is the checkpoint; there is no second publishing step. If an assessment is reopened, its public status returns to "Under investigation". Unpublishing, excluding a version and withholding are sent to the portal at once. The request that makes the change reports whether the portal has confirmed it; until it has, mosa shows the change as pending and keeps sending it.
9. **Pages are served from a public copy.** mosa builds it from an explicit list of allowed fields when findings, assessments or publication settings change, and sends it to the portal. A public request only reads the copy the portal holds. If the inputs are incomplete, mosa keeps the last complete copy and its time, after applying any new restriction to it.
10. **The portal serves the pages, not mosa.** The pages are server-rendered HTML on the portal of [ADR 0041](0041-vulnerability-report-intake.md), at `/projects/<slug>`, without scripts or cookies. mosa sends the copies; the portal never connects to mosa. mosa itself serves no public page and can stay on the internal network. The portal stops serving a copy that mosa has not refreshed for longer than a configurable time, 24 hours by default, and shows the page as temporarily unavailable instead. This bounds how long a restriction can fail to arrive.
11. **A project can have a home link, a license and a logo.** All three are optional, belong to the project rather than to a version, and are set by a sysadmin. They appear on the public page at both levels and in mosa's own project view.
    - The home link is an absolute `https` URL without credentials. mosa shows it as a link and never fetches it.
    - The license is an [SPDX license expression](https://spdx.github.io/spdx-spec/v3.0.1/annexes/spdx-license-expressions/), such as `Apache-2.0` or `MIT OR GPL-2.0-only`. A `LicenseRef-` identifier covers a license that is not on the SPDX list.
    - The logo is uploaded as PNG, JPEG, WebP or SVG, up to 5 MiB. As with [profile pictures](../configuration.md), the browser renders it and sends only a grid of 256 × 256 RGBA pixels. The image is scaled to fit and padded with transparency, not cropped. The server checks the size and builds the PNG itself, so the uploaded file, its metadata and any SVG scripts never reach storage. The PNG is served from the page's own path with `Content-Type: image/png` and `X-Content-Type-Options: nosniff`. A sysadmin can replace or remove the logo.
    - mosa can suggest the home link and license from the main component of the project's SBOM. A suggestion is stored only when a sysadmin accepts it. An empty field is left out of the public page, not shown as "unknown" or "unlicensed".
12. **Crawlers are allowed.** Published data is public, and being found serves its purpose. mosa sets no `noindex` and does not try to detect bots. Data that must not be indexed must not be published.

## Drivers

- Tell users of a project whether they are affected.
- Never turn an unfinished assessment into a public claim.
- Fail closed: a new internal field or an error must not publish anything.
- Keep the anonymous surface small and cheap to serve.

## Alternatives

- **Block crawlers.** Rejected. `robots.txt` and `noindex` are requests that well-behaved crawlers follow, not access control. They would hide the page from the people it is for and suggest a protection that does not exist.
- **Publish the internal analysis as an option.** Rejected: one setting would disclose text whose authors expected internal readers.
- **Publish the existing VDR.** Rejected for the same reason. A reduced VEX document can be built from the public copy later.
- **Open the existing API or web app to anonymous users.** Rejected: every existing and future route would need an anonymous mode, and requests could trigger expensive work.
- **Serve the pages from mosa under a separate path.** This was the first draft of decision 10. Replaced: mosa would have to be reachable from the Internet, and a flaw in its routing could expose the application. The portal holds nothing but public copies and reports.
- **Keep serving the last copy however old.** Rejected: an unpublishing or a withholding that cannot reach the portal would never take effect.
- **Approve each update before it is published.** Rejected: assessments are already reviewed, and pages would become outdated.
- **Take the home link and license directly from the SBOM.** Rejected: an SBOM may lack them, versions may disagree, and an upload could then change a public link without review.
- **Store the uploaded logo file, or an SVG.** Rejected: an SVG can contain scripts and external references, and other formats can carry metadata and exploit image decoders. A PNG that mosa builds from pixels has none of these risks. Vector sharpness is lost above 256 pixels.
- **Store the logo as WebP.** Rejected: the server never decodes an upload, because the browser does, so it only needs an encoder. mosa writes PNG with the standard library (`zlib`, `struct`), as for profile pictures. WebP would need a native image library, to save roughly a quarter of a small, cached image. Reconsider this if mosa adopts an image library for another reason.
- **Link to a logo hosted elsewhere.** Rejected: the other server would see every visitor and could change the image without review.
- **Leave withheld entries out without saying so.** Rejected: the counts would be wrong and the page misleading.

## Security

The first implementation step adds the boundary "anonymous visitor → ingress → public pages" and the public copies in the portal to the [threat model](../threat-model/README.md). The model treats the pages as reachable from the Internet even when an instance is deployed in an intranet. It must cover:

| Threat | Control |
| :--- | :--- |
| Internal data in a page | Allowed-field list; the public renderer has no access to assessment records; preview |
| Unfixed vulnerability disclosed | Finished assessments only; withholding |
| Discovery of internal projects | Chosen slug; identical 404 for unknown and unpublished pages |
| Load from visitors or crawlers | Stored copy, cache headers and `ETag`, rate limit at the ingress |
| Script injection through advisory or component text | Escaped output; a content security policy that forbids scripts |
| Harmful home link | Sysadmin only; `https` URLs only; escaped; opened with `rel="noopener noreferrer"`; never fetched by mosa |
| Harmful logo | The original file is never stored or served; a size-checked pixel grid becomes a PNG built by mosa; served with `nosniff` |
| Access from the public pages to mosa | Pages are served by the portal, which holds no mosa credential and cannot connect to mosa; read-only `GET` and `HEAD`; no session |
| A restriction does not reach the portal | Sent at once and retried; shown as pending in mosa; copies older than the configured time are not served |
| Compromised portal serves false pages | Not prevented; mosa's next push replaces the copies ([ADR 0041](0041-vulnerability-report-intake.md)) |
| Restore publishes data on another instance | Dumps carry publication settings and withholdings, but restored pages stay off until a sysadmin turns them on |

## Consequences

- An assessor's finished decision can become public within moments. The assessment form must show when a project has a public page.
- Search engines and archives can keep copies. Unpublishing stops the portal from serving a page but does not recall what others saved. An outdated copy is recognisable by the time of its data.
- Withholding hides mosa's statement, not the vulnerability. Someone with the project's SBOM can compare scan results with a detailed page and may infer which entry is withheld.
- The pages need the portal. While mosa cannot reach it, pages show older data, and after the configured time none at all.
- After a restore, public pages are unavailable until a sysadmin turns them on again.
- The dump format gains the project's home link, license and logo. The logo adds up to about 256 KiB per project.
- An API client cannot upload an image file as a logo. It has to send the 256 × 256 RGBA grid, as the browser does. Since only sysadmins set logos, usually in the browser, this is accepted.
- The license is a project-wide statement. A project that changed its license between versions cannot show that; a value per version can be added later.
- Projects with many unfinished or legacy assessments will show many entries under investigation. The preview shows this before publication.

## Delivery

1. Both levels, version selection, withholding, home link, license and logo, preview, and the public pages on the portal, which comes with step 2 of [ADR 0041](0041-vulnerability-report-intake.md). The threat model is updated in the same change.
2. Public statements: text a reviewer writes for outside readers, stored apart from the assessment.
3. A VEX download built from the public copy.

## Confirmation

- A project whose internal fields all hold marker text is published at each level; no marker appears in any public response.
- Every lifecycle in the table of decision 4 is tested, including a new unassessed version beside a finished one and a conflict across versions.
- A home link with another scheme or with credentials, and an invalid license expression, are refused. SBOM values are not published until accepted. A logo pixel grid of the wrong size is refused, and the stored and served logo is always a PNG that mosa built.
- Unknown and unpublished slugs give identical responses.
- Withholding, excluding a version and unpublishing show in the next uncached request once the portal confirms them, also when a rebuild fails. While the portal is unreachable, mosa shows them as pending, and the portal stops serving a copy older than the configured time.
- A public request reaches only the portal, never mosa, and sets no cookie.
- The pages are checked in Chromium, Firefox and WebKit, for accessibility and at mobile width.
