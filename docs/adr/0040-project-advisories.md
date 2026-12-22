---
type: Decision
title: "ADR 0040: Project advisories"
description: Advisories that mosa issues for vulnerabilities in the projects it covers, with mosa's own identifiers.
---

# ADR 0040: Project advisories

[Project overview](../../README.md) · [ADR index](README.md)

| | |
| :--- | :--- |
| Decision status | Proposed (2026-12-22). The product owner set the direction: mainly internal projects on an intranet, no CVE Numbering Authority, and no dependency on GitHub |
| Implementation status | Not started |
| Related | [ADR 0039](0039-public-project-pages.md) (public pages, which show published advisories), [ADR 0041](0041-vulnerability-report-intake.md) (the portal that serves the feed, and reports that lead to advisories), [ADR 0009](0009-native-vulnerability-matcher.md) (advisory mirror and matcher), [ADR 0038](0038-project-sbom-modes.md) (direct projects and feed findings), [ADR 0014](0014-lifecycle-decision-table.md) (lifecycle) |
| Threat model | Must be updated in the same change as the first implementation step; see [Security](#security) |

## Context

mosa assesses vulnerabilities that others have published: CVEs, GitHub advisories, OSV records and national CERT advisories. A vulnerability in a project's own code has no such record until someone publishes one.

Most projects mosa covers are internal projects on an intranet. Nobody publishes advisories for them, and their organisation is not a CVE Numbering Authority (CNA), so it cannot assign CVE IDs. Hosting platforms such as GitHub offer advisories only for projects they host. Teams that depend on an internal project learn about its vulnerabilities by chance, if at all.

mosa already holds what an advisory needs: the project, its versions, the assessment workflow and, with [ADR 0039](0039-public-project-pages.md), a page to publish on.

## Decision

1. **mosa issues advisories for the projects it covers.** An advisory belongs to one project and describes one vulnerability in that project's own code or configuration. A vulnerability in a dependency stays the dependency's advisory, assessed as today.
2. **mosa assigns its own identifiers.** The format is `<PREFIX>-<YEAR>-<NUMBER>`, for example `ACME-SA-2027-0001`. The prefix is set once per instance (default `MOSA`) and must not look like an existing scheme (`CVE`, `GHSA`, `OSV`, `PYSEC` and similar are refused). The number counts up per year and per instance, has at least four digits, and is never reused, not even for a withdrawn or deleted draft. An advisory gets its identifier when it is created, so staff can refer to it before publication.
3. **CVE IDs are aliases.** mosa does not assign CVE IDs. When a CNA assigns one, a reviewer records it as an alias, and mosa lists the advisory under both. The same applies to IDs from other schemes. mosa can export the data a CVE request needs; it does not submit requests.
4. **An advisory names the affected versions of its project.** These are versions mosa knows, selected explicitly or through numeric ranges in the syntax of `mosa/project_version_ranges.py` (`>=1.2 <1.4.3`). A version label that the range syntax cannot order must be selected explicitly. An advisory can also name a fixed version and a workaround.
5. **An advisory can name a package.** When the project is published as a package for other projects to use (a package URL with an ecosystem, as in an SBOM), the advisory states the affected package versions in OSV terms. The matcher of [ADR 0009](0009-native-vulnerability-matcher.md) then finds the advisory in every project that depends on an affected version. This covers direct projects and, with feed findings switched on ([ADR 0038](0038-project-sbom-modes.md), decision 15), Dependency-Track projects. Dependency-Track itself does not see mosa's advisories.
6. **An advisory has a public text and internal notes, stored apart.** The public part has a summary, details, severity (a CVSS 3.1 or 4.0 vector), CWE IDs, affected and fixed versions, workaround, references, credits and aliases. Internal notes are never published or exported. The public text is written for outside readers from the start, so [ADR 0039](0039-public-project-pages.md) decision 5, which keeps assessment text internal, does not apply to it.
7. **Lifecycle: draft, published, withdrawn.**
   - Analysts and reviewers can create and edit drafts. Drafts are never public and never reach the matcher.
   - Only a reviewer can publish. Publishing records who published and when.
   - Changing a published advisory records a new revision with a modification time. The revisions stay readable to staff.
   - A reviewer can withdraw a published advisory with a reason. It stays listed as withdrawn, so a reader can tell that it was retracted rather than lost.
   - A draft can be deleted. Its identifier is not reused.
8. **A published advisory produces findings in its own project.** Each affected version gets a finding with the advisory as its source. The normal assessment workflow and lifecycle decide its status, so the project's statistics, the VDR, the public page and the dashboards include it without special handling. A finding on a fixed version is not created.
9. **mosa exports advisories in OSV format.** Each published or withdrawn advisory is an OSV record. All of an instance's records form a feed that other mosa instances and OSV-compatible tools can read. The record carries only the public part (decision 6). CSAF 2.0 export is a later step; it needs signed documents and provider metadata.
10. **Advisories are published through the portal.** A published advisory appears on its project's page from [ADR 0039](0039-public-project-pages.md) when that page uses the detailed level, and its OSV record is served beside it. mosa sends the records to the portal of [ADR 0041](0041-vulnerability-report-intake.md), which serves the feed under `/advisories/` when at least one project page is published. A project without a public page has its advisories inside mosa only.
11. **mosa uses its own advisories as an advisory source.** Published advisories enter the advisory mirror from mosa's store, not from the portal, as the source `mosa:<prefix>`, through the same OSV reader as every other source. An instance can also mirror the feed of another mosa instance, as any OSV source.

## Drivers

- Make vulnerabilities in internal projects visible to the teams that depend on them.
- Work without a CNA and without a hosting platform.
- Reuse the assessment workflow, the matcher and the public pages rather than build a parallel path.
- Never publish an unreviewed or internal text.

## Alternatives

- **Ask a CNA for a CVE ID for every advisory.** Rejected as a requirement: CVE is meant for publicly available software, and most of these projects are internal. A CVE ID can still be recorded as an alias.
- **Use GitHub security advisories.** Rejected: available only for repositories GitHub hosts, and not for intranet projects.
- **Use CSAF as the first format.** Rejected for the first step: CSAF needs signed documents, provider metadata and a directory structure. OSV is what the matcher already reads. CSAF follows if regulation or consumers need it, for example the EU Cyber Resilience Act for products sold on the market.
- **Treat an advisory as a special assessment.** Rejected: an advisory exists before any finding, has its own identifier, lifecycle and public text, and can affect other projects.
- **Use random identifiers.** Rejected: readers quote and sort advisory IDs, and other schemes use year and number. Numbers do reveal how many advisories an instance has issued; drafts consume numbers too, so the count includes unpublished ones.

## Security

The first implementation step adds the advisory store and the feed served by the portal to the [threat model](../threat-model/README.md). It must cover:

| Threat | Control |
| :--- | :--- |
| Unpublished vulnerability disclosed | Drafts are never served publicly or mirrored; the export reads published and withdrawn advisories only |
| Internal notes in a public record | Notes are stored apart from the public part; the export builds records from an allowed-field list |
| False advisory injected into other projects | Only reviewers publish; the matcher marks the source; a mirrored foreign feed is an ordinary source with its own trust |
| Malformed or hostile text in a record | The public text is escaped on pages and validated against the OSV schema on export |
| Identifier collision or reuse | Prefix check at configuration; numbers allocated in one transaction and never reused |

## Consequences

- An instance becomes a publisher. Its prefix and its numbers appear in other systems, so the prefix should not change once advisories are published. A changed prefix applies to new advisories only.
- Dumps and project archives carry advisories with their revisions and internal notes.
- A project's statistics can now include vulnerabilities that no external source knows.
- Projects that do not declare their package in their SBOM cannot be matched by other projects.

## Delivery

1. Store, identifiers, draft and publish workflow, findings in the own project, and OSV export of single records.
2. The feed on the portal, the advisory source and matching in other projects.
3. CSAF export, if needed.

## Confirmation

- Identifiers are unique under concurrent creation, never reused after deletion, and a prefix of an existing scheme is refused.
- A draft never appears in a public response, in the feed or in the mirror.
- No internal note appears in any public response or export, tested with marker text.
- Every exported record validates against the OSV schema and round-trips through mosa's own OSV reader.
- A published advisory with a package produces a finding in a direct project that depends on an affected version, and none for a fixed version.
- Version ranges and explicit selections give the same findings for orderable versions.
