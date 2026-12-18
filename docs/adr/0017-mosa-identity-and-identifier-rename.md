---
type: Decision
title: 'ADR 0017: mosa identity and identifier rename'
description: Adopting the mosa brand and renaming product-owned identifiers.
---

# ADR 0017: mosa identity and identifier rename

[Project overview](../../README.md) · [ADR index](README.md) · [mosa guide](../mosa-guide.md)

| | |
| :--- | :--- |
| Decision status | Accepted (2026-11-28, product-owner direction) |
| Implementation status | In progress on `feat/rename-to-mosa` |
| Supersedes | [ADR 0013: The product is called River](0013-the-product-is-called-river.md) |

## Context

The product began as DTVP, first expanded as “Dependency Track Vulnerability Processor” and later reinterpreted as “Does This Violate Policy?” The River identity was adopted on the preceding branch. The product owner now directs the identity to mosa, with the pond-centered ecosystem concept and mascot Melo, and requests that internal and external product identifiers use the new name as well.

## Decision

1. The product is named mosa. Its wordmark pairs the existing Lucide Radar icon with the lower-case name **mosa**. The mark is not the mascot.
2. The tagline is **“Make sense of the stream.”** The pond is the conceptual center: teams review findings and evidence there; tributaries represent sources, ripples represent changes that may affect decisions, and downstream names next actions. Use familiar UI terms such as Findings, Assessments, Integrations and Sources.
3. Melo is an original supporting mosasaur mascot, separate from the logo. Avoid depicting or implying affiliation with Doctor Who/BBC properties.
4. Use the light and dark semantic color tokens documented in [mosa guide](../mosa-guide.md) and centralized in `frontend/src/style.css`. Dark is the default. A header and login screen toggle switches the browser between light and dark themes and stores the choice locally.
5. Rename product-owned interfaces and identifiers to `mosa`/`MOSA`: package and module, runtime configuration, context path, logger and process names, API and stored field names, token/session types, MCP identifiers, archive and dump schemas, export metadata, browser storage keys, SBOMs, and documentation. Do not retain DTVP aliases or dual readers. This is a breaking rename; existing deployments, stored records, clients, tokens, integrations, and archives require recreation or separate conversion before use with this version.
6. Keep the historical SQL migration files byte-for-byte unchanged because their checksums identify applied migrations. The migration directory moves with the Python package; fresh databases use the existing migration sequence.
7. The conceptual ecosystem illustration is explanatory artwork, not a verified architecture or a claim that all findings are remediated.

## Consequences

- Operators and clients must use the mosa identifiers documented in this branch. Old DTVP configuration and contracts are rejected or ignored.
- Existing persisted data and exported archives are not made compatible by this change. Back up old instances before upgrading; this branch does not include a data conversion utility.
- The River naming decision is superseded; its ADR and implementation history remain searchable.
- Melo and the generated ecosystem drawing require release review for asset provenance, legibility, contrast, responsive rendering and accessibility.
- External repository and hosting names can only change when those services are renamed; source links continue to identify the current hosted project until then.
- “mosa” has not been cleared as a trademark. Public release requires appropriate market/register searches and legal review.
- No claim is made that every integration is configured, every finding is covered, or every assessment results in remediation.

## Confirmation criteria

- Product-visible name and Radar-plus-wordmark agree with the mosa guide; mascot remains separate.
- Product-owned identifiers in active source, configuration, packaging, and user documentation use mosa; historical migration contents and historical decision records remain accurate.
- No DTVP compatibility aliases or readers remain.
- The appearance choice works from both the app header and sign-in screen, persists in browser storage, and defaults to dark when unset.
- Project checks, upgrade impact, and visual/accessibility review are recorded before release.
