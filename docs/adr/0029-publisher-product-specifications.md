# ADR 0029: Advisories keep the products and versions their publishers state

[Project overview](../../README.md) · [ADR index](README.md)

| | |
| :--- | :--- |
| Decision status | Proposed (2026-12-15, product owner asked for the implementation; acceptance is not recorded yet) |
| Implementation status | Implemented on the feat/project-sbom-modes branch: stored product specifications, the EUVD and CSAF readers, CPE 2.2 to 2.3 conversion, migration 10. Matching does not use the specifications yet. Not checked against a live mirror after the re-read. |
| Related | [ADR 0009](0009-native-vulnerability-matcher.md), decision 14 (amended here: EUVD's names are no longer only free text); [ADR 0028](0028-commit-only-ranges.md) (CPE criteria of NVD) |

## Context

The advisory mirror kept less than its publishers state about products. Three feeds differ:

- **OSV** names a package by ecosystem and name, with a `purl` and version ranges. Matching uses these.
- **NVD** gives CPE 2.3 criteria with version bounds, and no package data.
- **EUVD** gives a vendor and a product for each product entry, and a `product_version` text (`patch: 1.2`, `< 7.1.0`, `All versions that do not include commit 708617f`). The mirror kept only the names, joined as one string (`Palo Alto PAN OS Web SSL VPN`), so the vendor and product boundary was lost and the version was dropped.
- **CSAF (BSI WID)** gives a product tree with product IDs, version branches and CPE 2.2 URIs (`cpe:/o:amazon:linux_2:-`). Each vulnerability's `product_status` lists its affected products by ID. The mirror read none of it: the documents were downloaded, checked and discarded.

Sampling 100 live EUVD records (of 19,145 in the window) showed `product_version` on every product entry: 494 `patch:` values, 40 comparison ranges, 17 commit statements and 6 bare versions. A sample of 20 recent CSAF documents had a product tree in each, 251 of 298 product entries with a CPE 2.2 helper, no PURL helpers, and 47 version-range branches.

No publisher's product identity is reliable on its own. CPE vendor and product names drift between records (about half of the vendor names in NVD's data are inconsistent in one study, [VulCPE, arXiv 2505.13895](https://arxiv.org/html/2505.13895v1)), so a CPE is evidence for a match and not its key. The PURL specification is the identifier the matcher already uses on the BOM side ([ECMA-427](https://ecma-international.org/wp-content/uploads/ECMA-427_1st_edition_december_2025.pdf)).

## Decision

1. **Store what each publisher states.** An advisory carries `product_specs`: a vendor, a product name, a CPE 2.3 string when the publisher gave one, the version text as written, and a status. The status is `affected` (EUVD), or CSAF's `known_affected` or `last_affected`. Other CSAF statuses (`fixed`, `not_affected`, `under_investigation`) are not stored here.
2. **Keep version text unparsed.** The matcher does not yet read `patch:` values, commit statements or CSAF range strings. Parsing them needs a rule for what each form means, and the rule for `patch:` is not verified.
3. **Convert CPE 2.2 to 2.3 by the binding of NIST IR 7695**: the seven 2.2 components, then four `*`, with percent-encoding decoded and 2.3 special characters escaped. Anything else is not a CPE.
4. **EUVD and CSAF names do not create affected entries.** Neither names a package ecosystem. They become matching evidence only once a mapping from their products to packages exists (the purl-to-CPE step proposed in the matching notes).
5. **Re-read EUVD, not CSAF.** Migration 10 clears EUVD's cursor, so the next sync reads its 14-day bulk window and stores the specifications. CSAF is read oldest first at 200 documents a day, so a reset would take months to reach the current documents. Documents read from now on carry their product trees, and older CSAF advisories keep none until a backfill is designed.
6. **Unresolved IDs are reported.** A CSAF product ID that the tree does not name is counted in a rejection for its document, not dropped silently.

### Measurement against the mirror (2026-12-16)

A copy of the live index, read without changes, holds 21,302 EUVD and 7,098 BSI WID records; 19,951 of the 28,400 have product specifications. For 12,601 CVEs of EUVD or BSI WID, exactly one vendor and product is named. Where NVD also names a single product for the same CVE (1,951 CVEs), the two agree 216 times and disagree 1,735 times. The names differ in form: BSI WID gives display names ("Red Hat" and "Red Hat Enterprise Linux", "Debian" and "Debian Linux"), not the vendor and product labels that NVD's CPEs use. Adding the single-product EUVD and BSI WID names to the package-to-product map would gain 26 packages, change 17 existing pairs, and rest on that disagreement, so matching keeps them out. Their CPE strings (8,970 on BSI WID records, none on EUVD) agree with NVD's CPE for the same CVE in 1,251 of 8,864 cases. They name the hardware and operating systems an advisory affects, so only 51 of them fall on a pair the package-to-product map uses, for 6 packages. Revisit when a mapping from their names to CPE labels is measured (see the consequences).

## Drivers

- A reviewer should see the publisher's own vendor, product and version text, not a joined string.
- Verdicts must not change until a mapping is tested; the matcher's rules stay as they are.
- The record must stay what the publisher said, with the publisher's own spelling.

## Alternatives

1. **Parse EUVD and CSAF version text now into ranges.** Rejected for this change: the `patch:` meaning is unverified, and the ranges would still need a product-to-package mapping before they could decide anything.
2. **Create affected entries from CSAF CPEs.** Rejected: a CPE's vendor and product are not a package, and the NVD path already shows the false positives this gives.
3. **Reset the CSAF cursor.** Rejected: it discards progress through the feed for a backfill that the feed order makes very slow.

## Consequences

- The mirror stores more data per advisory: the EUVD and CSAF bodies grow by the size of their product lists. The feed rules that bound a record's size still apply.
- EUVD advisories gain specifications after one re-read. CSAF advisories gain them only for documents read after this change.
- Matching output is unchanged, so the feed-findings revision stays as it is.
- The EUVD rows read before migration 10 keep their flattened names in `products` until EUVD changes them.

## Security review

The new input is text inside feeds that were already read: EUVD product names and versions, and CSAF product trees from documents whose hash and signature are checked. The strings are stored as data, compared only as text, and not run or rendered as markup. No new host, request or trust boundary is added, so the [threat model](../threat-model/README.md) needs no new flow. CPE conversion accepts only the 2.2 binding; anything else is dropped.

## Confirmation

- `tests/test_matcher_cpe_names.py`: the 2.2 to 2.3 binding, escaping, and rejected forms.
- `tests/test_matcher_product_specs.py`: EUVD's vendor, product and version as written; CSAF resolution through the tree, unresolved IDs, and documents without a tree.
- `tests/test_matcher_mirror.py`: specifications survive a round trip through the store.
- `tests/test_matcher_migrations.py`: migration 10 clears only EUVD's cursor.
- Open: a live check after the EUVD re-read, comparing stored specifications with a sample of the source records.
