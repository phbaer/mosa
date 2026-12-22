# ADR 0032: Product-to-package mappings are proposed by rules and LLMs, and accepted by a person

[Project overview](../../README.md) · [ADR index](README.md) · [How components are matched](../vulnerability-matching.md) · [Proposed specification and acceptance cases](../product-package-mapping-spec.md)

| | |
| :--- | :--- |
| Decision status | Proposed (2026-12-16); acceptance is not recorded yet |
| Implementation status | Not implemented. The measurements below were made on a copy of the live index on 2026-12-16 |
| Related | [ADR 0030](0030-package-product-map.md) (the map derived from the mirror, which this extends); [ADR 0029](0029-publisher-product-specifications.md) (EUVD and BSI WID names are not mapped); [ADR 0009](0009-native-vulnerability-matcher.md) (the investigation's rule that an LLM only proposes mappings that a person accepts or rejects) |

## Context

A component is a package URL (ecosystem, namespace, name). NVD names a product by CPE vendor and product (for example `fasterxml:jackson-databind`). The matcher needs the link between the two, and [ADR 0030](0030-package-product-map.md) derives it from co-occurrence: a package's CVEs that NVD labels with exactly one product.

That map covers 1,294 vendor-and-product pairs (support of at least 3) and needs CVEs of the package to be in the mirror. It cannot say anything about a package with no OSV or GHSA record, and its pairs are fixed by counting, not reviewed.

A CPE is a weak key for a package. Its version, update, edition, target software and target hardware fields describe the affected product in more detail. The package-to-product link needs only the vendor and product. The rest is for the verdict, which ADR 0030 already uses (the CPE range).

No single source states the link. The CVE id is the only shared key between NVD, OSV and the publisher feeds (EUVD, BSI WID). EUVD and BSI WID name products in their own words (display names), and their CPE strings name hardware and operating systems, not libraries (ADR 0029).

## Measurements (2026-12-16, copy of the live index)

- **Normalisation.** Lowercase; remove every character that is not a letter or a digit; for Go, drop a trailing `/vN` major-version suffix; for Maven, compare the artifact only; for npm, Go, Packagist and NuGet, the last path segment. The package key is the normalised name. The product key is the normalised CPE product. A candidate is a package whose key equals the product key and whose normalised full name contains the normalised vendor. Without the Go suffix rule the candidates disagreed with the existing map 180 times; with it, 35 times.
- **Coverage.** The rule gives one candidate for 491 of the 1,294 existing map pairs. The remaining pairs have a vendor that does not appear in the package name (for example `mudler:localai` for `github.com/go-skynet/localai`), or a package name that does not match the product.
- **Agreement.** Of the 491 pairs with a candidate, 456 agree with the existing map (93%). The existing map is itself a co-occurrence estimate, so this is agreement, not accuracy.
- **Ambiguity.** 84 product keys matched more than one package of the same name in an earlier run (for example Maven `camel-core` and `camel-amqp` for `apache:camel`). A candidate with more than one package is not accepted automatically.
- **EUVD and BSI WID.** Their CPE strings and display names do not agree with NVD's labels (ADR 0029). They are not used as a source of candidates.
- **GitHub references.** NVD records in the mirror carry few repository references (16 of 20,000 sampled), so this signal is not usable until the stored references are checked against the raw feed.

## Drivers

- The map must cover packages that OSV and GHSA do not name, but the risk of a wrong pair is a false finding or a missed one (see [How components are matched](../vulnerability-matching.md), section 8).
- A mapping that changes a verdict must be reviewable and reversible. A reviewer should see the candidate's evidence and decide.
- Public advisory data is the only input; no information about a deployment leaves mosa ([ADR 0009](0009-native-vulnerability-matcher.md), disclosure rule).

## Decision

1. **Key on vendor and product only.** The mapping key is (ecosystem, normalised package name) to (vendor, product). Version, update, edition, target software and target hardware stay in the CPE criteria that the verdict uses.
2. **Candidates are stored, not applied.** A candidate row holds the package, the vendor and product, the sources that proposed it (`cooccurrence`, `name`, `llm`), the evidence each source gave, and a status: `proposed`, `accepted`, `rejected`. Only `accepted` rows affect matching; `rejected` rows are not proposed again for the same pair.
3. **Rules propose, people decide.** The rules of the measurement generate candidates. A candidate with more than one package, or one that conflicts with an accepted row, is listed for review and is never accepted automatically.
4. **LLM proposals are offline and labelled.** An LLM may propose a candidate for a pair that no rule covers, from the CVE text and the package's own metadata. Its output enters as `proposed` with `llm` as its source, and it is accepted only by a reviewer. No LLM is in the matching path. Fine-tuning a model is not proposed: accepted rows are a lookup table, which can be audited and reverted, and a model would not be.
5. **Accepted rows are the evaluation set.** A reviewer's decisions are the labels for measuring the rules: precision of each rule on the accepted and rejected rows, not on the co-occurrence map.
6. **Matching uses accepted rows first.** ADR 0030's co-occurrence map is kept until the accepted rows have been measured against it; then one of them is chosen in a follow-up decision.
7. **The mapping is a file that can be exported and imported.** Accepted and rejected rows are kept in a CSV (`ecosystem,name,vendor,product,decision,note`) that mosa exports and imports; the database holds the same rows. An import is checked before it applies: a malformed row is refused, and a row that would change a verdict is listed with its effect first.
8. **Decisions are per team, then global.** A candidate is proposed once, for the whole instance. Each team whose components use the package records its own decision for it: `applies` (its product uses the package and the mapping holds) or `does_not_apply`. A team with no component of the package has nothing to decide and is not asked. The global decision follows the team decisions:
   - **accepted** when at least one team says `applies`, since any affected team makes the product affected;
   - **rejected** when every team that was asked says `does_not_apply`;
   - **pending** otherwise, while a team that was asked has not decided and none has said `applies`.
   A team's `does_not_apply` does not block a global acceptance by another team; it only removes that team from the requirement for this case.
9. **A proposed mapping marks its findings.** A finding that a proposed mapping would create is shown with the mapping's name and status, and it is not counted as an affected finding until the mapping is accepted. The user sees both and decides.

## Alternatives considered

- **Accept fuzzy candidates automatically.** Rejected: 7% of the comparable pairs disagree, and the ambiguous cases would be wrong without a person.
- **An LLM that writes the mapping.** Rejected: no audit trail, and its output is not reproducible. It stays a proposer (decision 4).
- **Fine-tune a model on accepted pairs.** Rejected for now: the accepted rows already give a lookup table, and the data is too small to train a model that would be better and auditable.
- **Use the NIST CPE dictionary as the vocabulary.** Not measured. It could give titles for vendor and product names; it does not name packages.

## Consequences

- A new table of candidates and their decisions, with a migration in the advisory index (or in the mosa database, because decisions are the team's record and must survive a rebuild of the mirror). The location is a follow-up decision.
- A review screen for candidates, with the per-team decisions and the global decision. It is not built.
- The CSV is a second copy of the decisions: the database is the working store, and the file is the reviewable form. An import replaces the rows it names and nothing else, and the export is written after each decision so the two cannot drift for long.
- Decision 6 leaves the choice between the co-occurrence map and accepted rows open until both are measured.

## Confirmation

- Precision of accepted candidates on a sample of 100 candidates reviewed by a person, drawn at random from the proposed rows, is at least 95%. The sample and the reviewer's decisions are kept with the ADR.
- No candidate affects a verdict before it is accepted (a test with a proposed row and a verdict).
- The co-occurrence map and the accepted rows agree on the packages that both cover, or the differences are listed with a reason.
