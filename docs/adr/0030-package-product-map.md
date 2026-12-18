# ADR 0030: NVD records reach a package through a map derived from the mirror, which the CPE vendor must match

[Project overview](../../README.md) · [ADR index](README.md)

| | |
| :--- | :--- |
| Decision status | Proposed (2026-12-15). The product owner asked for the matching work; acceptance is not recorded. |
| Implementation status | Implemented on the feat/project-sbom-modes branch: migration 11, `mosa/matcher/product_map.py`, `MirrorStore.rebuild_product_map` / `mapped_products` / `nvd_records_for`, vendor-aware `cpe_verdict`, `_nvd_findings` in `findings.py`. Live: the running backend applied migration 11 to the live index on reload, so the map is already in use for direct projects. Not yet checked against a deployment's findings. |
| Related | [ADR 0009](0009-native-vulnerability-matcher.md) (the matcher; decisions 8 and 11), [ADR 0028](0028-commit-only-ranges.md) (CPE criteria only give affected verdicts), [ADR 0029](0029-publisher-product-specifications.md) (publisher product specifications), [matching, section 3.5](../vulnerability-matching.md#35-nvd-records-through-the-package-to-product-map) |

## Context

OSV and GHSA name a package by ecosystem and name. NVD names a product by CPE vendor and product, and NVD records have no package data. Before this change the matcher used NVD only for commit-only unknowns, and it compared only the CPE product name with the package name. Two consequences:

- A CVE that only NVD lists for a package never reached the component. NVD records were matched only for commit-only unknowns, so on the stored BOMs of 2026-12-15 no NVD-only CVE produced a finding.
- The name-only comparison is not evidence. Several vendors use one product name: in NVD's data 4,925 of 102,941 products (4.8%) appear under more than one vendor, for example `server`, `gallery` and `cms`, so a package named `gallery` could match another vendor's product.

No deterministic mapping from a package URL to a CPE exists. [VulCPE (arXiv 2505.13895)](https://arxiv.org/html/2505.13895v1) reports vendor-name inconsistencies in about half of NVD's vendor names. A heuristic from the package name is unreliable (the example in the field is `chartjs` for a chart.js package, which is unverifiable without a curated list). Community bridges exist (purl2cpe, SCANOSS) but their accuracy is not published, and they need an outbound or licence review before use. The [PURL specification (ECMA-427)](https://ecma-international.org/wp-content/uploads/ECMA-427_1st_edition_december_2025.pdf) gives the package identity, but not the CPE vendor.

## Decision

1. **The mapping is derived from the mirror.** A CVE that an OSV or GHSA record lists for a package, and that NVD lists with exactly one vendor and product (after excluding wildcards and escaped criteria), is one observation of that pair for the package. CVEs that NVD lists with two products are not counted: one record naming several products says nothing about which one the package is.
2. **Thresholds.** A pair is used for a package when it has at least `MIN_SUPPORT = 3` supporting CVEs and at least `MIN_SHARE = 0.8` of the package's observed CVEs.
3. **Vendor and product are compared.** A CPE criteria gives an affected verdict only when its vendor and product are the mapped pair. The product name alone never does. Without a mapping, a CPE gives no verdict.
4. **NVD records of a mapped pair are candidates** for the component, for CVEs that no OSV or GHSA record of the package already answers (whatever its verdict). The verdict is `nvd_cpe` with the criteria and the pair's support as evidence.
5. **The map is kept current.** `cpe_products` is written with each NVD record. `package_product_map` is derived again after each sync pass. Migration 11 fills both from the stored bodies, with the same SQL as the runtime (`product_map.py`).
6. **NVD still never gives not affected.** A criteria that does not cover the version gives no verdict, as before (ADR 0028).

## Measurement

On the mirror of 2026-12-15 (761,716 advisories):

- 26,994 CVEs appear in both OSV or GHSA and NVD with one product in NVD; they cover 8,338 packages.
- **Hold-out test.** The mapping was derived from the CVEs whose id hashes to 0 and scored against the single NVD product of the CVEs that hash to 1. With at least 3 training CVEs and a share of 0.8, 8,802 test CVEs received a prediction, 8,580 of them agreed (97.5%), and the other 6,478 received none. With a share of 0.5 the agreement is 96.1% on 9,242 predictions, so the higher share buys about 1.4 points at the cost of about 460 predictions.
- Migration 11 on a copy of the live index: 804,130 `cpe_products` rows; 8,880 map pairs; 8,303 packages with a pair; **1,557 packages mapped at the thresholds**. The rebuild takes about one second.
- **Live BOMs.** The 10 stored BOMs (43 components) now receive 29 NVD-mapped affected findings on `jackson-databind` and `log4j-core`, from three advisories: CVE-2023-35116 (jackson-databind below 2.16.0), CVE-2026-34481 and CVE-2026-49844 (log4j 2.13.1 or 2.14.0 below 2.25.4/2.25.5). The Log4j ranges were read against the CPE ranges in the mirror and cover the 2.x line, so these are true findings the mirror did not show before.

The agreement measures consistency with NVD's own labels. It is not an independent check of product identity.

## Drivers

- A finding should come from evidence the mirror holds, without outbound requests.
- The mapping must be checkable: each pair carries its support and total in the evidence.
- A vendor-less product name must not produce a finding.
- Existing verdict rules stay: unknown is never not affected, and CPE gives no not-affected verdicts.

## Alternatives

1. **Keep the name-only comparison.** Rejected: it lets another vendor's product of the same name become a finding (the `gallery` and `cms` cases).
2. **Take the vendor from the package namespace** (for example `fasterxml` from `com.fasterxml.jackson.core`). Rejected: namespaces and CPE vendors differ (`apache:log4j` for `org.apache.logging.log4j`, `jenkins:jenkins` for `org.jenkins-ci.main`), and no rule covers them.
3. **Use an external mapping** (purl2cpe, SCANOSS). Not chosen now: the accuracy is not published, the licence and the outbound fetch need review, and the mirror's own data gives a measured precision. It stays an option for pairs the map cannot derive.
4. **Let an LLM propose pairs.** Not chosen: ADR 0009 decision 11 allows LLM use only for proposals that a person approves. A later reviewed table could take approved pairs.
5. **Count multi-product CVEs for every product they name.** Rejected: the hold-out shows the pairs of such records are the usual false mapping (for example `microsoft.chakracore` mapped to `microsoft:edge`).

## Consequences

- Direct projects can receive findings for CVEs that only NVD describes for their packages. These are new findings for existing projects. They carry `nvd` as their source and `nvd_cpe` as their reason, and they appear in the findings list the same way as the git-only CPE findings did before.
- Some packages get no verdict from NVD. The map needs three CVEs with one NVD product, so packages with few CVEs stay as they were.
- A product family that NVD labels under one name (Log4j 1.x and 2.x) can give a verdict for the version range of the other line. The CPE ranges decide the version, so the verdict follows NVD's ranges, and a wrong range gives a wrong verdict.
- The map is derived from NVD's labels. A change in NVD's labelling changes the map after the next sync pass.
- The index grows by about 804,000 rows (one per NVD vendor and product pair).

## Security review

The map and the index are derived from feed data already in the mirror. The new lookups use bound parameters and batches of the existing size. No new host or outbound request is added, so the [threat model](../threat-model/README.md) needs no new flow. The rebuild runs in the sync thread and replaces the map in one transaction; a failed rebuild keeps the previous map, which is logged.

## Confirmation

- `tests/test_matcher_product_map.py`: thresholds, the single-product and share rules, withdrawn and escaped records, the lookups, rewrites, the rebuild, and that the migration carries the runtime SQL.
- `tests/test_matcher_git_fallback.py`: vendor mismatch, no mapping, an NVD-only CVE through the map, OSV precedence.
- Live copy check of 2026-12-15 (above): the migration and rebuild give 1,557 mapped packages; the BOM findings were read against their CPE ranges.
- Open: a comparison of the new findings with Dependency-Track's findings for the same projects, and a review of the first findings in a deployment before the map is relied on for assessments.
