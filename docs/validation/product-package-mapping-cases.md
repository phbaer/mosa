# Product-to-package mapping acceptance cases

**Status:** Proposed, 2026-12-17. These examples define observable behaviour for
the [product-to-package mapping specification](../product-package-mapping-spec.md).

Use synthetic advisories, packages, and fixed SBOMs. Keep separate expected
labels for the **mapping decision** and the **vulnerability verdict** so a
correct identity link cannot mask a wrong applicability result.

| Case | Given and action | Expected result |
|---|---|---|
| MAP-01 Confirmed link | A reviewer accepts an evidenced link between a package and an NVD vendor/product. Check a package version in the published range. | The accepted link is used. The result names the map revision and matching range. |
| MAP-02 Same name, different vendor | Two packages have the same final name but different namespaces. Only one has evidence linking it to the publisher. | Only the accepted pair can affect matching. The alternative stays visible for review. |
| MAP-03 Team decisions | One in-scope team says the mapping applies and another says it does not. Repeat with all teams deciding that it does not, and with one team undecided. | The proposed ADR 0032 outcomes are accepted, rejected, and pending respectively. |
| MAP-04 Suggested or rejected | A rule or an offline model suggests an unsupported pair. A reviewer rejects it. | The suggestion remains provisional before review. Rejection remains recorded after the next proposal run. |
| MAP-05 Platform prerequisite | An accepted pair and version match a CPE that also requires an unverified platform. | The mapping remains accepted and the vulnerability verdict stays unknown. |
| MAP-06 Version boundaries | Check the first affected version, a fixed version, and a version the matcher cannot compare. | Results distinguish affected, outside the affected range, and unknown. |
| MAP-07 Import and rollback | Preview a changed map, modify the active map before applying, then replay the earlier revision. | The stale apply is refused. Replaying a recorded map revision reproduces its results. |
| MAP-08 Mirror rebuild | Rebuild the advisory mirror and rerun with the accepted map and the same advisory snapshots. | Reviewed decisions survive the rebuild and reproduce the same results. |
