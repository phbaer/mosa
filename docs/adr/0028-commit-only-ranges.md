# ADR 0028: A commit-only range is decided by the same vulnerability's other records, then by NVD's CPE criteria

[Project overview](../../README.md) · [ADR index](README.md)

| | |
| :--- | :--- |
| Decision status | Accepted (2026-12-15, product owner direction: "1-3 now") |
| Implementation status | Implemented on the feat/project-sbom-modes branch, tested in isolated unit tests (`tests/test_matcher_git_fallback.py`). Not checked against a live mirror or a deployment. |
| Related | [Vulnerability matching, section 3.4](../vulnerability-matching.md#34-commit-only-ranges-and-nvd-cpe-criteria), [ADR 0009](0009-native-vulnerability-matcher.md) (the matcher, and that UNKNOWN is never reported as not affected) |

## Context

Some advisories give their affected range as Git commits only (OSV `GIT` ranges). A version cannot be compared with a commit, so the matcher reported such a record as unknown with `git_range_only` and nothing else. Resolving commits to versions needs repository history: a clone, or remote queries per commit. Repositories are named by untrusted feed data, and the egress rules allow only the feed hosts.

## Drivers

- A reviewer should see which repository and commits the unknown verdict rests on.
- A verdict should come from data the mirror already holds, without outbound requests.
- UNKNOWN must never become NOT AFFECTED ([ADR 0009](0009-native-vulnerability-matcher.md)).

## Alternatives

1. Clone or query the named repositories to map commits to release tags. Rejected: expensive per lookup, an outbound connection to a host the feed names, and the egress policy would need new hosts.
2. Use another record of the same vulnerability (shared id or alias) for the same component. Chosen, for affected verdicts only.
3. Use NVD's vulnerable CPE criteria. Chosen, for affected verdicts only, because criteria are incomplete and do not name every package.
4. Leave the commit-only verdict unknown, with the repository and commits as evidence only. Chosen as the fallback, and kept as the first step (display).

## Decision

1. A `GIT` range keeps its repository (OSV `repo`). Its unknown verdict names the repository and the commits as evidence.
2. A commit-only unknown verdict is dropped when another record of the same vulnerability gives an affected verdict for the same component.
3. Otherwise an NVD record of the same vulnerability with a CPE criteria for the component's package gives an affected verdict (reason `nvd_cpe`), when the criteria cover the version. A CPE never gives not affected.
4. The mirror's revision steps once with this change (migration `advisory_index/0008`), so every stored match made with the earlier logic is read again.
5. **Superseded by [ADR 0031](0031-commit-ranges-stay-ranges.md).** A commit range of an affected entry that also has version ranges is not read: the version ranges decide. The product owner reversed this on 2026-12-15 after the research on matching errors. The mirror's revision steps again (migration `advisory_index/0012`).

The risk of decision 5, which ADR 0031 removes: an entry whose version ranges are incomplete was reported not affected where its commit range may cover the version.

## Consequences

- Reviewers see more affected verdicts for commit-only advisories, and each NVD-based one says so in its reason and evidence. A CPE match can be wrong where a vendor's product has the same name as another vendor's; the vendor is not compared.
- Some commit-only advisories stay unknown, as before.
- The feed comparison of a Dependency-Track version still reads only the records of the package, so it does not show these decisions (see section 3.4 of the matching reference).

## Confirmation criteria

- Unit tests cover: the repository evidence; a readable record deciding the component; a not-affected readable record leaving it unknown; a CPE covering or not covering the version; a CPE of another product; an exact CPE version; an exclusive CPE start (`tests/test_matcher_git_fallback.py`).
- On a real mirror, the count of `git_range_only` unknown verdicts falls after the change, and each affected verdict with `nvd_cpe` is checked by hand for one component before the change is called done. Not yet done.
