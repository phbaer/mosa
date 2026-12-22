# ADR 0031: A commit range stays a range beside version ranges

[Project overview](../../README.md) · [ADR index](README.md)

| | |
| :--- | :--- |
| Decision status | Accepted (2026-12-15, product owner: "Option A is not a good idea as I read"; the research on matching errors was the basis) |
| Implementation status | Implemented on the feat/project-sbom-modes branch (`mosa/matcher/evaluate.py`, migration `advisory_index/0012`). Tested in `tests/test_matcher_evaluate.py` and `tests/test_matcher_git_fallback.py`. Not checked against a live mirror. |
| Supersedes | Decision 5 of [ADR 0028](0028-commit-only-ranges.md) |
| Related | [ADR 0009](0009-native-vulnerability-matcher.md) (UNKNOWN is never reported as not affected); [matching, section 3.3](../vulnerability-matching.md#33-ranges) |

## Context

An OSV entry can name its affected versions both as version ranges and as commit ranges for the same fixes. ADR 0028 decision 5 made the version ranges decide, so a version outside them was not affected, and the commit range was not read. That was adopted to avoid unknown verdicts. Measured on the mirror of 2026-12-15, the rule turned an unknown into a not-affected verdict for most mixed entries: for a version far above every range, 1507 of 1588 PyPI and npm entries of the 1579 mixed advisories would be unknown without the rule.

The research points the other way. The 2025 benchmark of affected-version tools ([arXiv 2509.03876](https://arxiv.org/html/2509.03876v2)) finds that all tools miss affected versions for at least 30% of vulnerabilities, and the paper names missing affected versions as the security risk, while over-reporting adds maintenance. The OSV schema says a version is affected if it lies in any range, and that a missed range is a false negative, not a clean result ([OSV schema](https://ossf.github.io/osv-schema/)). Version ranges that do not cover a version do not show that a commit range misses it: version lists are incomplete for back-ported fixes.

## Decision

1. A commit range is read like any other range. A version that no version range covers and that the commit range may cover gives an **unknown** verdict (`git_range_only`), with the repository and commits as evidence.
2. An entry with version ranges that cover the version is affected, as before (`in_range`).
3. The mirror's revision steps once (migration `advisory_index/0012`), so stored verdicts made under ADR 0028 decision 5 are read again.

## Drivers

- A missed affected version is the costly error; an unknown can be reviewed.
- UNKNOWN is never reported as not affected (ADR 0009).

## Alternatives

1. **Keep decision 5.** Rejected: it removes unknowns by treating a version as clean where the mirror cannot show that it is.
2. **Resolve commit ranges to versions through repository tags.** Not done here: it needs a clone or remote queries to the repository a feed names, which the egress rules do not allow today. It stays open (see the matching document).

## Consequences

- The mirror's unknown verdicts increase: about 1,500 mixed entries of PyPI and npm for versions outside every range. They appear in the unknown list with their commit evidence, not as findings.
- Affected findings do not change: a version inside a version range is still affected.

## Confirmation

- `tests/test_matcher_evaluate.py`: a commit range beside a non-matching version range stays unknown.
- `tests/test_matcher_git_fallback.py`: mixed entries are unknown outside the version ranges and affected inside them.
