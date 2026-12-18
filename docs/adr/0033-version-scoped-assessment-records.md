# ADR 0033: A version-specific assessment is a team record that names its versions

[Project overview](../../README.md) · [ADR index](README.md) · [Assessment model](../assessment-model.md)

| | |
| :--- | :--- |
| Decision status | Accepted (2026-12-16) by the product owner, with the three points below decided: IDs as coverage, group state per version with the team's overall state the worst of its decisions, and coverage counted per version |
| Implementation status | Implemented 2026-12-16 (see [Implementation notes](#implementation-notes-2026-12-16)); the migration has not been run on a live store |
| Related | [ADR 0010](0010-version-overrides.md) (decisions 1, 2, 5, 9, 10 and 11 are superseded here; decisions 3, 4, 6 and 7 are reworked for the records);  [ADR 0003](0003-dtvp-is-the-record-for-assessments.md) (records of assessments) |

## Context

ADR 0010 models a version with its own assessment as a **scope**: a finding carries `[Version Override: <label>]` and `[Override Reason: <reason>]`, all versions with the same label share one assessment, and a separate set of operations (split, apply, return to base) writes the tags. The reason is repeated on every finding of the scope, so the copies can disagree (rule P11 refuses a fill until a reviewer aligns them). The label and the reason are two identifiers for one thing, and an override is a second assessment mechanism beside the team records.

The text already has a team tag about versions: `[Version Coverage: …]`, a free-text flag a team ticks to say it checked its versions. No rule reads it to decide a version, so it cannot carry the list of versions a dedicated record decides. The list gets its own tag, `[Decides Versions: …]` (revision 2026-12-16, below). A team block is a record with its own state, reviewer and date (ADR 0003), so the record that decides a version can be the record a team already writes.

## Drivers

- A team records one assessment for all versions. A version that needs another one is a second record of the same team, not a second concept.
- The reason belongs to the record that makes the decision, once.
- Approval and pending review are per record, as they already are for team blocks.
- Fewer moving parts: one rule decides a version, and the existing team blocks, history and export carry it.

## Alternatives considered

- **Keep the scope (ADR 0010) and move the reason to a scope record.** Rejected: it keeps two concepts for one decision and a second record type with its own history and approval.
- **Keep the tags and add a reason per scope in the fields table (migration 0009 already stores it).** Rejected for the same reason, and it leaves the text and the fields to disagree.
- **Team-level records without version selection.** Rejected: it cannot express a decision for one version.

## Decision

1. **A team record names the versions it decides.** A team block whose `[Decides Versions: …]` tag lists project version ids decides a version only for those versions. A block without that tag decides every version of the vulnerability (today's behaviour). The tag is structured: a comma-separated list of version ids (project_uuid), each present once. The save refuses a list that does not match the findings it saves. `[Version Coverage: …]` keeps its meaning as the team's free-text flag.
2. **The most specific record decides.** For a version V, the decision of a team is the team's block whose coverage lists V. Where a team has no such block, its block without coverage decides V. Two blocks of one team that both list V are refused on save.
3. **A dedicated record is one team block with coverage.** Its reason is its own body text: the reason is written once, in the record that decides, and is the same for the versions it lists. There are no `[Version Override]` or `[Override Reason]` tags.
4. **Different decisions across versions are not a conflict when they come from records that name the versions.** A version decided by a dedicated record is shown as that record's version set, labelled with the team and the reason. Two teams that decide one version differently are Conflicting in that version, as today.
5. **Approval and pending review belong to the record.** A dedicated record needs its own reviewer approval when it is an analyst's change (the existing approval per block). A version's pending state is the pending state of the record that decides it.
6. **Creating a dedicated assessment.** The card offers "+ dedicated assessment" for a team: choose one or more versions, write the assessment and its reason. The save writes the block with its coverage into every finding of those versions. The team's default block stays as it is; it no longer decides the versions the record lists.
7. **Export.** The VDR states the decision of each version: the record's state and its coverage. The per-finding override properties of ADR 0010 decision 10 are replaced by the record's coverage and reason.
8. **Migration of existing overrides.** A scope of ADR 0010 becomes one dedicated record per team block in its findings: the versions of the scope become its coverage, and its reason becomes the block's body. The marker tags are removed. The migration is a dry run first, lists the findings it changes, and writes one revision per changed finding. Overrides are behind a flag and few are expected; the dry run shows the number.
9. **Removed.** The `[Version Override]` and `[Override Reason]` tags, the scope planners of `mosa/version_override_services.py`, the split and apply_override route, the `MOSA_VERSION_OVERRIDES_ENABLED` flag, and the card's override controls of the uncommitted change. Apply to base, return to base and scoped approval are not needed: a version's decision is the record that lists it.

## Decided (2026-12-16)

- **Version IDs.** Coverage lists project version ids; the card shows the names. Mosa stores the ids and maps them to the backend's project identity where the export needs it. Text written with names still matches its version.
- **Group state.** A dedicated record changes only its version's state. A team's overall assessment is the worst of all its decisions across versions, and the vulnerability's technical state is the worst of its versions' decisions (decided 2026-12-16).
- **Team coverage.** A version counts as covered by a team when a block decides it (listed or default).
- **Storage.** Team assessments are stored atomically in mosa's database; the Dependency-Track export is the only non-atomic, blocked write.

## Open points (superseded by the decisions above)

- **Version names as coverage.** Names are the product's version names. A version renamed in Dependency-Track must be re-listed; the alternative is the project version id. The id is safer and the card shows the name.
- **Group state.** The vulnerability's technical state is computed as now (the General decision of the first finding that has one). Whether a dedicated record changes the group's state or only its version's is open. The proposal: only its version.
- **Team coverage.** A team with only dedicated records for some versions is incomplete for the others unless the base block exists. The proposal: a team counts as covering a version when it has a block that decides it (default or listed).

## Consequences

- ADR 0010 decisions 1, 2, 5, 9, 10 and 11 and its override operations are superseded; decisions 3, 4, 6 and 7 are reworked for the records. ADR 0010 stays for the parts it still holds until this ADR is accepted.
- The lifecycle and the team-coverage rules of the assessment model change: a version is decided by the most specific record. The decision table fixtures and the frontend parity fixtures are updated with it.
- The rule P11 and the reason-mismatch state disappear: a reason exists once.
- The uncommitted card controls and the committed split and apply operations are replaced; the commit 3312d34b is kept as history.

## Confirmation

- A fixture per rule in `tests/test_lifecycle_decision_table.py` and `frontend/src/lib/__tests__/lifecycleCases.spec.ts`: default record, listed record, two teams with different records for one version, a duplicate listed record refused.
- A migration dry run on a copy of the live store lists the changed findings and matches the scopes of ADR 0010.
- The VDR export of a version with a dedicated record names its state, coverage and reason.
- A reviewer approves a dedicated record; its version shows pending until then.

## Revision 2026-12-16: a separate tag for the decided versions

The product owner approved the separate field. `[Version Coverage: …]` was already a free-text team flag, so reusing it for the version list would have refused ordinary saves (the flag's value `yes` is not a version). The version list is the `Decides Versions` tag, stored in the `decides_versions` field of a team block and in the `decides_versions` column of `assessment_team_fields` (migration 12). The legacy flag keeps its name and meaning; comparison still ignores it. Comparison keeps `Decides Versions`, since it defines which findings a record decides.


## Implementation notes (2026-12-16)

Where the implementation is narrower than, or differs from, the text above:

- **Bulk repairs.** Synchronize and Repair Assessments merge blocks by team, so
  they skip a vulnerability with a dedicated record and count it.
- **Migration.** It is the bulk workflow *Migrate version overrides*. The reason
  is put at the start of each block's text rather than replacing it, so no
  rationale is lost. Only findings that carry the tags change; a gap of the old
  scope stays a gap instead of receiving the record. A version with two labels
  is skipped.
- **Export.** Versions are exported as project version ids; names are not
  mapped. `status` follows the finding's pending marker.
- **Storage.** The columns of migration 0009 remain in the fields tables and are
  no longer written. The `import-review` adoption step is removed.
