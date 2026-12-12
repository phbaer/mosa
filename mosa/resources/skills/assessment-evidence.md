# Record evidence and prepare a team assessment

1. Read the finding with `get_vulnerability` and check `list_code_evidence` for existing work. Record the affected versions, finding identifiers and responsible team.
2. When recording new evidence, use `add_code_evidence` with the applicable finding identifiers or components. Put the decision rationale in `assessment_summary` and the supporting references, observations and limitations in the report. Reuse the same idempotency key when retrying the same evidence submission.
3. To prepare a team decision, call `preview_assessment`. Check the proposed change for every finding. Omitting `code_evidence_ids` preserves the current selection. An empty list clears it.
4. When authorized to save, pass the reviewed arguments and returned `expected_revisions` to `save_assessment`. If a revision conflicts, read the findings and preview again. A saved team draft awaits human review.
