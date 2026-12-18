---
type: Guide
title: Code evidence
description: Submit, review, and manage supporting code evidence in mosa.
---

# Code evidence

### Agent Code Evidence

[ADR 0018](adr/0018-standalone-assessments-and-supporting-evidence.md) defines standalone assessment prose, internal evidence associations, and downloadable attachments.

AI agents connected through MCP add code evidence with `add_code_evidence`
and read it with `list_code_evidence`; see
[AI and API access](ai-access.md#code-evidence) for the tool rules and limits,
and [ADR 0006](adr/0006-agent-code-evidence-is-applied-by-a-person.md) for
the decision. Evidence is never an assessment: a person uses it in an
assessment draft and saves that draft as usual.

The Code Evidence tab scopes agent entries by the visible finding UUIDs,
including the selected release and team. Vulnerability-wide entries remain visible across those
scopes; targeted entries appear only when a visible finding is among their
recorded targets.

Existing evidence uses the configured SQLite database
(`MOSA_CODE_ANALYSIS_RESULTS_PATH`), migrations
`code_analysis_results/0004_code_evidence.sql` and
`code_analysis_results/0005_evidence_supporting_material.sql`, in three tables:

| Table | Content |
| :--- | :--- |
| `code_evidence` | One row per entry: project, vulnerability ID, scope, targets (component, version, purl, project version, finding UUID), title, Markdown body, optional standalone assessment summary, attachment versions including base64 bytes, references, suggestion, author, token ID, agent label, authority, idempotency key, creation time, and the withdrawal (time, user, reason) |
| `code_evidence_vuln_ids` | The vulnerability ID and every alias of an entry, lowercased, for lookups by either |
| `code_evidence_applications` | Which team/global block and saved finding used or deselected which entry at each assessment revision, with status (`applied`, `queued`, `failed`), user, and time |

`mosa/code_evidence_services.py` owns the store and the validation that MCP
and REST share. Withdrawing is the only
way to retire an entry, and it keeps the row.

Browser APIs (session only for the write):

- `GET /api/projects/{project}/vulnerabilities/{vuln_id}/code-evidence`
  with `vuln_alias`, `component_name` (repeatable), and `include_withdrawn`;
  returns `{items, withdrawn_count}`, each item with its `applications`.
  Access tokens may call it, like every `GET`.
- `POST /api/code-evidence/{evidence_id}/withdraw` with `{reason}`: a
  reviewer, or the user whose token wrote the entry. Others get 403, an
  unknown ID 404, an entry already withdrawn 409. Access tokens are refused.
- `POST /api/assessment` accepts explicit `code_evidence_by_team` selections;
  legacy `code_evidence_ids` applies to the request team or General. New
  selections must exist, not be withdrawn, and match the saved project and
  finding scope. Validation runs before the assessment write. After saving,
  team/finding/revision applications and deselections are recorded separately;
  tracking failures are logged without undoing a committed assessment. Editing
  prose keeps selections. A rejected selection is removed from the draft with
  an explanation; the remaining draft is kept for retry.
