"""Read-only triage of revision-bound evidence in a verified instance dump."""

from bisect import bisect_right
from collections import defaultdict

from ..assessment_review import RESUBMIT_CHANGES_ORIGIN
from ..finding_keys import instance_finding_key, stored_finding_key
from .container import DumpReader
from .errors import DumpError
from .schemas import FEATURE_PENDING_EVIDENCE
from .verify import read_all

# Imports, cleanup and review feedback can create revisions without a selection.
_SAVE_ORIGINS = {"individual-assessment", "mcp-assessment", "assessment-approval", RESUBMIT_CHANGES_ORIGIN}


def audit_evidence(path: str) -> dict:
    links = {}
    unversioned = 0

    def observe(entity, record):
        nonlocal unversioned
        if entity == "code_evidence_application" and not _index_link(links, record):
            unversioned += 1

    with DumpReader(path, allow_unknown=False) as reader:
        result = read_all(reader, allow_unknown=False, observe=observe)
        if result.errors:
            error = result.errors[0]
            raise DumpError(error.code, error.message)

        issues = list(_issues(links, reader.iter_records("revision")))

    return {
        "dump_created_at": result.manifest["created_at"],
        "revisions": result.records["revision"],
        "revision_links": len(links),
        "unversioned_links": unversioned,
        "verification_warnings": [warning.code for warning in result.warnings],
        "completeness": "unverified",
        "issues": issues,
    }


def _index_link(links, record):
    revision = record.get("assessment_revision", -1)
    if revision < 0:
        return False
    key = (stored_finding_key(record["finding_uuid"]), record.get("team", ""),
           record["evidence_id"], revision)
    links[key] = record.get("selected", 1)
    return True


def snapshot_summary(source, manifest):
    """Bound the saved admin report and leave large investigations to the CLI."""
    links = {}
    unversioned = 0
    for record in source.iter_entity("code_evidence_application"):
        if not _index_link(links, record):
            unversioned += 1
    counts = {"pending": 0, "possible_gap": 0, "unmatched_revision": 0}
    sample = []
    if links or FEATURE_PENDING_EVIDENCE in manifest["required_features"]:
        for issue in _issues(links, source.iter_entity("revision")):
            counts[issue["reason"]] += 1
            if len(sample) < 20:
                sample.append(issue)
    return {"counts": counts, "issues": sample, "unversioned_links": unversioned,
            "revision_links": len(links), "completeness": "unverified"}


def _issues(links, rows):
    # Only index history for findings with links. Never retain review text.
    findings = {key[0] for key in links}
    revisions = defaultdict(set)
    saves = defaultdict(list)
    pending = set()
    for row in rows:
        finding = instance_finding_key(row["key"])
        number = row["revision"]
        if intent := row.get("pending_evidence"):
            yield {"reason": "pending", "finding_uuid": intent["finding_uuid"],
                   "revision": number, "revision_id": row["revision_id"]}
            pending.add((finding, number))
        if finding in findings:
            revisions[finding].add(number)
            if row["origin"] in _SAVE_ORIGINS:
                saves[finding].append(number)

    for numbers in saves.values():
        numbers.sort()
    # Walk backwards to include removals made by older or custom workflows.
    following = {}
    for (finding, team, evidence, revision), selected in sorted(links.items(), reverse=True):
        key = (finding, team, evidence)
        next_link = following.get(key)
        following[key] = revision
        context = {"finding_uuid": finding, "team": team, "evidence_id": evidence}
        if revision not in revisions.get(finding, ()):
            # An opaque source UUID may have no mapping to the composite key.
            yield dict(context, reason="unmatched_revision", revision=revision)
            continue
        if not selected or (finding, revision) in pending:
            continue
        # Only flag the start of a possible gap. A save for another team may
        # legitimately omit the link. An explicit deselection ends the chain.
        numbers = saves[finding]
        index = bisect_right(numbers, revision)
        if index < len(numbers):
            next_save = numbers[index]
            if (finding, next_save) not in pending and (next_link is None or next_link > next_save):
                yield dict(context, reason="possible_gap", revision=next_save,
                           last_selected_revision=revision)
