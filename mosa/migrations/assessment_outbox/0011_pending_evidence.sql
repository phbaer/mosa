-- Delivery metadata belongs to the revision, independently of export coalescing.
ALTER TABLE assessment_revisions ADD COLUMN pending_evidence TEXT;
CREATE INDEX pending_evidence_order ON assessment_revisions(revision_id)
    WHERE pending_evidence IS NOT NULL;
CREATE INDEX pending_evidence_finding ON assessment_revisions(
    project_uuid, component_uuid, vulnerability_uuid, revision_id
) WHERE pending_evidence IS NOT NULL;
