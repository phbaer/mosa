-- An inventory token changes in the same transaction as the source document.
-- Existing and restored BOMs participate without requiring a new source read.
CREATE TABLE inventory_revisions (
    project_uuid TEXT PRIMARY KEY,
    token TEXT NOT NULL
);
INSERT INTO inventory_revisions SELECT project_uuid, hex(randomblob(16)) FROM source_boms;
CREATE TRIGGER inventory_insert AFTER INSERT ON source_boms BEGIN
    INSERT OR REPLACE INTO inventory_revisions VALUES (NEW.project_uuid, hex(randomblob(16)));
END;
CREATE TRIGGER inventory_update AFTER UPDATE OF payload_json ON source_boms
WHEN OLD.payload_json IS NOT NEW.payload_json BEGIN
    UPDATE inventory_revisions SET token = hex(randomblob(16)) WHERE project_uuid = NEW.project_uuid;
END;
CREATE TRIGGER inventory_delete AFTER DELETE ON source_boms BEGIN
    DELETE FROM inventory_revisions WHERE project_uuid = OLD.project_uuid;
END;

-- Retain a generation after deletion to reject in-flight scans even on UUID reuse.
CREATE TABLE match_generations (
    project_uuid TEXT PRIMARY KEY,
    generation INTEGER NOT NULL
);
-- Old materializations have no dependency information. Rebuild during sync,
-- preserving the historical assessment routing evidence in matched_identities.
DELETE FROM project_matches;
ALTER TABLE project_matches RENAME COLUMN result_json TO report_json;
ALTER TABLE project_matches ADD COLUMN scan_counter INTEGER NOT NULL DEFAULT 0;
CREATE TABLE matched_findings (
    project_uuid TEXT NOT NULL,
    position INTEGER NOT NULL,
    component_uuid TEXT NOT NULL,
    vulnerability_uuid TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (project_uuid, position)
) WITHOUT ROWID;
CREATE INDEX matched_findings_key ON matched_findings(project_uuid, component_uuid, vulnerability_uuid);
CREATE TABLE match_inputs (
    project_uuid TEXT NOT NULL,
    kind TEXT NOT NULL,
    first_key TEXT NOT NULL,
    second_key TEXT NOT NULL,
    PRIMARY KEY (project_uuid, kind, first_key, second_key)
) WITHOUT ROWID;
