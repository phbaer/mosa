-- Rebuildable from source inventories and the advisory mirror.
CREATE TABLE project_matches (
    project_uuid TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    revision TEXT NOT NULL,
    result_json TEXT NOT NULL
);
CREATE TABLE matched_identities (
    project_uuid TEXT NOT NULL,
    component_uuid TEXT NOT NULL,
    vulnerability_uuid TEXT NOT NULL,
    PRIMARY KEY (project_uuid, vulnerability_uuid, component_uuid)
) WITHOUT ROWID;
