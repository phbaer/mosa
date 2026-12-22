-- Edits to the roots mosa created for a source without a single root (ADR 0038).
-- The uploaded document is never changed; the edit is applied on assembly.
-- children is a JSON array of component keys of the same version.
CREATE TABLE sbom_root_overrides (
    project TEXT NOT NULL,
    version TEXT NOT NULL,
    source TEXT NOT NULL,
    root_name TEXT NOT NULL,
    root_version TEXT NOT NULL,
    children TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    PRIMARY KEY (project, version, source)
);
