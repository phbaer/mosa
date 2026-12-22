-- An upload is identified by the root of its SBOM, not by its source (ADR 0038,
-- decision 4). ``source`` stays as the uploader's label. Rows written before
-- this migration keep their source as their key, which is the old behaviour.
ALTER TABLE sbom_uploads ADD COLUMN root_key TEXT;
UPDATE sbom_uploads SET root_key = source WHERE root_key IS NULL;
CREATE INDEX sbom_uploads_root_key_idx ON sbom_uploads (project, version, root_key, seq);
ALTER TABLE sbom_root_overrides RENAME COLUMN source TO root_key;
