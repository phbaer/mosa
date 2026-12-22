-- Top-level component count of each upload, for listing without parsing.
-- Uploads stored before this migration read 0 until they are replaced.
ALTER TABLE sbom_uploads ADD COLUMN components INTEGER NOT NULL DEFAULT 0;
