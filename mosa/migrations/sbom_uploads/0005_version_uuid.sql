-- Derived from project and version by the upload store on first lookup.
ALTER TABLE sbom_uploads ADD COLUMN version_uuid TEXT;
CREATE INDEX sbom_uploads_uuid_idx ON sbom_uploads (version_uuid, root_key, uploaded_at);
