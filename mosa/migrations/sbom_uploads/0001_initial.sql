CREATE TABLE direct_projects (
    name TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL
);

CREATE TABLE sbom_uploads (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id TEXT NOT NULL UNIQUE,
    project TEXT NOT NULL REFERENCES direct_projects (name),
    version TEXT NOT NULL,
    source TEXT NOT NULL,
    digest TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    uploaded_at TEXT NOT NULL,
    uploader TEXT NOT NULL,
    token_id TEXT NOT NULL,
    document BLOB NOT NULL
);

CREATE INDEX sbom_uploads_version_idx
ON sbom_uploads (project, version, source, seq);
