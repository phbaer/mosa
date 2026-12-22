-- The package index the matcher queries: one row per (advisory, ecosystem,
-- package name). Rows are written with each advisory. OSV rows stored before
-- this migration have none, so they are dropped and their cursors reset: the
-- next OSV sync reads every ecosystem in full and indexes it.
CREATE TABLE affected_packages (
    source TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY (source, advisory_id, ecosystem, name),
    FOREIGN KEY (source, advisory_id) REFERENCES advisories (source, advisory_id) ON DELETE CASCADE
);

CREATE INDEX affected_packages_by_package ON affected_packages (ecosystem, name);

DELETE FROM advisories WHERE source LIKE 'osv:%';

UPDATE sync_state
SET cursor = NULL, status = 'never', last_success = NULL, stored = 0, rejected = 0
WHERE unit LIKE 'osv:%';
