-- Cross-references and severities (ADR 0009, decision 8).
--
-- advisory_identifiers holds every identifier an advisory answers to (its own
-- id and its aliases, upper-cased), so records that name the same
-- vulnerability are found with one lookup. Rows for the existing advisories
-- are backfilled here from their stored bodies.
CREATE TABLE advisory_identifiers (
    source TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    identifier TEXT NOT NULL,
    PRIMARY KEY (source, advisory_id, identifier),
    FOREIGN KEY (source, advisory_id) REFERENCES advisories (source, advisory_id) ON DELETE CASCADE
);

CREATE INDEX advisory_identifiers_by_identifier ON advisory_identifiers (identifier);

INSERT INTO advisory_identifiers (source, advisory_id, identifier)
SELECT source, advisory_id, upper(advisory_id) FROM advisories;

INSERT OR IGNORE INTO advisory_identifiers (source, advisory_id, identifier)
SELECT a.source, a.advisory_id, upper(j.value)
FROM advisories a, json_each(a.body, '$.aliases') j
WHERE j.type = 'text';

-- Stored bodies carry no severities yet. Resetting the cursors makes the next
-- sync of each feed read it in full, and the rewrite stores the severities.
UPDATE sync_state
SET cursor = NULL, status = 'never', last_success = NULL, stored = 0, rejected = 0
WHERE unit LIKE 'osv:%' OR unit LIKE 'nvd:%' OR unit = 'euvd' OR unit LIKE 'csaf:%';
