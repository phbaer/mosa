-- Go package names are now compared in lower case, as a package URL writes
-- them. Names are normalised when an advisory is written, so the Go rows
-- stored before this migration still carry the module path in its own case and
-- would not match. They are dropped with their index rows and the unit is
-- reset: the next sync reads the Go feed in full (the same reset as 0003).
DELETE FROM affected_packages WHERE source = 'osv:Go';

DELETE FROM advisory_identifiers WHERE source = 'osv:Go';

DELETE FROM advisories WHERE source = 'osv:Go';

UPDATE sync_state
SET cursor = NULL, status = 'never', last_success = NULL, stored = 0, rejected = 0
WHERE unit = 'osv:Go';

-- The OSV reader now keeps a record with an unreadable affected entry, and
-- stores the rating MODERATE as MEDIUM. Records rejected before are not in the
-- mirror and a delta would not bring them. Clearing the cursor makes the next
-- sync of each OSV feed a full read. The stored rows stay valid meanwhile, so
-- the status is kept and the ecosystems stay checked.
UPDATE sync_state SET cursor = NULL WHERE unit LIKE 'osv:%';
