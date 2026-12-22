-- NVD's yearly and modified feeds now store under one name ("nvd"), so a CVE
-- in both is one row. Rows stored under the old per-feed names are dropped and
-- their cursors reset: the next sync reads NVD in full. The mirror is a cache.
DELETE FROM advisories WHERE source LIKE 'nvd:%';

UPDATE sync_state
SET cursor = NULL, status = 'never', last_success = NULL, stored = 0, rejected = 0
WHERE unit LIKE 'nvd:%';
