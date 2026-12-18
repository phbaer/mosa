-- The matcher names the repository of a GIT range and reads the version range of
-- a record that shares a CVE with a commit-only record, and of the NVD CPE
-- criteria. A match stored with the earlier logic must count as stale: one
-- revision step makes every cache keyed on the mirror revision read again (ADR 0028).
UPDATE mirror_revision SET revision = revision + 1 WHERE id = 1;
