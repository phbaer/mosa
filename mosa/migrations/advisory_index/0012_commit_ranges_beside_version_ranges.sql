-- A commit range of an affected entry is read again even when the entry also has version
-- ranges (ADR 0031, which supersedes decision 5 of ADR 0028). One revision step makes every
-- stored match made under the earlier rule read again.
UPDATE mirror_revision SET revision = revision + 1 WHERE id = 1;
