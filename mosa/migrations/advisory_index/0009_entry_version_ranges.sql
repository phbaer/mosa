-- A commit range of an affected entry that also has version ranges no longer
-- makes the entry unknown: the version ranges decide (ADR 0028, decision 5).
-- One revision step makes every stored match made with the earlier rule read again.
UPDATE mirror_revision SET revision = revision + 1 WHERE id = 1;
