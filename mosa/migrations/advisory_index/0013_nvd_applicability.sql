-- Older NVD records omitted their platform conditions. Refetch the feeds.
UPDATE sync_state SET cursor = NULL WHERE unit LIKE 'nvd:%';
UPDATE mirror_revision SET revision = revision + 1 WHERE id = 1;
