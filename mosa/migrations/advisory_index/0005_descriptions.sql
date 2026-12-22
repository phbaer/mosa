-- Stored bodies written before descriptions were kept carry no description. Resetting the
-- cursors makes the next sync of each feed read it in full, and the rewrite stores the
-- descriptions (the same reset as 0004 for severities).
UPDATE sync_state
SET cursor = NULL, status = 'never', last_success = NULL, stored = 0, rejected = 0
WHERE unit LIKE 'osv:%' OR unit LIKE 'nvd:%' OR unit = 'euvd' OR unit LIKE 'csaf:%';
