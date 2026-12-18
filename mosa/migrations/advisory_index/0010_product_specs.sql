-- Publisher product specifications (ADR 0029). Stored EUVD bodies keep only the
-- flattened product names. Resetting the EUVD cursor makes its next sync read the
-- bulk window again (14 days, below the 50,000-record limit) and store the vendor,
-- product name and product_version of each record in it. Older EUVD records gain
-- specifications when EUVD changes them.
--
-- CSAF is not reset. Its feed is read oldest first, 200 documents per sync, so a
-- reset would start again from the first document and take months to reach the
-- current ones. Documents read from now on carry their product trees.
UPDATE sync_state
SET cursor = NULL, status = 'never', last_success = NULL, stored = 0, rejected = 0
WHERE unit = 'euvd';
