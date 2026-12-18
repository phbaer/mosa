-- The scopes of a token were stored as one text joined by spaces. An upload
-- scope names a project ("sbom:upload:<project>"), and a project name may
-- contain spaces, so the column now holds a JSON array of the scopes.
-- No stored scope contains a space: the old format could not hold one.
UPDATE access_tokens
SET scopes = '["' || replace(replace(replace(scopes, '\', '\\'), '"', '\"'), ' ', '","') || '"]';
