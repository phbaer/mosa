-- The versions a team's dedicated block decides (ADR 0033), kept apart from
-- the free-text "Version Coverage" flag in version_coverage.
ALTER TABLE assessment_team_fields ADD COLUMN decides_versions TEXT;

-- Read every assessment into fields again at the next start, so existing
-- ones get the new field.
DELETE FROM assessment_team_fields;
DELETE FROM assessment_fields;
