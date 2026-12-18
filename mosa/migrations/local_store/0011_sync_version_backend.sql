-- Which project backend lists the version (ADR 0024). The scheduler now
-- follows the versions of every backend, so a row says whose it is: a
-- backend's complete list marks only its own missing versions gone, and a
-- version is read from the backend that lists it. Every row from before this
-- migration was listed by Dependency-Track. A row that a read creates before
-- any list named its version gets '' (source_sync_state.UNLISTED).
ALTER TABLE sync_versions ADD COLUMN backend TEXT NOT NULL DEFAULT 'dependency-track';
