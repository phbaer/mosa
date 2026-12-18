-- A counter that moves whenever a sync wrote at least one advisory
-- (MirrorStore.write). A direct project version carries it in its change
-- hint, so the sync scheduler matches the version again after the mirror
-- changed and not otherwise (ADR 0024). No row means revision 0.
CREATE TABLE mirror_revision (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision INTEGER NOT NULL
);
