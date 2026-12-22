-- The local advisory mirror (ADR 0009, decision 5). It is a cache of public
-- feeds: it can be rebuilt by a bulk sync and holds no installation data.
CREATE TABLE advisories (
    source TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    modified TEXT,
    withdrawn TEXT,
    body TEXT NOT NULL,
    PRIMARY KEY (source, advisory_id)
);

CREATE TABLE sync_state (
    unit TEXT PRIMARY KEY,
    cursor TEXT,
    mode TEXT,
    status TEXT NOT NULL DEFAULT 'never',
    last_attempt TEXT,
    last_success TEXT,
    last_error TEXT,
    note TEXT,
    stored INTEGER NOT NULL DEFAULT 0,
    rejected INTEGER NOT NULL DEFAULT 0
);
