-- ADR 0042: access to mosa for assigned users only.
-- A block overrides every grant of a user. One row per blocked user.
CREATE TABLE access_blocks (
    username TEXT PRIMARY KEY,
    blocked_by TEXT NOT NULL,
    blocked_at TEXT NOT NULL,
    reason TEXT NOT NULL
);
-- Every change of who may use mosa: grants, removals, role changes, blocks,
-- the one-time upgrade grant and changes of the access mode. Never pruned.
CREATE TABLE access_audit (
    audit_id INTEGER PRIMARY KEY,
    occurred_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    subject TEXT NOT NULL,
    detail_json TEXT NOT NULL
);
CREATE INDEX access_audit_subject ON access_audit (subject, audit_id);
-- A pending sign-in a sysadmin dismissed. Listed again after a later sign-in.
CREATE TABLE pending_dismissals (
    username TEXT PRIMARY KEY,
    dismissed_at TEXT NOT NULL
);
