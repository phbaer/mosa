-- ADR 0042 step 2: access from identity provider groups.
-- The groups a user had at their last sign-in, as the claim named by
-- MOSA_OIDC_GROUPS_CLAIM listed them. Replaced at every sign-in.
CREATE TABLE sso_user_groups (
    username TEXT NOT NULL,
    group_name TEXT NOT NULL,
    PRIMARY KEY (username, group_name)
);
CREATE INDEX sso_user_groups_group ON sso_user_groups (group_name);
-- A group whose members may use mosa with a role. Never sysadmin.
CREATE TABLE access_group_grants (
    group_name TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('ANALYST', 'REVIEWER')),
    granted_by TEXT NOT NULL,
    granted_at TEXT NOT NULL
);
