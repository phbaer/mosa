CREATE TABLE sso_users (
    username TEXT PRIMARY KEY,
    email TEXT,
    first_login_at TEXT NOT NULL,
    last_login_at TEXT NOT NULL
);
