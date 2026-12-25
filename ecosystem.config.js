module.exports = {
    apps: [
        {
            name: "mock-dt",
            script: "uv",
            args: "run python -m uvicorn mock_dt:app --host 127.0.0.1 --port 8081",
            cwd: "test_setup",
            interpreter: "none",
            env: {
                PYTHONUNBUFFERED: "1"
            }
        },
        {
            name: "mosa-backend",
            // Grants the mock sign-in's analyst and reviewer first
            // (test_setup/README.md); exec keeps uvicorn as the process.
            script: "sh",
            args: ["-c", "uv run python -m test_setup.seed_user_roles && exec uv run python -m uvicorn mosa.boot:app --host 0.0.0.0 --port 8000"],
            interpreter: "none",
            env: {
                MOSA_DT_API_URL: "http://127.0.0.1:8081",
                MOSA_DT_API_KEY: "mock_key",
                MOSA_OIDC_AUTHORITY: "http://127.0.0.1:8081",
                MOSA_OIDC_CLIENT_ID: "mock_id",
                MOSA_OIDC_CLIENT_SECRET: "mock_secret",
                MOSA_OIDC_REDIRECT_URI: "http://localhost:5173/auth/callback",
                MOSA_FRONTEND_URL: "http://localhost:5173",
                MOSA_BOOTSTRAP_SYSADMIN: "sysadmin",
                // The mock sign-in sends groups (test_setup/README.md).
                MOSA_OIDC_GROUPS_CLAIM: "groups",
                MOSA_ACCESS_TOKENS_ENABLED: "true",
                // For the local mock stack only. mosa refuses to start without
                // a session signing key of at least 32 bytes, and accepts this
                // committed development key only with the flag below.
                MOSA_SESSION_SECRET_KEY: "mosa-dev-only-local-mock-stack-session-key",
                MOSA_SESSION_ALLOW_DEV_KEY: "true",
                // Test advisories for the made-up packages of the mock
                // Dependency-Track, so the vulnerability feeds find something
                // in its projects (test_setup/README.md).
                MOSA_ADVISORY_TEST_DATA: "test_setup/advisories",
                PYTHONUNBUFFERED: "1"
            }
        },
        {
            name: "mosa-frontend",
            script: "npm",
            args: "run dev -- --host 0.0.0.0",
            cwd: "frontend",
            interpreter: "none"
        }
    ]
};
