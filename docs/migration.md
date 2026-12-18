---
type: Guide
title: Migration guide
description: Upgrade a packaged installation and migrate archive publishing.
---

# Migration guide for packaged deployments

Use this guide when upgrading an existing mosa installation to the release that retires Agentyzer and vscorer and hardens production startup. For a first installation, follow [Deployment](deployment.md#compose).

## Before upgrading

1. The new image takes a verified [pre-update backup](backup-and-restore.md#automatic-backup-before-an-update) before migrations. For a portable rollback copy made by the previous version, export an instance backup while it is still running. Record the current image tag or digest and keep a protected copy of the deployment configuration and secrets. Verify the dump before proceeding. See [Backup and restore](backup-and-restore.md).
2. Edit the existing environment configuration. Preserve the session signing key, OIDC credentials, Dependency-Track key and storage paths. Set the following values for your deployment:

   | Setting | Required change |
   | --- | --- |
   | `MOSA_FRONTEND_URL` | Set the public HTTPS origin, for example `https://reviews.example.org`. Set the path separately with `MOSA_CONTEXT_PATH`. |
   | `MOSA_OIDC_AUTHORITY`, `MOSA_OIDC_REDIRECT_URI` | Use an HTTPS issuer. If you set an explicit callback, register that exact HTTPS URL with the IdP. For context path `/mosa`, the default callback path is `/mosa/auth/callback`. |
   | `MOSA_DT_API_URL` | Optional when Dependency-Track serves `/api/v1` on the frontend HTTPS origin. For a different host or path prefix, set its HTTPS base URL. The legacy `DEPENDENCY_TRACK_URL` also overrides the inferred origin. |
   | `MOSA_DEV_DISABLE_AUTH` | Remove the development override or set it to `false`. |

3. Configure the TLS reverse proxy to forward the existing context path to the host’s loopback gateway, for example `127.0.0.1:8083` with `MOSA_HTTP_PORT=8083`. Keep the backend port unpublished.
4. Give the service account access to its existing data directory and set that directory to mode `0700` (`chmod 700 ./data` for standard Compose). Keep the directory, backups and custom storage paths outside public shares.

## Upgrade and verify

Deploy the new image using the same data volume. Sign in through the public HTTPS URL, open a known project, and verify that its assessments and code evidence are present and that Dependency-Track sync succeeds.

In **Settings → Backup and restore**, select the verified pre-upgrade portable dump and choose **Check instance**. Review integrity, completeness and any differences before resuming writes. See [post-update verification](backup-and-restore.md#verify-the-instance-after-an-update).

Files this version does not use, such as leftovers of the retired integrations, are listed under **Settings → Workspace cleanup**, where each can be removed individually. See [Workspace cleanup](configuration.md#workspace-cleanup).

The upgrade drops the tables of the retired code-analysis results (migration `code_analysis_results` 6). Their rows are not kept by the new version, so the pre-upgrade backup above is the only copy of them.

If recovery is necessary, stop the upgraded instance and restore the pre-upgrade backup into an isolated instance running the previous image. Verify its projects and export queue before switching traffic back. See [Backup and restore](backup-and-restore.md).

## Migrate archive publishing

This section applies only to installations using the optional `archive-git` Compose profile.

1. Pause the old publishing schedule. Use a new, empty private SSH Git remote. Earlier plaintext archives remain in the old repository, clones and backups; review their access and retention separately.
2. Set `MOSA_ARCHIVE_GIT_REMOTE` and `MOSA_ARCHIVE_AGE_RECIPIENT` (the backup owner’s public `age1…` recipient). Set `MOSA_ARCHIVE_GIT_SSH_KEY_FILE` and `MOSA_ARCHIVE_GIT_KNOWN_HOSTS_FILE` to **host file paths** for the deploy key and verified host pins. Keep the private age identity offline. See [archive settings](configuration.md#project-archives).
3. With an expanded project archive present, run `docker compose --profile archive-git run --build --rm mosa-archive-git-push`. The destination branch should contain `project_archives.tar.age`.
4. Retrieve that file from the new remote. In a private directory, decrypt it with `age -d -i /private/archive-identity -o snapshot.tar project_archives.tar.age`. Check the expected project files with `tar -tf snapshot.tar` before resuming the schedule.
