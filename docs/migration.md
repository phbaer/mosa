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

At startup, the backend migrates the existing Code Evidence database before running the instance check or accepting application requests. Migration `code_analysis_results` 6 drops the retired code-analysis tables. Use the pre-upgrade backup to recover rows from those tables.

If recovery is necessary, stop the upgraded instance and restore the pre-upgrade backup into an isolated instance running the previous image. Verify its projects and export queue before switching traffic back. See [Backup and restore](backup-and-restore.md).

## Direct projects, vulnerability feeds and upload tokens

The first direct-project scan after this change may reopen earlier approvals whose inventory has no recorded fingerprint. The advisory mirror refreshes NVD configuration data. Until refreshed, older CPE records cannot establish an affected verdict. See [ADR 0034](adr/0034-direct-project-assessment-integrity.md).

This section applies when upgrading to the release that adds [direct projects](adr/0038-project-sbom-modes.md), the [vulnerability feed mirror](adr/0009-native-vulnerability-matcher.md) and [automation users](adr/0025-automation-users.md). An installation upgraded from an earlier release has no direct project yet, so nothing of its stored data is renamed. Review these points before the upgrade:

| Change | What to do |
| --- | --- |
| **New outbound traffic.** The backend mirrors public vulnerability feeds once a day by default. It connects by HTTPS to `osv-vulnerabilities.storage.googleapis.com`, `nvd.nist.gov`, `euvdservices.enisa.europa.eu` and `wid.cert-bund.de`. | Allow these hosts in the egress rules, or set `MOSA_ADVISORY_SYNC_HOURS=0` to sync only on request under **Settings → Vulnerability feeds**. Without a synced feed a direct project reports its components as not checked. Dependency-Track projects do not use the mirror. |
| **Feeds compared with Dependency-Track.** The backend matches the versions of Dependency-Track projects against the mirror as well, when the project view asks for it, and the view shows where the feeds and Dependency-Track agree and differ. Dependency-Track's findings and their assessments are not changed. | Nothing. Set `MOSA_FEED_COMPARISON=0` to turn the comparison off ([Configuration](configuration.md)). |
| **New file.** The mirror is stored in `advisory_index.sqlite3` (`MOSA_ADVISORY_INDEX_PATH`). It is a cache and is not part of an instance dump. | Plan disk space for it in the data directory. It can be deleted; the next sync fills it again in full. |
| **Instance dumps.** This release writes format `mosa.dump/1` minor 7. A dump holds every uploaded SBOM of the direct projects, and the scopes of an access token as a list. | A release from before this one refuses a dump written by this release. For a rollback, keep the dump that the previous version exported (step 1 above). See [Direct projects and uploaded SBOMs](backup-and-restore.md#direct-projects-and-uploaded-sboms-dump-minor-7). |
| **Access tokens.** Migration `access_tokens` 5 stores the scopes of every token as a JSON list. | Nothing. Existing read/write tokens keep working. Replace any project-only SBOM upload token issued by an earlier branch build with a [root-bound token](configuration.md#automation-users-and-sbom-upload-tokens). A token bound to one version of its SBOM root (`shop@1.4.0`) stays bound to it; replace it with one for the root (`shop`) to upload later versions. |
| **Project names.** Every project backend has a namespace ([ADR 0026](adr/0026-project-namespaces.md)). Dependency-Track is the default namespace: its projects keep their plain names, in links, team mapping, saved views and MCP calls. A direct project is identified by the ID `direct:<name>`. Pages show its name without the prefix, with an icon for its type ([ADR 0027](adr/0027-project-id-label-type.md)). | Nothing for existing projects. Use the ID, for example `direct:Shop API`, when you add a direct project to the team mapping file or name it in an MCP call. Check whether Dependency-Track holds a project whose own name starts with `dt:` or `direct:`. In a request, `dt:<rest>` names the project `<rest>`, so write such a project as `dt:dt:<rest>`. A Dependency-Track project named `direct:<name>` shares its name with the direct project `<name>`: mosa refuses to create that direct project, and marks both in the project list when the Dependency-Track project appears later. Rename one of them. |
| **Assessments of direct projects.** They are kept in mosa and are never sent to Dependency-Track. They are recorded as exported when they are saved, in every `MOSA_EXPORT_MODE`. | Nothing. `manual` and `disabled` hold back the assessments of Dependency-Track projects as before. |
| **Project archives.** The archive of a Dependency-Track project keeps schema `mosa.project-archive/v2`. The archive of a direct project is written as `mosa.project-archive/v3` and holds the uploaded SBOMs as received. An archive is applied only to the kind of project it came from. Scheduled snapshots archive direct projects too when `MOSA_PROJECT_ARCHIVE_INCLUDE` is empty. | Nothing for existing archives: this release reads them, and earlier releases read the Dependency-Track archives this release writes. An earlier release refuses the archive of a direct project. Plan disk space in `MOSA_PROJECT_ARCHIVE_PATH` for the uploaded SBOMs, and note that the Git publisher pushes them, encrypted, to its remote. To leave direct projects out, list the projects to archive in `MOSA_PROJECT_ARCHIVE_INCLUDE` by full name (`direct:<name>` for a direct project). See [Project Archives](review-workflows.md#project-archives). |
| **Sync state.** Migration `local_store` 11 records which backend lists each project version. Every existing row is a Dependency-Track version. | Nothing. No stored data is moved. |
| **SBOM uploads from a pipeline.** Only the token of an automation user uploads an SBOM. A person cannot create an upload token. | Create the automation user and its token as a system administrator. See [Automation users and SBOM upload tokens](configuration.md#automation-users-and-sbom-upload-tokens). |
| **Sign-in for every route.** These routes answered without a signed-in user: `GET /api/version`, `/api/metadata`, `/api/changelog`, `/api/openapi.json`, `/api/sbom` with its variants, `/api/cache-status`, `/api/performance-status`, `GET /api/project/{uuid}/sbom-hierarchy` and `GET /api/project/{uuid}/component/{component}/dependency-chains`. They now answer 401 without a session or an access token. Open without sign-in are only the sign-in routes, the files of the frontend, the startup progress (`/startup`, `/api/startup`) and the SBOM upload of a pipeline, which checks its upload token. | A script or monitor that called one of these routes without credentials needs a personal access token ([AI and API access](ai-access.md)). A probe that only asks whether mosa is up can use `GET /api/startup`; it answers with `"ready": true` after startup and names no version. The frontend asks for these routes only after sign-in. |
| **Removed addresses.** `/docs`, `/redoc` and `/openapi.json` are gone, and so are `POST /api/assessments/restore-preview`, `restore-apply`, `rescore-rule-preview` and `rescore-rule-apply`, which no page used. | Read the API description signed in at `/api/openapi.json`. Use the bulk workflow routes, which check for later saves. |
| **Writes from other origins.** A browser request that changes data must come from mosa's own address or an origin in `MOSA_CORS_ORIGINS`. | Nothing for the web application and for clients with an access token. Add the origin of your own pages that call the API with a session. |
| **Certificate authorities.** Outbound HTTPS to Dependency-Track, the vulnerability feeds and the SSVC sources trusted the bundle shipped with mosa unless `SSL_CERT_FILE` or `SSL_CERT_DIR` was set. All outbound requests now follow one rule: `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, then the certificate store of the operating system. | Check `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` in the environment of the backend: they were ignored and now decide. A variable that names a missing file makes every outbound request fail with a message naming it. An installation whose system store lacks an authority it needs must add it or name a bundle. See [Certificate authorities for outbound HTTPS](configuration.md#certificate-authorities-for-outbound-https). |

An installation that ran a build of this release before it was finished must also expect:

- Upload tokens (`sbom:upload:…`) that a person created no longer upload. Revoke them and create tokens for an automation user.
- Migration `advisory_index` 6 clears the read positions of the OSV feeds. The next feed sync reads every OSV ecosystem again in full. Until it has finished, Go components are reported as not checked.
- A direct project that had entries in the team mapping, saved views or code evidence under its plain name is now identified by `direct:<name>`. Enter it again under that ID; nothing is renamed automatically.
- The findings of a direct project version are stored and followed like those of a Dependency-Track version. The first read of each version after the upgrade imports it.
- The direct project API no longer serves findings, the dependency tree or a CycloneDX export (`/api/direct/projects/{project}/versions/{version}/findings`, `/sbom-hierarchy`, `/cyclonedx`). Use the routes of every project: the findings of the project view, `GET /api/project/{uuid}/sbom-hierarchy`, `GET /api/project/{uuid}/cyclonedx` or `GET /api/cyclonedx?name=direct:<name>&version=…`, and `GET /api/project/{uuid}/vulnerability-check` for what the check covered.

## Settings files that are no longer in the repository

This section applies to installations that run from a Git checkout and update it with `git pull`. The repository no longer contains `data/user_roles.json` and `data/team_mapping.json`. The first decides who may use mosa; the second assigns findings to teams.

1. **Before the update, copy both files** to a place outside the checkout. Git deletes them when they are unchanged, and refuses the update when they were changed.
2. If Git refuses, run `git checkout -- data/user_roles.json data/team_mapping.json`, then update.
3. Copy your files back before starting mosa. Later updates leave them alone.
4. Open **Settings → User Roles** and look for `analyst`, `devuser`, `reviewer` and `sysadmin`. The repository shipped these example users with access. Remove each one that is not a real user of yours.
5. Remove `MOSA_BUILD_COMMIT` from `.env`. The earlier template set it to `dev`, which hides the build of the image.

## Access for assigned users only

This section applies when upgrading to the release that implements [ADR 0042](adr/0042-access-for-assigned-users-only.md). Signing in no longer grants access: a user needs an entry in the user directory (`user_roles.json`), or must be `MOSA_BOOTSTRAP_SYSADMIN`.

| Change | What to do |
| --- | --- |
| **Existing users keep their access.** The first start grants the analyst role to every identity that has signed in before and has no entry yet, once, and records whom it granted. | After the upgrade, review **Settings → User Roles** and remove anyone who should not have access; removing ends their sessions. If the log says the directory could not be read, fix `user_roles.json` and restart: until then those users wait for access. |
| **New users wait.** Someone signing in for the first time sees *Your access is pending*. Sysadmins grant them under **Waiting for access**. | Tell your users whom to ask. To keep the old behaviour, set `MOSA_ACCESS_MODE=open`; the System page then warns. |
| **Tokens follow their owner.** A personal access token or MCP token works only while its owner has access. Automation users have a directory entry and keep uploading. | Nothing, unless a token belongs to someone you remove. |
| **Instance dumps.** This release writes format `mosa.dump/1` minor 8, with the blocks and the access record. | A release from before it refuses such a dump unless `--allow-unknown` drops both; that release has no access check. Restoring an older dump here grants its users again, as the upgrade does. |
| **Groups from the identity provider (optional).** A sysadmin can grant a group from the identity provider a role instead of granting people one by one. Off until `MOSA_OIDC_GROUPS_CLAIM` names the claim. | To use it, set the claim (for example `groups`), make sure the provider sends it in the identity token or UserInfo, and restart; users' groups are read at their next sign-in. See [Groups from the identity provider](configuration.md#groups-from-the-identity-provider). Dumps are then minor 9. |

## Migrate archive publishing

This section applies only to installations using the optional `archive-git` Compose profile.

1. Pause the old publishing schedule. Use a new, empty private SSH Git remote. Earlier plaintext archives remain in the old repository, clones and backups; review their access and retention separately.
2. Set `MOSA_ARCHIVE_GIT_REMOTE` and `MOSA_ARCHIVE_AGE_RECIPIENT` (the backup owner’s public `age1…` recipient). Set `MOSA_ARCHIVE_GIT_SSH_KEY_FILE` and `MOSA_ARCHIVE_GIT_KNOWN_HOSTS_FILE` to **host file paths** for the deploy key and verified host pins. Keep the private age identity offline. See [archive settings](configuration.md#project-archives).
3. With an expanded project archive present, run `docker compose --profile archive-git run --build --rm mosa-archive-git-push`. The destination branch should contain `project_archives.tar.age`.
4. Retrieve that file from the new remote. In a private directory, decrypt it with `age -d -i /private/archive-identity -o snapshot.tar project_archives.tar.age`. Check the expected project files with `tar -tf snapshot.tar` before resuming the schedule.
