---
type: Guide
title: Backup and restore
description: Create, validate, and restore instance dumps and verify recovery.
---

# Backup And Restore: The Instance Dump

[Project overview](../README.md) · [Documentation index](../README.md#documentation) ·
[ADR 0005](adr/0005-logical-dump-format.md)

| | |
| :--- | :--- |
| Status | Format, export, inspect, verify, restore and recover: implemented; see [Implementation status](#implementation-status) |
| Owner | Repository owner |
| Verified | 2026-11-20 against `mosa/backup/`, `mosa/resources/dump-schemas/1/` and `tests/test_dump_schemas.py`, `tests/test_backup_*.py`; 2026-12-14 the parts on direct projects and upload scopes (format minor 7, `access_token/2`) against the same code and `tests/test_backup_direct_projects.py` |

An instance dump is a logical copy of everything mosa keeps as its record:
assessments with their history and sync state, the export queue, source
data, known projects, direct projects with every uploaded SBOM, the
access-token audit log (and, on request, the token digests) and the settings
files.
It is the backup of an instance and the way to move one to another host,
version or storage engine. The per-project archive is not a backup.

- [Audit historical evidence links](#audit-historical-evidence-links)
- [Implementation status](#implementation-status)
- [How to export and verify a dump](#how-to-export-and-verify-a-dump)
- [How to restore a dump](#how-to-restore-a-dump)
- [How to recover an interrupted restore](#how-to-recover-an-interrupted-restore)
- [Reference: format `mosa.dump/1`](#reference-format-mosadump1)
  - [File and container](#file-and-container)
  - [Manifest](#manifest)
  - [Value conventions](#value-conventions)
  - [Entities](#entities)
  - [Settings files](#settings-files)
  - [What is not in a dump](#what-is-not-in-a-dump)
  - [Versioning](#versioning)
  - [Validation rules](#validation-rules)

Project matches, ownership keys, lookup dependencies, inventory tokens
and deletion generations are derived data and excluded
from the dump. After restore, synchronization rebuilds current matches.
Legacy queued assessments without a known destination wait for evidence
before delivery. See [ADR 0035](adr/0035-sqlite-project-matches.md).

## Automatic backup before an update

On startup, the packaged supervisor checks the image identity against a marker on the instance volume. A new image, or the first installation of this feature over existing records or settings, triggers a backup under `MOSA_BACKUP_PATH` before the backend starts migrations. Empty installations and same-image restarts skip the backup. A failed backup or verification stops startup. Correct the reported error and restart to retry.

For compatible databases, look for `mosa-before-upgrade-*.mosa-dump.zip` in **Settings → Backup and restore**. These dumps follow the standard export policy, including omission of access-token digests. The normal scheduled retention policy uses a different filename prefix. Review available disk space and retain rollback copies as long as needed.

For a migration checksum mismatch or legacy JSON inputs, the supervisor instead saves a private `mosa-before-upgrade-*.cold.zip`. This offline archive contains the previous SQLite files and their transaction journals, settings and record files, including any stored token digests. It verifies the archive CRC before publishing it. Keep the backup directory private. The container log names the completed backup.

To recover a cold backup, use an empty private recovery volume configured with the previous image and the original storage paths. While its backend is stopped, inspect `manifest.json`, map each numbered member to its recorded location on that volume, and copy the files there with owner-only permissions. Keep SQLite journals beside their database files. Start the previous image against the recovery volume, verify the records, and export a portable dump if needed. Keep deployment secrets and external Dependency-Track backups separately.

## Supervised restore

A system administrator can open **Settings → Backup and restore**, create a dump or select an existing one, preview its contents and warnings, then confirm **Replace instance and restart**. This briefly takes the API offline. The packaged supervisor rechecks the selected file, stops the backend, applies the journaled offline restore and starts the backend again. Sign in again if required. The panel and CLI show the latest restore outcome.

Run the equivalent command inside the running Compose service. Use the basename of a regular dump in `MOSA_BACKUP_PATH`.

```sh
docker compose exec mosa /app/.venv/bin/python -m mosa.backup restore --automated --replace FILE.mosa-dump.zip
docker compose exec mosa /app/.venv/bin/python -m mosa.backup restore-status
```

The automated workflow supports same-instance restores. For migration overrides, an unavailable API instance or an unfinished journal, use the offline restore and recovery procedures below. Keep the previous files with their reported `.pre-restore-…` suffix until the restored instance is verified.

## Verify the instance after an update

After migrations, every packaged startup initiates a background check. Open **Settings → Backup and restore** for its dated report. **Check instance** reruns it. Select a pre-update dump to compare the records and settings it covers, or leave the selection empty to compare against the saved baseline.

```sh
# Before the update, capture the current instance inventory.
docker compose exec mosa /app/.venv/bin/python -m mosa.backup check-instance --checkpoint
# After the update, check the saved inventory or supply a pre-update dump.
docker compose exec mosa /app/.venv/bin/python -m mosa.backup check-instance
docker compose exec mosa /app/.venv/bin/python -m mosa.backup check-instance --against /app/data/backups/FILE.mosa-dump.zip
```

Integrity checks examine SQLite integrity, foreign keys, migration checksums, portable record schemas and references. Completeness compares record counts and content digests, settings, initialized namespaces and sequence values. The first successful run establishes a baseline and reports completeness as unverified unless a reference dump was supplied. Subsequent runs preserve the baseline until an explicit checkpoint. Review reported differences against expected migrations, syncs and user edits. Keep an independent pre-update backup to detect loss on first deployment or tampering with local baselines. Rebuildable caches, external services and content excluded from the reference dump fall outside this comparison.

### Backup panel and CLI

**Settings → Backup and restore** shows **Evidence history** below the latest
dated check. The packaged startup check and **Check instance** reuse the
current instance snapshots. Selecting a comparison dump only changes the
baseline for the completeness comparison. Click **Refresh** if the background
check was still running when you opened the panel.

The diagnostic shows counts and up to 20 examples. It has no effect on the
integrity verdict, restore eligibility or validation acceptance. A missing
scan means the result is unavailable. Concurrent saves can appear between
the separate database snapshots. Recheck before investigating a discrepancy.

Run these commands inside the packaged container with
`/app/.venv/bin/python -m mosa.backup` before each command. For example,
`docker compose exec -T mosa /app/.venv/bin/python -m mosa.backup inventory`
reads the saved report without rerunning the check.

| Panel action | CLI arguments |
| --- | --- |
| Open, refresh, list files or view evidence examples | `inventory` |
| Create backup | `export` |
| Check instance against saved baseline | `check-instance` |
| Compare with selected dump | `check-instance --against /app/data/backups/FILE.mosa-dump.zip` |
| Preview restore | `restore --automated --replace --dry-run FILE.mosa-dump.zip` |
| Confirm replacement and restart | `restore --automated --replace FILE.mosa-dump.zip` |
| Read latest restore outcome | `restore-status` |

For the full list at a specific point in time, use the audit below on a
retained backup. A new backup may differ from the last startup snapshot.

## Audit historical evidence links

Use a retained instance dump from the time of interest or create a fresh one.
The command verifies the dump, scans the full retained revision history and
prints JSON. It never writes to the instance or repairs records.

```sh
docker compose exec -T mosa /app/.venv/bin/python -m mosa.backup audit-evidence /app/data/backups/FILE.mosa-dump.zip
```

With Podman, use the same Python command inside the mosa container.
Exit 0 means the scan completed. Inspect `verification_warnings` and `issues`
even on success. A rejected dump exits 1 without a report.

| Reason | What to check |
| --- | --- |
| `pending` | Delivery was unconfirmed at backup time. Check [recovery](runtime.md#evidence-link-recovery) on the current instance. |
| `unmatched_revision` | A link has no matching finding and revision. Check the original source ID against the project, component and vulnerability UUIDs. An opaque ID can prevent matching. |
| `possible_gap` | After a selection, the next individual, MCP, approval or resubmission save lacks a link or explicit removal for that team and evidence ID. Check whether the save concerned another team. Only the first missing save after a selection is flagged. |

Completeness always remains `unverified`. A lost first selection may leave
no trace. Older links without a revision are counted in `unversioned_links`
and excluded from matching. Check independent review records and earlier
backups before drawing conclusions. Protect the report with the dump and
retain its digest for the [handoff review](validation.md#w2-and-w5-evidence-handoff).

## Implementation Status

| Part | Status |
| :--- | :--- |
| Format, manifest and entity JSON Schemas, frozen fixture `tests/fixtures/dump-v1` | Implemented |
| `export`, `inspect`, `verify`, `audit-evidence` | Implemented |
| `restore`, `recover`, `verify --deep` | Implemented |
| Scheduled dumps and `prune` | Implemented |
| [Direct projects](#direct-projects-and-uploaded-sboms-dump-minor-7) in the format, the reader and the writer | Implemented |
| Direct projects in the dumps the commands write | Implemented: the instance registry lists the `sbom_uploads` namespace of the main database |

A cold copy of the whole data directory, taken while the backend was
stopped, remains a fallback for the same mosa version; see
[Deployment](deployment.md).

## How To Export And Verify A Dump

Run the commands where the backend runs, with the same environment and
working directory, so they resolve the same files. With Compose:

```bash
docker compose exec mosa python -m mosa.backup export
docker compose exec mosa python -m mosa.backup verify data/backups/<file>.mosa-dump.zip
```

| Command | What it does |
| :--- | :--- |
| `python -m mosa.backup export [--out FILE\|-] [--dir DIR] [--label L] [--include-access-tokens] [--without-source] [--tmp-dir DIR]` | Writes a dump while the backend keeps running. Without `--out`, a new file goes to `--dir`, by default `MOSA_BACKUP_PATH` (`data/backups`). Prints the file name |
| `python -m mosa.backup inspect FILE [--json]` | Checks the container and the manifest and prints a summary; reads no record |
| `python -m mosa.backup verify FILE` | Checks every record and the rules below (C, F, S, R, W) |

Exit codes: 0 done (warnings go to standard error), 1 refused or failed,
2 usage error.

What export does:

1. Refuses while a restore journal exists (E6) or another export or a restore
   holds `data/dt_cache/.mosa-export.lock` (E5). It does not take the
   instance lock: the backend keeps working.
2. Snapshots each database into a private temporary directory
   (`.mosa-dump-tmp-<instance>-*`, mode 0700, files 0600) in `--tmp-dir`,
   or beside the output file, or in `data/dt_cache` for standard output. It
   needs about 1.1 times the space the databases use (E7). `<instance>` is
   a digest of the instance's export lock path: directories left by an
   interrupted export are removed by the next export of the same instance,
   and those of other instances sharing the directory are left alone.
   - Databases in WAL mode are copied with `VACUUM INTO`, one read
     transaction that does not block writers.
   - The code evidence database is not in WAL mode; it is copied
     with the SQLite backup API in small steps that release the lock in
     between, within 300 s (E8).
   - Without `--include-access-tokens` the token rows are deleted from the
     copy at once.
3. Refuses a database whose migrations differ from this mosa version's
   (E1): start the matching backend once, or use the matching version.
4. Streams the records from the copies, validating each against its schema
   and checking the referential rules as it goes; reads each settings file
   twice and refuses one that changed (E2) or is not JSON (E3).
5. Writes the manifest last, renames the file into place with mode 0600 and
   writes the `.sha256` sidecar.

Consistency is per database file. With the default layout one file holds
assessments, history, export queue, source data, known projects, tokens and
the audit log, so they come from one moment.

`--include-access-tokens` adds the token digests: anyone holding the dump
can use those tokens against a mosa with the same data. The file name gets
`-with-credentials` and the manifest the required feature `credentials`.
Sessions are not in a dump.

### Encryption At Rest

A dump holds every assessment, the role map and the audit log. It is written
with mode 0600 and has no encryption of its own. Encrypt it when it leaves
the host, for example with [age](https://age-encryption.org):

```bash
docker compose exec -T mosa python -m mosa.backup export --out - \
  | age -r age1examplepublickey... > mosa-$(date -u +%Y%m%dT%H%M%SZ).mosa-dump.zip.age
```

Decrypt to a file before `verify` or `inspect`; both need a seekable file.

### Scheduled Dumps

Two equal ways; use one of them.

**In the backend.** Packaged deployments default to one backup every 24 hours and retain seven. The timer starts when the backend starts. Set `MOSA_BACKUP_INTERVAL_SECONDS=0` to disable it, including when using host cron. Source runs default to disabled. The shortest enabled interval is one hour. After each interval the backend exports to
`MOSA_BACKUP_PATH` with the label `MOSA_BACKUP_LABEL`, verifies the new
file, and keeps the newest `MOSA_BACKUP_RETENTION_COUNT` dumps of that
label. A dump that fails its check is renamed to `<name>.failed`; only the newest
such file stays. `MOSA_BACKUP_INCLUDE_ACCESS_TOKENS` and `MOSA_BACKUP_INCLUDE_SOURCE`
choose what goes in; see [Configuration](configuration.md#backup). A run is
skipped while another export or a restore runs. The outcome (time, file
name, size, duration, last error; no paths) is the `backup` block of
`/api/performance-status`.

**Host cron.**

```cron
# m h dom mon dow  command
15 2 * * *  cd /srv/mosa && docker compose exec -T mosa python -m mosa.backup export --dir /app/data/backups && docker compose exec -T mosa python -m mosa.backup prune /app/data/backups --keep 7
```

`python -m mosa.backup prune DIR --keep N [--label L]` deletes the oldest
dumps beyond N, each with its sidecar. It considers only files named
exactly as an export names a dump of that label,
`<label>-<yyyymmddTHHMMSSZ>[-with-credentials][-N].mosa-dump.zip`, whose
container and manifest check out, orders them by the manifest's
`created_at` (never by file time) and never deletes another file. A dump
labelled `mosa-before-upgrade` therefore never counts toward the label
`mosa`. Manual exports with the default label `mosa` do share the
scheduler's retention (when `MOSA_BACKUP_LABEL` is `mosa`); give a dump
you want to keep its own label. Instances sharing one backup directory
should still use different labels, because each one prunes every dump of its
label. Two exports of one label in the same second never overwrite each
other: an export reserves its file name before it writes, and the second one
gets a `-N` suffix.

Keep the backup directory on a different disk, or copy it off the host. The
backup directory is never part of a dump and does not make a restore target
count as holding records.

## How To Restore A Dump

A restore replaces the instance's records with those of a dump. It runs
offline: stop the backend first. Run it with the backend's environment and
working directory so it resolves the same files; with Compose:

```bash
docker compose stop mosa
docker compose run --rm mosa python -m mosa.backup verify --deep /app/data/backups/<file>.mosa-dump.zip
docker compose run --rm mosa python -m mosa.backup restore /app/data/backups/<file>.mosa-dump.zip --dry-run
docker compose run --rm mosa python -m mosa.backup restore /app/data/backups/<file>.mosa-dump.zip
docker compose start mosa
```

`python -m mosa.backup restore FILE [--dry-run] [--replace] [--new-instance]
[--accept-dt-url-change] [--accept-path-change]
[--allow-unknown]`:

1. Takes the instance locks and the export lock and holds them to the end
   (T1: the backend or an export is running). The instance locks are
   `.mosa-instance.lock` in `data/dt_cache` and in every other directory
   holding a record database or a cache (by default
   `data/`), the same files a running backend holds. A backend of another
   `MOSA_DT_CACHE_PATH` whose results resolve to the same
   directory therefore blocks the restore too. Refuses while a restore
   journal exists (T2). Checks that the backend recorded the same paths
   (T6, `--accept-path-change`) and that a backend has run here at all (T7,
   `--new-instance` for a fresh host), and that there is room for the staged
   copies (T8).
   Refuses when a file this run would move an original to exists already
   (T9).
2. Reads the whole dump once and checks every rule (C, F, S, R, W); then
   refuses a target that already holds records (T3, `--replace`) and a
   different Dependency-Track (T4, `--accept-dt-url-change`). Settings files on the target do not count as
   records (the image ships `data/rescore_rules.json`); they are moved aside
   and reported. Nothing is written before this point.
3. Stages new files beside their targets (`<file>.restore-<dump id>`):
   fresh databases built with this version's migrations, the records
   inserted with their ids, revisions and full texts, the storage of
   migration 0007 applied again, the derived fields rebuilt and the legacy
   imports marked as done. It checks the databases (P1), reads them back as
   an export would and compares every record, setting and sequence with the
   dump (P2), and makes sure no side file is left (P3). A failure here
   removes the staged files and leaves the instance untouched.
4. Writes the journal `data/dt_cache/.mosa-restore-<dump id>.json` and moves
   each file into place: the original goes to
   `<file>.pre-restore-<dump id>-<UTC yyyymmddTHHMMSSZ of this restore>`,
   the staged file takes its name. Restoring the same dump again therefore
   keeps the data replaced by that run under a new name. A database's
   `-wal`, `-shm` and `-journal` files go to the database's new name plus
   their suffix (`mosa.sqlite3.pre-restore-<run>-wal`), so SQLite opens the
   moved-aside database with its last committed transactions and rolls back
   an unfinished one. Caches (the grouped summary index,
   the SSVC cache) are moved aside and rebuilt
   by the backend. Then the registry is written and the journal deleted.

`--dry-run` takes no lock and changes nothing: it reports every rule, the
planned moves with absolute paths, and whether the instance lock is held.

After a restore:

- Assessments, their history and revision numbers, sync state, base and
  remote values, rejected exports and the export queue are as they were, so
  exports continue; a client saving against an older revision is refused
  cleanly.
- Access tokens exist only if the dump included them. With `--replace`, the
  target's own tokens are in the moved-aside database.
- Browser sessions stay valid only if `MOSA_SESSION_SECRET_KEY` is the same
  as on the source.
- The first background sync reloads the project list from
  Dependency-Track.
- mosa never deletes `*.pre-restore-*` files. Remove them once the
  restored instance has been checked. To open a moved-aside database, keep
  its `-wal` and `-journal` files beside it under their names.

`python -m mosa.backup verify FILE --deep` stages a dump in a temporary
directory, without a target or a lock, and proves the round trip (P1-P3).

## How To Recover An Interrupted Restore

If a restore stops during the swap (a crash, a full disk, a killed
process), the journal stays and the backend refuses to start. Run, with
the backend stopped:

```bash
docker compose run --rm mosa python -m mosa.backup recover --resume   # finish the restore
docker compose run --rm mosa python -m mosa.backup recover --abort    # put the original back
```

Both repeat safely. `--abort` returns every file to its original state;
staged files remain and are removed by the next restore. If a file was
changed by something other than mosa in between, recovery stops and prints
the action to fix by hand.

## Reference: Format `mosa.dump/1`

### File And Container

A dump is a ZIP file named
`<label>-<UTC yyyymmddTHHMMSSZ>[-with-credentials].mosa-dump.zip`, with mode
0600, and a sidecar `<file>.sha256` in `sha256sum` format. The label
defaults to `mosa`; a taken or reserved name gets a `-N` suffix. Written to standard
output, there is no sidecar.

Members:

```text
records/<entity>/<entity>-NNNN.jsonl   one record per line; NNNN has at least 4 digits, from 0001
config/<name>.json                      a settings file, byte for byte
manifest.json                           written last
```

- A record line is the record as compact JSON with sorted keys and UTF-8
  kept as is, followed by `\n` (`bundle_io.jsonl_line`). An entity without
  records has no file.
- A record file is cut after 100,000 records or 64 MiB, whichever comes
  first. A single record may be at most 256 MiB; export fails above that,
  so it never writes a dump that cannot be read.
- `manifest.json` is indented JSON with sorted keys and a trailing newline.
  Readers process entities in the fixed order below, not in key order.
- Every member has the date 1980-01-01 and mode 0600, so the same records
  give the same member bytes.
- Integrity: the ZIP CRC-32 of every member, the SHA-256, size and record
  count of every part in the manifest, and the sidecar for the whole file.
  There is no signature and no encryption; encrypt the file at rest.

Reader limits: at most 10,000 members; at most
`MOSA_DUMP_MAX_UNCOMPRESSED_BYTES` (default 16 GiB) declared uncompressed in
total; at most 256 MiB per line. Every member must be listed in the manifest
and every listed member must exist. A member that produces more bytes than it
declares is refused.

### Manifest

Schema: `mosa/resources/dump-schemas/1/manifest.schema.json`
(`mosa.dump.manifest/1`). Unknown fields are refused.

| Field | Content |
| :--- | :--- |
| `format` | `"mosa.dump"` |
| `format_version` | `1`; a reader accepts only its major version |
| `format_minor` | `7` adds direct projects with their uploaded SBOMs, `6` added pending evidence links, `5` added assessment email settings, `4` added account profiles, `3` added SSO users, `2` added evidence supporting material, and `1` added saved views |
| `required_features` | Features a reader must know include `credentials`, `evidence-supporting-material` and `pending-evidence-links` |
| `dump_id` | A UUIDv4 |
| `created_at` | RFC 3339, UTC |
| `created_by` | The operating-system user, or `"scheduler"` |
| `reason` | `manual` or `scheduled` |
| `scope` | `{kind}`; only `"instance"` in version 1. `"projects"` is reserved for the project archive |
| `mosa` | `{version, build_commit}` of the writer; provenance only |
| `source` | `{dependency_track_url}`: scheme, host, port and path of the Dependency-Track URL, without user information, query or fragment. The API key is never written |
| `stores[]` | Per SQLite file: `{name, namespaces[], migrations[{namespace, version, name, checksum}], snapshot_at, snapshot_method}`; the method is `vacuum-into`, `backup-api` or `absent` |
| `entities{}` | Per entity: `{schema: "mosa.dump.<entity>/<n>", records, parts[{path, sha256, bytes, records}]}`; every entity is listed |
| `config{}` | Per settings file: `{absent: true}` or `{absent: false, path, sha256, bytes}` |
| `excluded[]` | `"source"` (written with `--without-source`) and `"access_tokens"` (the default) |
| `contains_credentials` | True exactly when `required_features` holds `"credentials"` |
| `cut_point` | `{sequences: {assessment_revisions, access_token_audit}, event_log_high_water_mark: null}`: the `sqlite_sequence` values, or the largest id when there is none. The high-water mark is reserved for ADR 0004 (background sync) |
| `warnings[]` | Export warnings, for example how many records keep a text that is not JSON |

### Value Conventions

- `key` is `{project_uuid, component_uuid, vulnerability_uuid}`, each a
  non-empty string exactly as stored.
- Booleans are JSON booleans and integers are integers; SQLite's integer
  booleans do not appear.
- Timestamps are the stored strings, unchanged (an empty string stays empty).
- An assessment `value` is `{state, details, suppressed}`. `state` is one of
  `NOT_SET`, `EXPLOITABLE`, `IN_TRIAGE`, `FALSE_POSITIVE`, `NOT_AFFECTED`,
  `RESOLVED`; `details` is always the full text.
- A stored JSON document becomes `payload` (any JSON value; an object for
  code analysis). A stored text that is not JSON is kept verbatim as
  `payload_raw` instead, restored as it was and counted in the manifest
  warnings. Exactly one of the two is present. The token audit uses
  `target` and `target_raw` the same way.
- Lookup columns derived from a payload are not in the dump; a restore
  computes them with the same functions the application uses.

### Entities

One JSON Schema (Draft 2020-12) per entity in
`mosa/resources/dump-schemas/1/<entity>.schema.json`, with `$id`
`urn:mosa:dump:1:<entity>`; shared definitions are in
`common.schema.json`. Unknown fields are refused, also in nested objects.
Entities are written in this order, each sorted as listed:

| Entity | Source | Sorted by | Fields |
| :--- | :--- | :--- | :--- |
| `assessment` | `assessment_state`, every row including inactive and cancelled | key | `key, revision, value, updated_at, sync{status, update_id, last_error, export_rejections, base, remote}`. `status` is `synced`, `pending`, `error`, `cancelled` or `inactive`. `base` is null without a stored base state; otherwise its text is `base_details`, or the record's own text when `base_details` is null. `base_same` is a storage hint and is not consulted. `revision` is kept exactly: clients use it as their concurrency token |
| `revision` | `assessment_revisions` | `revision_id` | `revision_id, key, revision, value, origin, author, created_at` and optional [pending evidence](#pending-evidence-links-dump-minor-6). The text of an entry stored as `text_in_record` is the record's text. `origin` is an open string (workflow ids are origins) |
| `outbox_entry` | `assessment_outbox` | key | `key, revision, update_id, payload or payload_raw, attempts, next_attempt_at, last_error, created_at, updated_at` |
| `known_project` | `known_projects` | `project_uuid` | `project_uuid, name, version, first_seen_at, last_seen_at` |
| `source_snapshot` | `source_snapshots` | kind, project | `kind` (`projects`, `findings`, `project_vulnerabilities`), `project_uuid` (empty for projects), `item_count`, `updated_at`, `form` (`list`, or `raw` for a stored document that is not a list) and `raw` for the raw form |
| `source_project` | `source_projects` | `position` | `position, payload or payload_raw` |
| `source_finding` | `source_findings` | project, position | `project_uuid, position, payload or payload_raw` |
| `source_project_vulnerability` | `source_project_vulnerabilities` | project, position | as `source_finding` |
| `source_bom` | `source_boms` | `project_uuid` | `project_uuid, payload or payload_raw, updated_at` |
| `source_analysis` | `source_analyses` | key | `key, payload or payload_raw, updated_at` |
| `token_audit` | `access_token_audit` | `audit_id` | `audit_id, occurred_at, username, token_id, agent, action, outcome, target or target_raw, detail` |
| `access_token` | `access_tokens`; only with the `credentials` feature | `token_id` | `token_id, username, name, token_hash, scopes[]` (`read`, `write`, and since schema version 2 `sbom:upload:<project name>`, the upload of SBOMs for one direct project; the name may contain spaces), `created_at, expires_at, last_used_at, revoked_at`. Schema `mosa.dump.access_token/2`; see [Versioning](#versioning) for what that means for an older release |
| `code_evidence` | `code_evidence` and `code_evidence_vuln_ids` | `evidence_id` | `evidence_id, schema_version, source, project_name, vuln_id, vuln_ids[]` (the lower-case ids and aliases it is found under), `scope` (`vulnerability`, `components`, `findings`), `targets, title, body_markdown, references, suggested_state, suggested_justification, confidence` (`low`, `medium`, `high` or null), `author_username, token_id, agent_label, authority, idempotency_key, created_at, withdrawn_at, withdrawn_by, withdrawn_reason`. Agent code evidence is record data: withdrawn entries are kept |
| `code_evidence_application` | `code_evidence_applications` | evidence, finding | `evidence_id, finding_uuid, workflow_id, status` (`applied`, `queued`, `failed`), `applied_by, applied_at` |
| `finding_presence` | `finding_presence` (namespace `finding_lifecycle`, in the assessment records' file) | finding key | `key, vuln_id, component_name, component_version, component_purl, component_identity, first_seen_at, status` (`reported`, `gone`), `gone_at, last_seen_at, gone_reason` (`replaced`, `component_removed`, `no_longer_matched`, `undetermined`, `missing_at_export` or null), `successor_component_uuid, carry_over` (`carried`, `conflict`, `own_assessment`, `undetermined` or null), `returned_at`; optional `acknowledged_by, acknowledged_at`, present only for an acknowledged gone finding; optional `gone_cause` ("CPE changed from … to …"), present only when the stored BOMs told why; optional `predates_tracking` (`true`), present only for a finding followed from an assessment record older than finding tracking, whose `first_seen_at` is then empty. mosa's record of findings the source stopped reporting; it cannot be read from the source again. These optional fields were added within dump version 1 and the schema allows no other fields, so a release from before them refuses to restore a dump that has them: restore such a dump with this release or later |
| `finding_read` | `finding_reads` | `project_uuid` | `project_uuid, read_at, went` (counts by reason; `went_raw` when not a JSON object), `returned, carried_over, not_carried` |
| `session_version` | `session_versions` (in the access-token file) | `username` | `username, version, revoked_at`. Not a credential, so it is in every dump; it keeps logouts and revocations effective after a restore. A restore writes each version one higher: every restored user signs in again, and no session revoked before or after the dump comes back. Users without a version keep any session signed with the same key; to end every session after a restore, rotate `MOSA_SESSION_SECRET_KEY` |
| `account_profile` | `account_profiles` | OIDC subject | Personal backlog team defaults and normalized profile picture |
| `sso_user` | `sso_users` | OIDC subject | Contact email and first and last sign-in timestamps |
| `access_block` | `access_blocks` (in the access-token file) | `username` | `username, blocked_by, blocked_at, reason`. A user blocked from mosa ([ADR 0042](adr/0042-access-for-assigned-users-only.md)). Added in format minor 8 |
| `access_audit` | `access_audit` (in the access-token file) | `audit_id` | `audit_id, occurred_at, actor, action, subject, detail` (a JSON object). Every grant, removal, role change, block, the upgrade grant and access mode change. `audit_id` is kept exactly. Added in format minor 8; see [Assigned access](#assigned-access-dump-minor-8) |
| `access_group_grant` | `access_group_grants` (in the access-token file) | `group_name` | `group_name, role, granted_by, granted_at`. A group from the identity provider granted the analyst or reviewer role. Added in format minor 9; see [Groups](#groups-from-the-identity-provider-dump-minor-9) |
| `sso_user_group` | `sso_user_groups` (in the access-token file) | `username, group_name` | `username, group_name`. A group a user had at their last sign-in. Added in format minor 9 |
| `saved_view` | `saved_views` (namespace `saved_views`, in the main database) | `code` | `code, scope` (`personal`, `global`), `name`, `project` (null for any project), `query` (the canonical filter query), `owner, created_at, updated_at, updated_by`. Saved views; the code is the short link ([ADR 0015](adr/0015-saved-views-cutoff-and-short-links.md)). Added in format minor 1 |
| `saved_view_default` | `saved_view_defaults` (namespace `saved_views`) | `subject_kind, subject, project` | `subject_kind` (`user`, `role`), `subject` (user name or role), `project` (`""` for all projects), `code, updated_at, updated_by`. Default views of users and roles. Added in format minor 1 |
| `direct_project` | `direct_projects` (namespace `sbom_uploads`, in the main database) | `name` | `name, created_at, created_by`. A project mosa owns ([ADR 0038](adr/0038-project-sbom-modes.md)); its versions are the versions of its uploads. Added in format minor 7 |
| `sbom_upload` | `sbom_uploads` (namespace `sbom_uploads`), every row including uploads a later upload of the same root replaced | `seq` | `seq, upload_id, project, version, source, root_key, digest, size_bytes, components, uploaded_at, uploader, token_id, document_base64`. `seq` is kept exactly: the upload with the largest `seq` of a `root_key` is the one in the assembled SBOM. `document_base64` holds the uploaded bytes unchanged; `digest` is their SHA-256 and `size_bytes` their length. Added in format minor 7 |
| `sbom_root_override` | `sbom_root_overrides` (namespace `sbom_uploads`) | project, version, `root_key` | `project, version, root_key, root_name, root_version, children[]` (the references of the components under the root), `updated_at, updated_by`. The name, version and components a user gave a root that mosa created. Added in format minor 7 |
| `instance_metadata` | `store_metadata` key `active_projects` | key | `key, value`; zero or one record |

### Settings Files

`config/` holds the settings files of `mosa/settings_files.py` byte for
byte: `team_mapping`, `team_groups`, `user_roles`, `rescore_rules`,
`assessment_emails`, `ticket_required_states` and `managed_feed_findings`. A file that does not exist is recorded as absent,
and a restore leaves it absent: without `user_roles.json` the default assessment role is
analyst. Export refuses a file that is not JSON; the semantic rules of each
file only produce warnings on restore, because the source instance ran with
these files.

### What Is Not In A Dump

| Kind | What | Why |
| :--- | :--- | :--- |
| Derived | `assessment_fields`, `assessment_team_fields` | Rebuilt from the records during a restore |
| Storage columns | `assessment_state.base_same`, `base_details` (resolved into `sync.base`), `assessment_revisions.text_in_record` | Resolved on export |
| Lookup columns | `source_projects.{project_uuid, name, version}`, `source_findings.{component_uuid, vulnerability_uuid, vuln_id, severity, component_name, component_version}`, `source_project_vulnerabilities.{vulnerability_uuid, vuln_id}`, `source_analyses.{analysis_state, analysis_details, suppressed}`, `code_evidence.project_name_lower` | Rebuilt from the payload |
| Re-read source data | `source_vulnerability_ranges` (the version ranges for the VDR recommendation, ADR 0007); `sync_versions` (the per-version sync state, ADR 0004) | Read from Dependency-Track again in the background after a restore; the next reads rebuild the sync state |
| Caches | `store_metadata.projects_meta`, the grouped summary index, the SSVC enrichment cache | Rebuilt by the backend; a restore moves the files aside |
| Dismissed pending sign-ins | `pending_dismissals` | A dismissal only hides a waiting user from the list; after a restore they are listed again |
| Migration bookkeeping | `schema_migrations` (listed in the manifest), `store_metadata.legacy_json_import`, `assessment_outbox_metadata`, `finding_lifecycle_metadata` (the one-time presence backfill), `sqlite_sequence` (in `cut_point`; the counter of `sbom_uploads` is not kept, the next upload is numbered above the largest restored `seq`) | A restore builds the schema with the target's own migrations and writes "done" markers |
| Files | Project archives and their uploaded files (an SBOM uploaded for a direct project is a record, `sbom_upload`), the expanded archive tree, the legacy JSON and SQLite inputs, the backup directory | Not records of this instance |
| Process state | In-memory task registries; the live-update event stream of ADR 0004 (its events live only in memory) | Clients resynchronise after a restart; only the reserved high-water mark is kept |
| Instance settings | `system_settings.json` (timer overrides and the rebuild policy) and `database_maintenance.json` (last rebuild per database) in the data cache directory | Describe this host, not the records; see [ADR 0037](adr/0037-system-statistics-and-maintenance.md) |
| Secrets | The Dependency-Track API key, `MOSA_SESSION_SECRET_KEY`, the OIDC client secret, SSH keys | They belong to the deployment definition |

`tests/test_backup_coverage.py` fails when a table or column is neither in
the dump nor listed here.

### Versioning

Three axes are versioned separately.

1. **Format** (`format_version`, `format_minor`, `required_features`). A
   reader accepts only major version 1 and refuses a required feature it
   does not know. A dump of the reader's minor version or older is validated
   strictly. A dump of a newer minor version may carry entities and fields
   the reader does not know: `verify` reports them as warnings; `restore`
   refuses them unless `--allow-unknown` is given, which drops them with a
   warning. Minor version 1 added the entities `saved_view` and
   `saved_view_default`: a dump of minor version 0 does not list them and
   restores with none; a release from before them refuses to restore a
   minor 1 dump unless `--allow-unknown` drops the saved views. Minor version 7
   added `direct_project`, `sbom_upload` and `sbom_root_override` by the same
   rule: a dump of an older minor version restores with no direct project.
   Minor version 8 added `access_block` and `access_audit`: a dump of an older
   minor version restores with no block and no access record. Minor version 9
   added `access_group_grant` and `sso_user_group`: a dump of an older minor
   version restores with no group grants and no stored groups.
   (An older release refuses a dump of this release for another reason, the
   `access_token` schema version below.) The threat-model
   proposal entity `tmrescore_proposal`, the analysis-result entities
   `code_analysis_result` and `code_analysis_application`, and the `auto_analysis_guidance`
   settings file were removed from minor 1 without a minor bump. The retired
   analysis-result tables are dropped by migration `code_analysis_results` 6, so a
   dump of an instance that has run it carries none of them. A dump made before that
   removal lists them, and this reader refuses it. A future major version ships a pure upcaster from version 1 and
   keeps the version 1 reader for at least one release line.
2. **Entity schema** (`mosa.dump.<entity>/<n>`). An added optional field
   changes nothing. A rename, a change of meaning (including the markup of
   `details`) and a new value in a closed enum raise `n` and need an
   upcaster (`mosa/backup/upcasters.py`) with frozen fixtures. The reader
   upcasts first and validates after; it refuses a newer `n` or a gap in
   the chain. `access_token` is at version 2: its `scopes` gained
   `sbom:upload:<project name>`. The upcaster from version 1 changes nothing,
   because every version 1 record is a valid version 2 record. The manifest
   names the schema version of every entity, also of one without records, so
   a release that reads `access_token` up to version 1 refuses every dump
   this release writes (F7), with or without token digests. For a rollback
   to such a release, restore the dump taken before the update.
3. **Database schema and application version** are provenance only. A
   restore builds the target's schema with the target's migrations and
   writes the records through the current code. Every migration that
   changes rows (`INSERT`, `UPDATE`, `DELETE`) needs an entry in
   `mosa/backup/migration_effects.py`: applied before dump/1 (`Baseline`),
   no effect on dumped records, or an upcaster. A test enforces it.
   (`assessment_outbox` 0009, the version override columns, only rebuilds
   the derived fields tables; the columns are no longer written. 0012, the
   decided versions of a team block, rebuilds the same tables. Revisions of
   origin `import-review`, written by earlier versions, stay ordinary `origin`
   values of the `revision` entity. `access_tokens` 0005 changes
   how the `scopes` column stores its list, which the dump never showed.) Raw
   database copies across versions are unsafe because the migration runner
   does not refuse a database newer than the code.

### Validation Rules

Each rule has a negative test. Refusals stop the command; warnings are
reported.

| Rule | Check | Outcome |
| :--- | :--- | :--- |
| C1 | Unsafe member name | Refused |
| C2 | A member not listed in the manifest | Refused |
| C3 | A listed member is missing | Refused |
| C4 | More members than allowed | Refused |
| C5 | Declared uncompressed total over the limit | Refused |
| C6 | Part SHA-256 differs | Refused |
| C7 | Part size differs | Refused |
| C8 | Part record count differs | Refused |
| C9 | A line over the maximum | Refused |
| C10 | Damaged ZIP, bad CRC or a member larger than declared | Refused |
| C11 | A line that is not a JSON object | Refused |
| F1 | `format` is not `mosa.dump` | Refused |
| F2 | Unknown major version | Refused |
| F3 | Unknown required feature | Refused |
| F4 | `scope.kind` is not `instance` | Refused |
| F5 | The manifest fails its schema | Refused |
| F6 | Unknown entity or field under a newer minor version | Warning in `verify`; refused by `restore` without `--allow-unknown` |
| F7 | An entity schema newer than the reader | Refused |
| F8 | An older entity schema without an upcaster chain | Refused |
| F9 | `contains_credentials` disagrees with `required_features` | Refused |
| S1 | A record fails its entity schema | Refused |
| R1 | A duplicate natural key | Refused |
| R2 | A duplicate outbox `update_id`, token digest or SBOM `upload_id` | Refused |
| R3 | A history entry without an assessment | Refused |
| R4 | A code-evidence application that names no evidence, or evidence with invalid attachments | Refused |
| R5 | A list snapshot whose items do not number `item_count`, or items of a raw or missing snapshot | Refused |
| R6 | A `cut_point` sequence below the largest id | Refused |
| R7 | An SBOM upload of a project that is not a direct project of the dump | Refused |
| R8 | An SBOM upload whose document is not base64, or differs from its `size_bytes` or `digest` | Refused |
| W1 | Outbox `update_id` differs from the assessment's `sync.update_id` | Warning |
| W2 | A `pending` or `error` assessment without an outbox entry | Warning |
| W3 | An outbox entry for an assessment that is not `pending` or `error` | Warning |
| W4 | `assessment.revision` below the largest revision in its history | Warning |
| W5 | An outbox entry without an assessment | Warning |
| W6 | An assessment without history | Warning |
| W7 | A settings file fails its semantic rules | Warning |
| W8 | `payload_raw` or `target_raw` present | Warning |
| E1 | Export: a snapshot's migrations differ from the code's | Refused |
| E2 | Export: a settings file changed between two reads | Refused |
| E3 | Export: a settings file is not JSON | Refused |
| E4 | Export: a record over the maximum size | Refused |
| E5 | Export: the export lock is held | Refused |
| E6 | Export: a restore journal exists | Refused |
| E7 | Export: not enough free space | Refused |
| E8 | Export: a database kept changing and its copy did not finish within 300 s | Refused |
| T1 | Restore: an instance lock (`data/dt_cache` or a record or cache directory) or the export lock is held (backend or export running) | Refused |
| T2 | Restore: a restore journal exists; use `recover` | Refused |
| T3 | Restore: the target holds records (any row in a dumped table) | Refused without `--replace` |
| T4 | Restore: the Dependency-Track URL differs from the dump's | Refused without `--accept-dt-url-change` |
| T6 | Restore: the backend recorded other paths than the command resolves | Refused without `--accept-path-change` |
| T7 | Restore: no backend has run here (no `.mosa-instance.json`) | Refused without `--new-instance` |
| T8 | Restore: not enough free space beside the targets | Refused |
| T9 | Restore: a file this run would move an original to exists already | Refused |
| P1 | Staging: `integrity_check` or `foreign_key_check` fails | Refused; target untouched |
| P2 | Staging: the staged files read back differ from the dump | Refused; target untouched |
| P3 | Staging: a `-wal`, `-shm` or `-journal` file is left beside a staged database | Refused; target untouched |

The W rules are kept by the current code but legacy and imported data may
break them; a restore reproduces the source as it was.


### Evidence supporting material (dump minor 2)

`code_evidence` optionally includes `assessment_summary` and `attachments`.
Each attachment version includes its base64 bytes, size, SHA-256, media type,
filename, description, uploader, upload time, version and predecessor.
`code_evidence_application` optionally includes `team`, `assessment_revision`
and `selected` (0 or 1); its identity includes team and revision. Legacy
records omit these fields and restore as unknown team/revision, selected.

The required feature `evidence-supporting-material` prevents older readers
from silently discarding material or revision attribution. New readers still
restore legacy dumps. Export and verification check attachment size, content
hash and version chains. Restore keeps all bytes and historical associations,
including withdrawn evidence; nothing prunes this material.

### Pending evidence links (dump minor 6)

When recovery is outstanding, the revision contains `pending_evidence` with
`finding_uuid` and a `selections` object keyed by team. A list names the chosen
evidence IDs. An empty list clears the selection. A null value carries the
previous selection forward. Actor, workflow and time come from the revision.
The export queue contains none of this delivery metadata.

A dump with pending links requires `pending-evidence-links` so an older reader
refuses it even with `--allow-unknown`. Earlier dumps have no pending work.
Restore preserves the marker. [Recovery](runtime.md#evidence-link-recovery)
runs when the backend starts, including when a link was already captured
by the later evidence database snapshot. Keep the pre-upgrade backup before
updating an existing installation. Use a matching reader for rollback.

### Direct projects and uploaded SBOMs (dump minor 7)

A direct project has no other home than this instance: nothing can read its
SBOMs again from a source. The dump therefore holds every upload the store
holds, including uploads that a later upload of the same root replaced, each
with its bytes. An upload is a record like an evidence attachment: the bytes
are base64 in `document_base64`, and export, `verify` and `restore` check
them against `size_bytes` and the SHA-256 in `digest` (R8). A restore writes
the bytes back unchanged and keeps every `seq`, so each version assembles to
the same SBOM, with the same created roots and the same edits of them.

Nothing is required of an older dump: it lists none of the three entities and
restores with no direct project. The other direction does not work: a release
from before this one refuses the dump because of the `access_token` schema
version (F7, see [Versioning](#versioning)).

Limits:

- An upload is at most 20 MiB and base64 adds a third. Every upload ever
  accepted is dumped, so an instance with many uploads reaches the reader
  limit `MOSA_DUMP_MAX_UNCOMPRESSED_BYTES` (16 GiB by default) sooner; raise
  it for such a dump. Nothing prunes replaced uploads.
- Findings of a direct project are not in the dump: mosa matches them again
  from the restored SBOM and the advisory mirror, which is not part of a
  dump either.

### Assigned access (dump minor 8)

[ADR 0042](adr/0042-access-for-assigned-users-only.md) makes an entry in the
user directory (`user_roles.json`, a settings file) the grant of access. A
block lives in the access-token file, apart from the directory, and is the
`access_block` entity; the record of access changes is `access_audit`.

The first start of a release with assigned access grants the analyst role to
every signed-in identity without an entry, once. Its `upgrade_grant` entry in
the access record is the marker that it ran. A dump of minor 7 or older has no
access record, so after restoring it the next start grants the restored
identities again, as the upgrade would have on the source instance. A dump of
minor 8 carries the marker, so a restore does not grant users whom a sysadmin
had removed.

A release from before minor 8 refuses a minor 8 dump unless `--allow-unknown`
drops the two entities. Dropping them lifts every block and loses the record;
that release also has no access check, so every signed-in user is an analyst
there again.

### Groups from the identity provider (dump minor 9)

Step 2 of ADR 0042 adds group grants (`access_group_grant`) and the groups each
user had at their last sign-in (`sso_user_group`), both in the access-token
file. A restore brings both back, so members of a granted group keep their
access without signing in again; the next sign-in replaces a user's groups as
usual. Whether groups grant anything depends on `MOSA_OIDC_GROUPS_CLAIM` on the
target, not on the dump.

A release from before minor 9 refuses a minor 9 dump unless `--allow-unknown`
drops the two entities; users admitted only by a group then wait for access
there.
