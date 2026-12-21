# ADR 0037: System statistics, configurable timers and scheduled database rebuilds

Status: accepted, 2026-12-20; implemented on `feat/exploitation-sort`.
Owner: mosa maintainers. Supersedes nothing. Timer intervals that were only
environment variables stay the defaults; this ADR adds an override on top.

## Context and decision

Sysadmins had no view of the instance itself: which background timers run and
when they last ran, how large the local SQLite files are, how many rows they
hold, or whether any file is unused. The databases grow with deletions and
were never rebuilt, so free pages accumulated. Timer intervals changed only
through environment variables and needed a restart.

Decision:

- **Settings tab "System" for system administrators.** It shows the process,
  every background timer (last run, status, next run, editable interval within
  fixed bounds), the managed databases (size, WAL, free pages, rows per table,
  last rebuild), the rebuild policy and the SQLite files no store uses.
- **Timer registry** (`mosa/system_timers.py`). Each loop reads its interval
  from the registry on every cycle, so a saved change applies without a restart.
  An override wins over the environment default. Each cycle is recorded as a
  run with its status and duration.
- **Instance settings file** (`mosa/system_settings.py`, default
  `<MOSA_DT_CACHE_PATH>/system_settings.json`). It holds the timer overrides and
  the rebuild policy. It is written atomically and is **not** part of the backup
  settings registry, so a restore does not silently change an instance's timers.
- **Scheduled VACUUM** (`mosa/database_maintenance.py`). A rebuild checkpoints
  the WAL, runs `VACUUM` and `PRAGMA optimize`. A scheduled rebuild runs only when
  the policy is enabled, the file is under the size limit, the last rebuild is
  older than the interval, and enough pages are free. A manual rebuild is always
  available to a sysadmin. One rebuild runs at a time; a second request gets a
  conflict. Results are kept in `database_maintenance.json` beside the settings.
- **Unused SQLite files are listed, never opened or removed here.** Removing
  them stays with the confirmed Workspace cleanup.

## Drivers

- Operators need to see what the instance is doing and how big it is without
  reading the host.
- Free pages must not grow without bound, and rebuilds must not surprise an
  operator with a locked database.
- A change to a timer must not require a restart.

## Alternatives

- **Store the overrides and the policy in the main database.** Rejected: it
  needs a migration, a backup entity and a dump schema change for values that
  describe the instance, not its records.
- **Include the settings in backups.** Rejected for now: a restore onto another
  host would copy that host's intervals and policy. Operators who want that can
  use the environment variables.
- **Rebuild with `auto_vacuum=incremental` instead.** Rejected: it changes the
  file format of existing databases and needs a full rebuild first; a plain
  scheduled `VACUUM` reaches the same free space with no format change.
- **Let the UI delete unused files.** Rejected for this change: it would widen
  the cleanup surface. The list is informational.

## Consequences and confirmation

- A rebuild holds the database for the duration of the copy. The scheduled
  default is weekly and only when at least 20% of pages are free. The last
  rebuild line shows its duration and the size before and after.
- The overview lists file paths and table names to sysadmins only. The
  statistics are read-only except for the rebuild itself.
- Timer bounds are fixed in code (`system_timers.TIMERS`). The backup timer is
  off unless `MOSA_BACKUP_INTERVAL_SECONDS` enables it, and the UI cannot turn
  it on by itself.
- Confirmation: `tests/test_system_timers.py` (overrides, bounds, run recording),
  `tests/test_database_maintenance.py` (page statistics, rebuild, the policy gate,
  busy handling, unused-file discovery that leaves files alone) and
  `tests/test_system_routes.py` (sysadmin gate, validation, conflict on a second
  rebuild). The frontend `SystemPanel.spec.ts` covers the form and the rebuild
  button.
- Threat model: a new Medium row covers maintenance changing instance state from a
  sysadmin session; see [threat model](../threat-model/README.md).
