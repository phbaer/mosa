"""The instance dump ``mosa.dump/1``: backup, restore and migration.

See docs/backup-and-restore.md for the format and the commands, and
docs/adr/0005-logical-dump-format.md for the decision. This package must not
import ``mosa.main``, ``mosa.dt_cache``, ``mosa.boot`` or ``mosa.app_wiring``:
those open the databases of the running instance.
"""
