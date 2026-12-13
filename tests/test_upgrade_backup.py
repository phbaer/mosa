import json
import sqlite3
import zipfile
from contextlib import closing
from pathlib import Path

import pytest

from mosa.backup import upgrade
from mosa.backup.errors import DumpError
from mosa.backup.verify import verify_dump
from mosa.instance_stores import resolve_instance_stores
from tests.backup_instance import (
    backup_instance,  # noqa: F401 (pytest fixture)
    configure_instance,
)


def test_fresh_start_and_repeat_start_do_not_back_up(tmp_path, monkeypatch):
    configure_instance(monkeypatch, tmp_path / "empty")
    assert upgrade.prepare_upgrade() is None
    assert upgrade.prepare_upgrade() is None


def test_existing_installation_and_image_transition(backup_instance, monkeypatch):
    first = Path(upgrade.prepare_upgrade())
    assert first.name.endswith(".mosa-dump.zip")
    assert verify_dump(str(first)).errors == []
    assert upgrade.prepare_upgrade() is None
    monkeypatch.setattr(upgrade, "image_identity", lambda: ["next"])
    second = Path(upgrade.prepare_upgrade())
    assert second != first
    assert first.is_file()
    assert upgrade.prepare_upgrade() is None


def test_old_schema_is_preserved_before_migration(backup_instance, tmp_path):
    with closing(sqlite3.connect(backup_instance.database)) as db, db:
        db.execute("UPDATE schema_migrations SET checksum = 'previous-release'")
    backup = Path(upgrade.prepare_upgrade())
    assert backup.name.endswith(".cold.zip")
    with zipfile.ZipFile(backup) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        for member, path in manifest["files"].items():
            if path.startswith(backup_instance.database):
                (tmp_path / Path(path).name).write_bytes(archive.read(member))
    with closing(sqlite3.connect(tmp_path / Path(backup_instance.database).name)) as restored:
        assert restored.execute("SELECT DISTINCT checksum FROM schema_migrations").fetchall() == [("previous-release",)]


def test_failure_retries_without_marking_upgrade(backup_instance, monkeypatch):
    def fail(**_):
        raise DumpError("E7", "No space")
    monkeypatch.setattr(upgrade, "export_dump", fail)
    with pytest.raises(DumpError, match="No space"):
        upgrade.prepare_upgrade()
    assert not (Path(resolve_instance_stores().dt_cache_dir) / ".mosa-startup-image.json").exists()


def test_database_predating_migration_history_gets_cold_backup(backup_instance):
    with closing(sqlite3.connect(backup_instance.database)) as db, db:
        db.execute("DROP TABLE schema_migrations")
    assert upgrade.prepare_upgrade().endswith(".cold.zip")
