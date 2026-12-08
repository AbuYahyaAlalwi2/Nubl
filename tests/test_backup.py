"""Tests for the offline, defensive SQLite backup unit."""
from __future__ import annotations

import json
import sqlite3
import zipfile
from pathlib import Path

import pytest

from nubl.core.backup import (
    BackupError,
    BackupIntegrityError,
    RestoreDestinationError,
    create_backup,
    restore_backup,
)


def make_db(path: Path) -> None:
    with sqlite3.connect(path) as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        connection.execute("INSERT INTO items(value) VALUES ('safe content')")
        connection.commit()


def test_backup_and_restore_round_trip_with_wal(tmp_path: Path) -> None:
    source = tmp_path / "source.sqlite3"
    archive = tmp_path / "backup.zip"
    restored = tmp_path / "restored.sqlite3"
    make_db(source)

    assert create_backup(source, archive) == archive
    assert archive.is_file()
    with zipfile.ZipFile(archive) as bundle:
        assert set(bundle.namelist()) == {"database.sqlite3", "manifest.json"}
        manifest = json.loads(bundle.read("manifest.json"))
        assert manifest["format"] == "nubl-sqlite-backup"
        assert len(manifest["sha256"]) == 64

    assert restore_backup(archive, restored) == restored
    with sqlite3.connect(restored) as connection:
        assert connection.execute("SELECT value FROM items").fetchone() == ("safe content",)
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def test_existing_archive_and_destination_are_never_overwritten(tmp_path: Path) -> None:
    source = tmp_path / "source.sqlite3"
    archive = tmp_path / "backup.zip"
    destination = tmp_path / "restored.sqlite3"
    make_db(source)
    create_backup(source, archive)
    with pytest.raises(BackupError):
        create_backup(source, archive)
    destination.write_bytes(b"live")
    with pytest.raises(RestoreDestinationError):
        restore_backup(archive, destination)
    assert destination.read_bytes() == b"live"


def test_tampered_payload_is_rejected_without_creating_destination(tmp_path: Path) -> None:
    source = tmp_path / "source.sqlite3"
    archive = tmp_path / "backup.zip"
    destination = tmp_path / "restored.sqlite3"
    make_db(source)
    create_backup(source, archive)
    tampered = tmp_path / "tampered.zip"
    with zipfile.ZipFile(archive) as original, zipfile.ZipFile(tampered, "w") as changed:
        changed.writestr("database.sqlite3", original.read("database.sqlite3") + b"tamper")
        changed.writestr("manifest.json", original.read("manifest.json"))
    with pytest.raises(BackupIntegrityError):
        restore_backup(tampered, destination)
    assert not destination.exists()


def test_traversal_member_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "malicious.zip"
    manifest = {"format": "nubl-sqlite-backup", "version": 1, "database": "database.sqlite3", "sha256": "0" * 64}
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("../database.sqlite3", b"not sqlite")
        bundle.writestr("manifest.json", json.dumps(manifest))
    with pytest.raises(BackupIntegrityError):
        restore_backup(archive, tmp_path / "restored.sqlite3")
    assert not (tmp_path.parent / "database.sqlite3").exists()


def test_corrupt_archive_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "corrupt.zip"
    archive.write_bytes(b"not a zip")
    with pytest.raises(BackupError):
        restore_backup(archive, tmp_path / "restored.sqlite3")


def test_oversized_database_member_is_rejected_before_extraction(tmp_path: Path) -> None:
    from nubl.core import backup as backup_module

    archive = tmp_path / "oversized.zip"
    manifest = {"format": "nubl-sqlite-backup", "version": 1,
                "database": "database.sqlite3", "sha256": "0" * 64}
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("database.sqlite3", b"x" * 32)
        bundle.writestr("manifest.json", json.dumps(manifest))
    monkey = pytest.MonkeyPatch()
    monkey.setattr(backup_module, "_MAX_DB_BYTES", 16)
    try:
        with pytest.raises(BackupIntegrityError, match="حجم"):
            restore_backup(archive, tmp_path / "restored.sqlite3")
    finally:
        monkey.undo()
    assert not (tmp_path / "restored.sqlite3").exists()


def test_restore_refuses_destination_created_after_initial_check(tmp_path: Path, monkeypatch) -> None:
    import nubl.core.backup as backup_module

    source = tmp_path / "source.sqlite3"
    archive = tmp_path / "backup.zip"
    destination = tmp_path / "restored.sqlite3"
    make_db(source)
    create_backup(source, archive)
    real_link = backup_module.os.link

    def create_collision_then_link(src, dst):
        Path(dst).write_bytes(b"concurrent data")
        return real_link(src, dst)

    monkeypatch.setattr(backup_module.os, "link", create_collision_then_link)
    with pytest.raises(RestoreDestinationError):
        restore_backup(archive, destination)
    assert destination.read_bytes() == b"concurrent data"


def test_backup_refuses_oversized_source(tmp_path: Path, monkeypatch) -> None:
    import nubl.core.backup as backup_module

    source = tmp_path / "source.sqlite3"
    make_db(source)
    monkeypatch.setattr(backup_module, "_MAX_DB_BYTES", 512)
    with pytest.raises(BackupError, match="حجم"):
        create_backup(source, tmp_path / "backup.zip")
    assert not (tmp_path / "backup.zip").exists()
    assert not list(tmp_path.glob(".nubl-*"))


def test_restore_rejects_manifest_that_is_not_an_object(tmp_path: Path) -> None:
    archive = tmp_path / "bad-manifest.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("database.sqlite3", b"sqlite bytes")
        bundle.writestr("manifest.json", "[]")
    with pytest.raises(BackupIntegrityError):
        restore_backup(archive, tmp_path / "restored.sqlite3")


def test_restore_rechecks_sidecars_before_install(tmp_path: Path, monkeypatch) -> None:
    import nubl.core.backup as backup_module

    source = tmp_path / "source.sqlite3"
    archive = tmp_path / "backup.zip"
    target = tmp_path / "restored.sqlite3"
    make_db(source)
    create_backup(source, archive)
    real_sha256 = backup_module._sha256

    def create_sidecar(path):
        result = real_sha256(path)
        Path(str(target) + "-wal").write_bytes(b"live data")
        return result

    monkeypatch.setattr(backup_module, "_sha256", create_sidecar)
    with pytest.raises(RestoreDestinationError):
        restore_backup(archive, target)
    assert not target.exists()


def test_backup_refuses_connection_with_open_transaction(tmp_path: Path) -> None:
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute("CREATE TABLE sample (value TEXT)")
        connection.execute("INSERT INTO sample VALUES ('unsaved')")
        with pytest.raises(BackupError, match="المعاملة"):
            create_backup(connection, tmp_path / "backup.zip")
        assert not (tmp_path / "backup.zip").exists()
    finally:
        connection.close()


def test_backup_closes_owned_source_and_temporary_connections(tmp_path: Path, monkeypatch) -> None:
    import nubl.core.backup as backup_module

    source = tmp_path / "source.sqlite3"
    archive = tmp_path / "backup.zip"
    make_db(source)
    real_connect = backup_module.sqlite3.connect
    connections = []

    def tracking_connect(*args, **kwargs):
        connection = real_connect(*args, **kwargs)
        connections.append(connection)
        return connection

    monkeypatch.setattr(backup_module.sqlite3, "connect", tracking_connect)
    create_backup(source, archive)

    assert len(connections) == 2
    for connection in connections:
        with pytest.raises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")
    assert not list(tmp_path.glob(".nubl-backup-*.sqlite3"))


def test_restore_closes_temporary_connection_before_cleanup(tmp_path: Path, monkeypatch) -> None:
    import nubl.core.backup as backup_module

    source = tmp_path / "source.sqlite3"
    archive = tmp_path / "backup.zip"
    destination = tmp_path / "restored.sqlite3"
    make_db(source)
    create_backup(source, archive)
    real_connect = backup_module.sqlite3.connect
    connections = []

    def tracking_connect(*args, **kwargs):
        connection = real_connect(*args, **kwargs)
        connections.append(connection)
        return connection

    monkeypatch.setattr(backup_module.sqlite3, "connect", tracking_connect)
    restore_backup(archive, destination)

    assert len(connections) == 1
    with pytest.raises(sqlite3.ProgrammingError):
        connections[0].execute("SELECT 1")
    assert not list(tmp_path.glob(".nubl-restore-*.sqlite3"))
