from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import zipfile
from pathlib import Path

import pytest

from nubl.core.backup_restore import (
    BackupRestoreError,
    BackupRestoreIntegrityError,
    _open_stage_file,
    _validate_portable_component,
    restore_full_backup,
)
from nubl.core.full_backup import create_full_backup


pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="Linux-specific dirfd and renameat2 restore suite"
)


def make_source(tmp_path: Path) -> tuple[Path, Path, str]:
    database = tmp_path / "source.sqlite3"
    root = tmp_path / "evidence"
    root.mkdir()
    payload = b"evidence payload"
    digest = hashlib.sha256(payload).hexdigest()
    item = root / digest[:2] / f"{digest}.bin"
    item.parent.mkdir()
    item.write_bytes(payload)
    with sqlite3.connect(database) as connection:
        connection.execute("CREATE TABLE evidence (id TEXT, file_path TEXT, sha256 TEXT)")
        connection.execute("INSERT INTO evidence VALUES (?, ?, ?)", ("e-1", str(item), digest))
        connection.commit()
    return database, root, digest


def test_restore_rewrites_paths_and_publishes_new_tree(tmp_path: Path) -> None:
    database, root, digest = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    destination = tmp_path / "restored"
    create_full_backup(database, root, archive)

    assert restore_full_backup(archive, destination) == destination
    restored_file = destination / "evidence" / digest[:2] / f"{digest}.bin"
    assert restored_file.read_bytes() == b"evidence payload"
    with sqlite3.connect(destination / "database.sqlite3") as connection:
        row = connection.execute("SELECT file_path, sha256 FROM evidence WHERE id='e-1'").fetchone()
        assert row == (str(restored_file), digest)
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_existing_destination_is_never_replaced(tmp_path: Path) -> None:
    database, root, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    destination = tmp_path / "restored"
    destination.mkdir()
    marker = destination / "keep.txt"
    marker.write_text("keep", encoding="utf-8")
    create_full_backup(database, root, archive)

    with pytest.raises(BackupRestoreError):
        restore_full_backup(archive, destination)
    assert marker.read_text(encoding="utf-8") == "keep"


def test_invalid_archive_leaves_no_stage_or_destination(tmp_path: Path) -> None:
    archive = tmp_path / "bad.zip"
    destination = tmp_path / "restored"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("../escape", b"bad")
        bundle.writestr("manifest.json", b"{}")
    with pytest.raises(BackupRestoreIntegrityError):
        restore_full_backup(archive, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(".nubl-restore-*"))
    assert not (tmp_path.parent / "escape").exists()


def test_tampered_payload_is_rejected_before_destination_creation(tmp_path: Path) -> None:
    database, root, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    create_full_backup(database, root, archive)
    tampered = tmp_path / "tampered.zip"
    with zipfile.ZipFile(archive) as source, zipfile.ZipFile(tampered, "w") as output:
        for info in source.infolist():
            data = source.read(info.filename)
            if info.filename.startswith("evidence/"):
                data += b"tampered"
            output.writestr(info, data)
    destination = tmp_path / "restored"
    with pytest.raises(BackupRestoreIntegrityError):
        restore_full_backup(tampered, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(".nubl-restore-*"))


def test_destination_symlink_is_rejected(tmp_path: Path) -> None:
    database, root, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    create_full_backup(database, root, archive)
    target = tmp_path / "real"
    target.mkdir()
    link = tmp_path / "restored"
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(BackupRestoreError):
        restore_full_backup(archive, link)
    assert not (target / "database.sqlite3").exists()


def test_duplicate_members_remain_rejected(tmp_path: Path) -> None:
    database, root, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    create_full_backup(database, root, archive)
    duplicate = tmp_path / "duplicate.zip"
    with zipfile.ZipFile(archive) as source, zipfile.ZipFile(duplicate, "w") as output:
        for info in source.infolist():
            output.writestr(info, source.read(info.filename))
        output.writestr("manifest.json", source.read("manifest.json"))
    with pytest.raises(BackupRestoreIntegrityError, match="مكررة"):
        restore_full_backup(duplicate, tmp_path / "restored")


def test_symlinked_destination_parent_is_rejected(tmp_path: Path) -> None:
    database, root, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    create_full_backup(database, root, archive)
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    link_parent = tmp_path / "link-parent"
    try:
        link_parent.symlink_to(real_parent, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(BackupRestoreError):
        restore_full_backup(archive, link_parent / "restored")
    assert not (real_parent / "restored").exists()


def test_publish_failure_never_exposes_partial_destination(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database, root, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    destination = tmp_path / "restored"
    create_full_backup(database, root, archive)

    def fail_rename(parent_fd: int, source_name: str, destination_name: str) -> None:
        raise OSError("simulated publication failure")

    monkeypatch.setattr("nubl.core.backup_restore._rename_noreplace", fail_rename)
    with pytest.raises(BackupRestoreError):
        restore_full_backup(archive, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(".nubl-restore-*"))


def test_destination_created_after_check_is_rejected_without_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database, root, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    destination = tmp_path / "restored"
    create_full_backup(database, root, archive)
    original = __import__("nubl.core.backup_restore", fromlist=["_rename_noreplace"])._rename_noreplace

    def race(parent_fd: int, source_name: str, destination_name: str) -> None:
        destination.mkdir()
        (destination / "keep.txt").write_text("keep", encoding="utf-8")
        original(parent_fd, source_name, destination_name)

    monkeypatch.setattr("nubl.core.backup_restore._rename_noreplace", race)
    with pytest.raises(BackupRestoreError):
        restore_full_backup(archive, destination)
    assert (destination / "keep.txt").read_text(encoding="utf-8") == "keep"


def test_parent_replaced_by_symlink_after_check_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database, root, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    link_parent = tmp_path / "link-parent"
    link_parent.mkdir()
    destination = link_parent / "restored"
    create_full_backup(database, root, archive)
    original = __import__("nubl.core.backup_restore", fromlist=["_assert_parent_unchanged"])._assert_parent_unchanged

    def race(parent: Path, parent_fd: int, identity: tuple[int, int]) -> None:
        link_parent.rmdir()
        link_parent.symlink_to(outside, target_is_directory=True)
        original(parent, parent_fd, identity)

    monkeypatch.setattr("nubl.core.backup_restore._assert_parent_unchanged", race)
    with pytest.raises(BackupRestoreError):
        restore_full_backup(archive, destination)
    assert not (outside / "restored").exists()


def test_parent_replaced_after_publication_does_not_report_misleading_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database, root, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    parent = tmp_path / "parent"
    parent.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    destination = parent / "restored"
    create_full_backup(database, root, archive)
    original = __import__("nubl.core.backup_restore", fromlist=["_rename_noreplace"])._rename_noreplace

    def race(parent_fd: int, source_name: str, destination_name: str) -> None:
        original(parent_fd, source_name, destination_name)
        moved = tmp_path / "published-parent"
        parent.rename(moved)
        parent.symlink_to(outside, target_is_directory=True)

    monkeypatch.setattr("nubl.core.backup_restore._rename_noreplace", race)
    with pytest.raises(BackupRestoreError):
        restore_full_backup(archive, destination)
    assert (tmp_path / "published-parent" / "restored" / "database.sqlite3").exists()
    assert not (outside / "restored").exists()


def test_stage_file_creation_never_follows_preexisting_symlink(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (stage / "evidence").symlink_to(outside, target_is_directory=True)
    stage_fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        with pytest.raises(OSError):
            _open_stage_file(stage_fd, "evidence/payload.bin")
    finally:
        os.close(stage_fd)
    assert not (outside / "payload.bin").exists()


def test_stage_is_sealed_before_publication_race_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database, root, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    destination = tmp_path / "restored"
    outside = tmp_path / "outside"
    outside.mkdir()
    create_full_backup(database, root, archive)
    original = __import__("nubl.core.backup_restore", fromlist=["_rename_noreplace"])._rename_noreplace

    def race(parent_fd: int, source_name: str, destination_name: str) -> None:
        stage = Path(f"/proc/self/fd/{parent_fd}") / source_name
        try:
            (stage / "late-link").symlink_to(outside, target_is_directory=True)
        except OSError:
            pass
        original(parent_fd, source_name, destination_name)

    monkeypatch.setattr("nubl.core.backup_restore._rename_noreplace", race)
    assert restore_full_backup(archive, destination) == destination
    assert not (outside / "late-link").exists()


def test_non_linux_is_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    archive = tmp_path / "archive.zip"
    destination = tmp_path / "restored"
    monkeypatch.setattr("nubl.core.backup_restore.os.name", "nt")
    with pytest.raises(BackupRestoreError):
        restore_full_backup(archive, destination)


@pytest.mark.parametrize("name", ["CON", "report.", "trailing-space ", "aux.txt"])
def test_windows_reserved_or_nonportable_member_names_are_rejected(name: str) -> None:
    with pytest.raises(BackupRestoreIntegrityError):
        _validate_portable_component(name)
