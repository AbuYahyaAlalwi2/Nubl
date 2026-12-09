from __future__ import annotations

import errno
import hashlib
import os
import sqlite3
import zipfile
from pathlib import Path

import pytest

from nubl.core.full_backup import create_full_backup
from nubl.core.windows_backup_restore import (
    WindowsBackupRestoreError,
    WindowsBackupRestoreIntegrityError,
    _validate_archive_names,
    _validate_windows_destination_name,
    _validate_windows_member_name,
    restore_full_backup_windows,
)


native_windows = pytest.mark.skipif(
    os.name != "nt", reason="Windows native APIs are required"
)


def _make_export_source(tmp_path: Path) -> tuple[Path, Path, Path, str]:
    database = tmp_path / "nubl.sqlite3"
    evidence_root = tmp_path / "evidence"
    evidence_root.mkdir()
    content = b"Windows native restore evidence"
    digest = hashlib.sha256(content).hexdigest()
    evidence_file = evidence_root / digest[:2] / f"{digest}.bin"
    evidence_file.parent.mkdir()
    evidence_file.write_bytes(content)
    with sqlite3.connect(database) as connection:
        connection.execute("CREATE TABLE evidence (id TEXT, file_path TEXT, sha256 TEXT)")
        connection.execute(
            "INSERT INTO evidence VALUES (?, ?, ?)",
            ("one", str(evidence_file), digest),
        )
        connection.commit()
    return database, evidence_root, evidence_file, digest


def _export_archive(tmp_path: Path) -> tuple[Path, Path, Path, str]:
    database, evidence_root, evidence_file, digest = _make_export_source(tmp_path)
    archive = tmp_path / "full.zip"
    assert create_full_backup(database, evidence_root, archive) == archive
    return archive, evidence_root, evidence_file, digest


def _assert_no_restore_temporary_files(parent: Path) -> None:
    assert not list(parent.glob(".nubl-restore-*"))
    assert not list(parent.glob(".nubl-archive-*.zip"))
    assert not list(parent.glob(".nubl-inspect-*.sqlite3"))


def test_windows_restore_is_fail_closed_off_windows(tmp_path: Path) -> None:
    # This test is intentionally not platform-marked: the public contract must
    # reject Linux rather than silently selecting a pathname fallback.
    archive = tmp_path / "archive.zip"
    archive.write_bytes(b"not used")
    if os.name != "nt":
        with pytest.raises(WindowsBackupRestoreError, match="native|fallback"):
            restore_full_backup_windows(archive, tmp_path / "restored")


def test_windows_member_names_reject_reparse_sensitive_and_reserved_forms() -> None:
    for name in ("../escape", r"evidence\\escape", "C:/escape", "evidence/CON.txt", "evidence/report."):
        with pytest.raises(WindowsBackupRestoreIntegrityError):
            _validate_windows_member_name(name)


@pytest.mark.parametrize(
    "name",
    (
        "CON",
        "NUL.txt",
        "COM1.log",
        "report ",
        "report.",
        "backup:stream",
    ),
)
def test_windows_destination_name_rejects_portable_win32_unsafe_forms(name: str) -> None:
    with pytest.raises(WindowsBackupRestoreError, match="اسم وجهة"):
        _validate_windows_destination_name(name)


def test_windows_archive_name_preflight_reads_only_and_rejects_bad_member(tmp_path: Path) -> None:
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("evidence/ok.bin", b"x")
        bundle.writestr("evidence/../escape.bin", b"x")
    with pytest.raises(WindowsBackupRestoreIntegrityError):
        _validate_archive_names(archive)
    assert not (tmp_path / "escape.bin").exists()


def test_windows_module_does_not_expose_linux_restore_fallback() -> None:
    import nubl.core.windows_backup_restore as module

    assert module.restore_backup is restore_full_backup_windows
    assert "backup_restore" in module.__dict__
    assert os.name != "nt" or callable(module._publish_no_replace)



@native_windows
def test_windows_native_export_and_restore_round_trip(tmp_path: Path) -> None:
    archive, _, _, digest = _export_archive(tmp_path)
    destination = tmp_path / "restored"

    result = restore_full_backup_windows(archive, destination)

    assert result == destination
    restored_file = destination / "evidence" / digest[:2] / f"{digest}.bin"
    assert restored_file.read_bytes() == b"Windows native restore evidence"
    with sqlite3.connect(destination / "database.sqlite3") as connection:
        rows = connection.execute("SELECT id, file_path, sha256 FROM evidence").fetchall()
    assert rows == [("one", str(restored_file), digest)]
    assert archive.is_file()
    _assert_no_restore_temporary_files(tmp_path)


@native_windows
def test_windows_restore_does_not_call_linux_dirfd_extractor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive, _, _, digest = _export_archive(tmp_path)
    destination = tmp_path / "restored"

    def linux_only(*args: object, **kwargs: object) -> Path:
        raise AssertionError("Windows restore called the Linux dirfd extractor")

    monkeypatch.setattr("nubl.core.backup_restore._extract_staged", linux_only)
    assert restore_full_backup_windows(archive, destination) == destination
    assert (destination / "evidence" / digest[:2] / f"{digest}.bin").is_file()
    _assert_no_restore_temporary_files(tmp_path)


@native_windows
def test_windows_restore_never_overwrites_existing_destination(tmp_path: Path) -> None:
    archive, _, _, _ = _export_archive(tmp_path)
    destination = tmp_path / "restored"
    destination.mkdir()
    sentinel = destination / "sentinel.txt"
    sentinel.write_bytes(b"keep")

    with pytest.raises(WindowsBackupRestoreError, match="جديد"):
        restore_full_backup_windows(archive, destination)

    assert sentinel.read_bytes() == b"keep"
    _assert_no_restore_temporary_files(tmp_path)


@native_windows
def test_windows_restore_rejects_existing_file_destination(tmp_path: Path) -> None:
    archive, _, _, _ = _export_archive(tmp_path)
    destination = tmp_path / "restored-file"
    destination.write_bytes(b"keep")

    with pytest.raises(WindowsBackupRestoreError, match="جديد"):
        restore_full_backup_windows(archive, destination)

    assert destination.read_bytes() == b"keep"
    _assert_no_restore_temporary_files(tmp_path)


@native_windows
def test_windows_restore_failure_cleans_stage_snapshot_and_destination(tmp_path: Path) -> None:
    archive, _, _, _ = _export_archive(tmp_path)
    # Keep the exporter-produced path, then make the input invalid so failure
    # exercises snapshot, staging, inspection, and finally cleanup.
    archive.write_bytes(b"not a zip")
    destination = tmp_path / "failed-restore"

    with pytest.raises(WindowsBackupRestoreIntegrityError):
        restore_full_backup_windows(archive, destination)

    assert not destination.exists()
    _assert_no_restore_temporary_files(tmp_path)


@native_windows
def test_windows_reparse_parent_is_rejected_without_writing_destination(tmp_path: Path) -> None:
    archive, _, _, _ = _export_archive(tmp_path)
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    linked_parent = tmp_path / "linked-parent"
    try:
        os.symlink(real_parent, linked_parent, target_is_directory=True)
    except OSError as exc:
        winerror = getattr(exc, "winerror", None)
        if winerror in (5, 1314) or exc.errno in (errno.EACCES, errno.EPERM):
            pytest.skip("creating a Windows reparse point requires unavailable privilege")
        raise

    with pytest.raises(WindowsBackupRestoreError, match="reparse"):
        restore_full_backup_windows(archive, linked_parent / "restored")

    assert not (real_parent / "restored").exists()
    _assert_no_restore_temporary_files(tmp_path)
