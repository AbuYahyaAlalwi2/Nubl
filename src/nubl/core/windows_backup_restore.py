"""Windows-only restoration for Nubl full-backup archives.

This module is intentionally separate from the Linux dirfd implementation.  It
uses Windows file attributes and MoveFileExW rather than pretending that POSIX
no-follow or renameat2 semantics exist on Windows.  The archive format remains
integrity-bound, not authenticated.  The caller must provide an exclusive,
trusted destination parent and must not modify the archive during restore;
protection from an authorized same-user writer, a privileged actor, or power
loss is explicitly out of scope.

On non-Windows systems every restore attempt is rejected.  The Linux test
machine therefore cannot accidentally exercise a pathname fallback.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import hashlib
import ntpath
import os
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from . import backup_restore, full_backup


class WindowsBackupRestoreError(backup_restore.BackupRestoreError):
    """Expected failure while restoring on Windows."""


class WindowsBackupRestoreIntegrityError(
    full_backup.FullBackupIntegrityError, WindowsBackupRestoreError
):
    """The archive or its staged payload failed validation."""


_NOT_SUPPORTED = "استعادة Windows تتطلب Windows native؛ لا يوجد fallback آمن على هذا النظام"
_REPARSE = 0x400
_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
_ERROR_FILE_NOT_FOUND = 2
_ERROR_PATH_NOT_FOUND = 3
_MOVEFILE_WRITE_THROUGH = 0x8


def _require_windows() -> None:
    if os.name != "nt":
        raise WindowsBackupRestoreError(_NOT_SUPPORTED)
    if not hasattr(ctypes, "WinDLL"):
        raise WindowsBackupRestoreError("تعذر الوصول إلى Win32؛ رُفض التنفيذ")


def _win32() -> Any:
    _require_windows()
    # use_last_error=True is required for ctypes.get_last_error() to return the
    # error belonging to this call rather than a stale thread-local value.
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetFileAttributesW.restype = wintypes.DWORD
    kernel32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    kernel32.MoveFileExW.restype = wintypes.BOOL
    return kernel32


def _reject_reparse_components(path: Path, *, allow_missing_final: bool = False) -> None:
    """Reject existing junctions, symlinks and other reparse points.

    GetFileAttributesW reports FILE_ATTRIBUTE_REPARSE_POINT on the link itself
    and does not require resolving it.  Every component is checked, not only the
    final path.  A missing final component is allowed only for a new destination.
    """
    kernel32 = _win32()
    absolute = Path(os.path.abspath(os.fspath(path)))
    parts = absolute.parts
    current = Path(parts[0])
    for index, component in enumerate(parts[1:]):
        current /= component
        attrs = kernel32.GetFileAttributesW(str(current))
        if attrs == _INVALID_FILE_ATTRIBUTES:
            error = ctypes.get_last_error()
            if allow_missing_final and index == len(parts[1:]) - 1 and error in (
                _ERROR_FILE_NOT_FOUND,
                _ERROR_PATH_NOT_FOUND,
            ):
                return
            raise WindowsBackupRestoreError("تعذر فحص مكوّن مسار Windows")
        if attrs & _REPARSE:
            raise WindowsBackupRestoreError("reparse point غير مسموح في مسار Windows")


def _validate_windows_member_name(name: str) -> None:
    if not isinstance(name, str) or not name or "\\" in name:
        raise WindowsBackupRestoreIntegrityError("مسار عضو الأرشيف غير صالح على Windows")
    if name.startswith("/") or ntpath.splitdrive(name)[0]:
        raise WindowsBackupRestoreIntegrityError("مسار عضو الأرشيف غير صالح على Windows")
    for component in name.split("/"):
        try:
            backup_restore._validate_portable_component(component)
        except backup_restore.BackupRestoreIntegrityError as exc:
            raise WindowsBackupRestoreIntegrityError(str(exc)) from exc


def _validate_windows_destination_name(name: str) -> None:
    """Validate the final destination component under portable Win32 rules.

    ``Path.name`` does not validate Windows semantics when tests run on POSIX,
    and Win32 treats a colon in a final component as an alternate data stream.
    Reuse the strict portable component validator so reserved DOS names,
    trailing spaces/dots, control characters, and ADS syntax are rejected
    before any native existence or reparse-point check.
    """
    if not isinstance(name, str) or not name:
        raise WindowsBackupRestoreError("اسم وجهة Windows غير صالح")
    try:
        backup_restore._validate_portable_component(name)
    except backup_restore.BackupRestoreIntegrityError as exc:
        raise WindowsBackupRestoreError("اسم وجهة Windows غير صالح") from exc


def _validate_archive_names(archive: Path) -> None:
    try:
        with zipfile.ZipFile(archive, "r") as bundle:
            for info in bundle.infolist():
                _validate_windows_member_name(info.filename)
    except zipfile.BadZipFile as exc:
        raise WindowsBackupRestoreIntegrityError("الأرشيف ليس ZIP صالحاً") from exc


def _windows_regular_file(path: Path) -> None:
    """Require a staged path to be a non-reparse regular file."""
    _reject_reparse_components(path)
    try:
        info = path.stat()
    except OSError as exc:
        raise WindowsBackupRestoreIntegrityError("تعذر فحص ملف Windows المستخرج") from exc
    if not path.is_file() or not stat.S_ISREG(info.st_mode):
        raise WindowsBackupRestoreIntegrityError("عضو الأرشيف المستخرج ليس ملفاً عادياً")


def _windows_stage_file(stage: Path, member: str) -> Path:
    """Create one member below an exclusive trusted stage without POSIX APIs."""
    components = member.split("/")
    current = stage
    for component in components[:-1]:
        candidate = current / component
        try:
            candidate.mkdir()
        except FileExistsError:
            pass
        _reject_reparse_components(candidate)
        if not candidate.is_dir():
            raise WindowsBackupRestoreIntegrityError("مسار عضو الأرشيف يمر عبر ملف")
        current = candidate
    output = current / components[-1]
    _reject_reparse_components(current)
    try:
        with output.open("xb"):
            pass
    except FileExistsError as exc:
        raise WindowsBackupRestoreIntegrityError("عضو الأرشيف مكرر أثناء الاستخراج") from exc
    _windows_regular_file(output)
    return output


def _extract_staged_windows(
    archive: Path, stage: Path, manifest: dict[str, Any]
) -> Path:
    """Extract into a new trusted Windows stage, independently of Linux dirfds.

    The caller owns an exclusive ``stage`` below an exclusive trusted parent.
    Every member is validated before creation, and every created component is
    checked for reparse points.  This is intentionally not a generic pathname
    security primitive: same-user concurrent mutation, privileged actors, and
    power loss remain outside the contract.
    """
    files = manifest.get("files")
    db = manifest.get("database")
    if not isinstance(files, list) or not isinstance(db, dict):
        raise WindowsBackupRestoreIntegrityError("بيان الأرشيف غير صالح")
    try:
        expected: dict[str, tuple[str, int]] = {
            full_backup._DB_MEMBER: (str(db["sha256"]), int(db["bytes"]))
        }
        for entry in files:
            if not isinstance(entry, dict) or not isinstance(entry.get("member"), str):
                raise WindowsBackupRestoreIntegrityError("مرجع ملف دليل غير صالح")
            member = entry["member"]
            _validate_windows_member_name(member)
            expected[member] = (str(entry["sha256"]), int(entry["bytes"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise WindowsBackupRestoreIntegrityError("بيان الأرشيف غير صالح") from exc

    _reject_reparse_components(stage)
    try:
        with zipfile.ZipFile(archive, "r") as bundle:
            infos = {info.filename: info for info in bundle.infolist()}
            if set(infos) != set(expected) | {full_backup._MANIFEST_MEMBER}:
                raise WindowsBackupRestoreIntegrityError("أعضاء الأرشيف لا تطابق البيان")
            _validate_archive_names(archive)
            for member, (expected_digest, expected_size) in expected.items():
                info = infos[member]
                full_backup._validate_member(info)
                output = _windows_stage_file(stage, member)
                digest = hashlib.sha256()
                size = 0
                try:
                    with bundle.open(info) as source, output.open("wb") as destination:
                        for chunk in iter(lambda: source.read(1024 * 1024), b""):
                            size += len(chunk)
                            digest.update(chunk)
                            destination.write(chunk)
                except (OSError, zipfile.BadZipFile) as exc:
                    raise WindowsBackupRestoreIntegrityError("تعذر قراءة عضو الأرشيف") from exc
                if size != expected_size or digest.hexdigest() != expected_digest:
                    raise WindowsBackupRestoreIntegrityError("تغير عضو الأرشيف أثناء الاسترجاع")
                _windows_regular_file(output)
    except zipfile.BadZipFile as exc:
        raise WindowsBackupRestoreIntegrityError("الأرشيف ليس ZIP صالحاً") from exc
    return stage / full_backup._DB_MEMBER


def _best_effort_windows_cleanup(path: Path | None) -> None:
    """Cleanup must never replace the restore result or the original error."""
    if path is None:
        return
    try:
        backup_restore._unseal_stage_for_cleanup(path)
        shutil.rmtree(path, ignore_errors=True)
    except OSError:
        # A failed cleanup is safer than reporting a false restore failure.  The
        # trusted-parent contract lets an operator remove the leftover later.
        pass


def _copy_archive_snapshot(archive: Path, stage_parent: Path) -> Path:
    """Copy the source once into the restore staging area.

    The source is rejected if any existing component is a reparse point.  The
    source is opened only after that native check; concurrent modification by a
    caller is outside this API's stated threat model and is detected by the
    exporter-style digest checks on the snapshot.
    """
    _reject_reparse_components(archive)
    fd, raw = tempfile.mkstemp(prefix=".nubl-archive-", suffix=".zip", dir=stage_parent)
    snapshot = Path(raw)
    try:
        with os.fdopen(fd, "wb") as output, archive.open("rb") as source:
            shutil.copyfileobj(source, output, 1024 * 1024)
        return snapshot
    except BaseException:
        snapshot.unlink(missing_ok=True)
        raise


def _publish_no_replace(stage: Path, destination: Path) -> None:
    """Atomically publish a complete tree without replacing destination."""
    kernel32 = _win32()
    # Without MOVEFILE_REPLACE_EXISTING, an existing destination is not replaced.
    if not kernel32.MoveFileExW(
        str(stage), str(destination), _MOVEFILE_WRITE_THROUGH
    ):
        error = ctypes.get_last_error()
        if error in (183, 80):  # ERROR_ALREADY_EXISTS / ERROR_FILE_EXISTS
            raise WindowsBackupRestoreError("مجلد الوجهة أُنشئ أثناء الاسترجاع")
        raise WindowsBackupRestoreError("تعذر النشر الذري دون استبدال الوجهة")


def restore_full_backup_windows(
    archive_path: str | os.PathLike[str], destination: str | os.PathLike[str]
) -> Path:
    """Restore a full backup into a new Windows directory.

    Contract: ``destination`` must not exist; its parent must be an existing,
    trusted, exclusive directory.  All temporary writes (including the archive
    snapshot) stay in that parent.  Cleanup is best-effort and never replaces
    the restore result or original error; an operator may need to remove a
    leftover under the trusted parent.  No destination file is overwritten.
    This function is intentionally unavailable on Linux.
    """
    _require_windows()
    archive = Path(archive_path).expanduser()
    destination_path = Path(destination).expanduser()
    if not archive.is_file() or archive.is_symlink():
        raise WindowsBackupRestoreError("الأرشيف غير موجود أو ليس ملفاً عادياً")
    if destination_path.exists() or not destination_path.name:
        raise WindowsBackupRestoreError("مجلد الوجهة يجب أن يكون جديداً")
    _validate_windows_destination_name(destination_path.name)
    parent = destination_path.parent
    if not parent.is_dir():
        raise WindowsBackupRestoreError("مجلد أب الوجهة غير موجود")
    _reject_reparse_components(parent)
    _reject_reparse_components(destination_path, allow_missing_final=True)

    stage: Path | None = None
    snapshot: Path | None = None
    try:
        stage = Path(tempfile.mkdtemp(prefix=".nubl-restore-", dir=parent))
        snapshot = _copy_archive_snapshot(archive, parent)
        _validate_archive_names(snapshot)
        # inspect_full_backup performs all format, size, digest, SQLite and
        # manifest/reference checks. Its temporary DB is also inside parent.
        full_backup.inspect_full_backup(snapshot)
        with zipfile.ZipFile(snapshot, "r") as bundle:
            manifest = backup_restore._read_manifest(bundle)
        database = _extract_staged_windows(snapshot, stage, manifest)
        backup_restore._rewrite_database_paths(database, destination_path, manifest)
        backup_restore._seal_stage(stage)
        _publish_no_replace(stage, destination_path)
        stage = None
        return destination_path
    except (full_backup.FullBackupError, backup_restore.BackupRestoreError) as exc:
        if isinstance(exc, WindowsBackupRestoreError):
            raise
        raise WindowsBackupRestoreIntegrityError(str(exc)) from exc
    except (OSError, zipfile.BadZipFile) as exc:
        raise WindowsBackupRestoreError("تعذر استرجاع النسخة على Windows") from exc
    finally:
        if snapshot is not None:
            try:
                snapshot.unlink(missing_ok=True)
            except OSError:
                pass
        if stage is not None:
            _best_effort_windows_cleanup(stage)


restore_backup = restore_full_backup_windows
restore_full_backup = restore_full_backup_windows
