"""Defensive restoration of :mod:`nubl.core.full_backup` archives.

This module deliberately does not modify the exporter or the UI.  Restoration is
only accepted into a new directory.  On Linux, the archive is inspected before
output is created, payloads are staged on the destination filesystem using
dirfd-relative no-follow opens, and publication uses a pinned parent dirfd plus
``renameat2(RENAME_NOREPLACE)``.
Other platforms are rejected rather than using an unsafe fallback.

The archive format is integrity-bound, not authenticated.  Callers must prevent
writes to the archive.  The destination parent must be an exclusive, trusted
directory for the duration of restore; this code cannot prevent another process
with the same UID from modifying or renaming that parent.  This code does not
claim protection against a privileged actor, power loss, or a self-consistent
malicious archive.
"""
from __future__ import annotations

import hashlib
import ctypes
import errno
import json
import ntpath
import os
import shutil
import sqlite3
import stat
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from . import full_backup


class BackupRestoreError(full_backup.FullBackupError):
    """Expected failure while restoring a full backup."""


class BackupRestoreIntegrityError(full_backup.FullBackupIntegrityError, BackupRestoreError):
    """The archive or its restored SQLite payload failed validation."""


def _digest_stream(stream: Any, output: Any | None = None) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        size += len(chunk)
        digest.update(chunk)
        if output is not None:
            output.write(chunk)
    return digest.hexdigest(), size


def _reject_reparse_or_symlink(path: Path, *, allow_missing_final: bool = False) -> None:
    """Reject every existing component without resolving through it.

    ``Path.resolve`` is deliberately not used here: it turns a symlinked parent
    into an apparently safe path.  Windows reparse-point inspection is not
    portable enough for this module, so restore is explicitly refused there.
    """
    if os.name == "nt":
        raise BackupRestoreError("استعادة النسخ غير مدعومة على Windows دون فحص reparse أصلي")
    current = Path(path.anchor) if path.anchor else Path()
    parts = path.parts[1:] if path.anchor else path.parts
    for index, part in enumerate(parts):
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if allow_missing_final and index == len(parts) - 1:
                return
            raise BackupRestoreError("مكوّن مسار غير موجود")
        except OSError as exc:
            raise BackupRestoreError("تعذر فحص مكوّن مسار") from exc
        if stat.S_ISLNK(info.st_mode):
            raise BackupRestoreError("مكوّن مسار رمزي غير مسموح")


def _safe_destination(path: str | os.PathLike[str]) -> tuple[Path, Path]:
    destination = Path(path).expanduser()
    if not destination.name or destination in (Path("."), Path("..")):
        raise BackupRestoreError("مجلد الوجهة غير صالح")
    _reject_reparse_or_symlink(destination, allow_missing_final=True)
    parent = destination.parent
    if not parent.is_dir() or destination.exists() or destination.is_symlink():
        raise BackupRestoreError("مجلد أب الوجهة غير صالح")
    return destination, parent


def _open_destination_parent(parent: Path) -> tuple[int, tuple[int, int]]:
    """Open every parent component without following symlinks (Linux only)."""
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise BackupRestoreError("استعادة النسخ تتطلب Linux مع dirfd آمن")
    absolute = parent if parent.is_absolute() else Path.cwd() / parent
    components = [part for part in absolute.parts if part not in ("", "/", ".")]
    fd = os.open("/" if absolute.is_absolute() else ".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for component in components:
            if component == "..":
                raise BackupRestoreError("مكوّن مسار غير آمن")
            next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        info = os.fstat(fd)
        return fd, (info.st_dev, info.st_ino)
    except BaseException:
        os.close(fd)
        raise


def _assert_parent_unchanged(parent: Path, parent_fd: int, identity: tuple[int, int]) -> None:
    """Reject a parent replaced after opening, including replacement by symlink."""
    info = os.fstat(parent_fd)
    if (info.st_dev, info.st_ino) != identity:
        raise BackupRestoreError("تغير مجلد أب الوجهة أثناء الاسترجاع")
    try:
        current = parent.lstat()
    except OSError as exc:
        raise BackupRestoreError("تغير مجلد أب الوجهة أثناء الاسترجاع") from exc
    if stat.S_ISLNK(current.st_mode) or (current.st_dev, current.st_ino) != identity:
        raise BackupRestoreError("تغير مجلد أب الوجهة أثناء الاسترجاع")


def _rename_noreplace(parent_fd: int, source_name: str, destination_name: str) -> None:
    """Use Linux renameat2(RENAME_NOREPLACE); never silently fall back."""
    if os.name != "posix" or not hasattr(os, "O_DIRECTORY"):
        raise BackupRestoreError("استعادة النسخ تتطلب Linux مع renameat2")
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = getattr(libc, "renameat2", None)
    if renameat2 is None:
        raise BackupRestoreError("renameat2 غير مدعوم؛ رُفض النشر الآمن")
    renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    renameat2.restype = ctypes.c_int
    result = renameat2(parent_fd, os.fsencode(source_name), parent_fd, os.fsencode(destination_name), 1)
    if result != 0:
        error = ctypes.get_errno()
        if error in (errno.ENOSYS, errno.EINVAL):
            raise BackupRestoreError("renameat2 غير مدعوم؛ رُفض النشر الآمن")
        if error == errno.EEXIST:
            raise BackupRestoreError("مجلد الوجهة أُنشئ أثناء الاسترجاع")
        raise OSError(error, os.strerror(error))


def _validate_portable_component(component: str) -> None:
    """Reject names which cannot be represented safely on Windows."""
    if not component or component in (".", "..") or component[-1] in (" ", "."):
        raise BackupRestoreIntegrityError("اسم عضو غير صالح على Windows")
    if any(ord(char) < 32 or char in '<>:"/\\|?*' for char in component):
        raise BackupRestoreIntegrityError("اسم عضو غير صالح على Windows")
    stem = component.split(".", 1)[0].casefold()
    if stem in {"con", "prn", "aux", "nul"} or (len(stem) == 4 and stem[:3] in {"com", "lpt"} and stem[3].isdigit()):
        raise BackupRestoreIntegrityError("اسم عضو محجوز على Windows")


def _validate_archive_member_name(name: str) -> None:
    if not name or "\\" in name or ntpath.isabs(name) or ntpath.splitdrive(name)[0]:
        raise BackupRestoreIntegrityError("مسار عضو الأرشيف غير صالح")
    for component in name.split("/"):
        _validate_portable_component(component)


def _validate_archive_member_set(names: set[str]) -> None:
    folded = {name.casefold() for name in names}
    if len(folded) != len(names):
        raise BackupRestoreIntegrityError("أسماء أعضاء الأرشيف تتصادم على Windows")


def _snapshot_archive(archive: Path, parent_fd: int) -> Path:
    """Copy the input once; inspection and extraction then use that snapshot."""
    source_fd: int | None = None
    try:
        # Open the source without following a final symlink.  Copying from the
        # pathname after lstat() would leave a redirect window before the copy
        # (and checking the pathname again cannot close that window).
        source_fd = os.open(
            archive,
            os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0),
        )
        before = os.fstat(source_fd)
        if not stat.S_ISREG(before.st_mode):
            raise BackupRestoreError("الأرشيف غير موجود أو ليس ملفاً عادياً")
        fd, name = tempfile.mkstemp(
            prefix=".nubl-archive-", suffix=".zip", dir=f"/proc/self/fd/{parent_fd}"
        )
        snapshot = Path(name)
        try:
            with os.fdopen(fd, "wb") as output, os.fdopen(source_fd, "rb") as source:
                source_fd = None
                shutil.copyfileobj(source, output, 1024 * 1024)
                after = os.fstat(source.fileno())
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise BackupRestoreError("تغير الأرشيف أثناء نسخه")
            return snapshot
        except BaseException:
            snapshot.unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise BackupRestoreError("تعذر أخذ لقطة للأرشيف") from exc
    finally:
        if source_fd is not None:
            os.close(source_fd)


def _read_manifest(bundle: zipfile.ZipFile) -> dict[str, Any]:
    try:
        raw = bundle.read(full_backup._MANIFEST_MEMBER)
        manifest = json.loads(raw.decode("utf-8"))
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
        raise BackupRestoreIntegrityError("بيان الأرشيف غير صالح") from exc
    if not isinstance(manifest, dict):
        raise BackupRestoreIntegrityError("بيان الأرشيف غير صالح")
    return manifest


def _open_stage_file(stage_fd: int, member: str) -> int:
    """Create a regular staged file without traversing symlinks.

    This is safe against replacement between member validation and file
    creation when the stage directory is exclusive/trusted.  A same-UID actor
    can still modify an already-open directory, which is deliberately outside
    this module's threat model.
    """
    required = ("O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC")
    if not all(hasattr(os, attr) for attr in required):
        raise BackupRestoreError("استعادة النسخ تتطلب دعم no-follow في Linux")
    components = member.split("/")
    current_fd = os.dup(stage_fd)
    try:
        for component in components[:-1]:
            try:
                os.mkdir(component, 0o700, dir_fd=current_fd)
            except FileExistsError:
                pass
            next_fd = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=current_fd,
            )
            os.close(current_fd)
            current_fd = next_fd
        return os.open(
            components[-1],
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=current_fd,
        )
    finally:
        os.close(current_fd)


def _extract_staged(archive: Path, stage: Path, stage_fd: int, manifest: dict[str, Any]) -> Path:
    """Extract validated members into ``stage`` and return the staged DB path."""
    files = manifest.get("files")
    db = manifest.get("database")
    if not isinstance(files, list) or not isinstance(db, dict):
        raise BackupRestoreIntegrityError("بيان الأرشيف غير صالح")
    expected: dict[str, tuple[str, int]] = {
        full_backup._DB_MEMBER: (str(db["sha256"]), int(db["bytes"]))
    }
    for entry in files:
        if not isinstance(entry, dict):
            raise BackupRestoreIntegrityError("مرجع ملف دليل غير صالح")
        member = entry.get("member")
        if not isinstance(member, str):
            raise BackupRestoreIntegrityError("مرجع ملف دليل غير صالح")
        _validate_archive_member_name(member)
        expected[member] = (str(entry["sha256"]), int(entry["bytes"]))

    with zipfile.ZipFile(archive, "r") as bundle:
        # inspect_full_backup performed all structural checks. Re-check the
        # exact member set here before opening any payload for extraction.
        infos = {info.filename: info for info in bundle.infolist()}
        if set(infos) != set(expected) | {full_backup._MANIFEST_MEMBER}:
            raise BackupRestoreIntegrityError("أعضاء الأرشيف لا تطابق البيان")
        _validate_archive_member_set(set(infos))
        for member, (expected_digest, expected_size) in expected.items():
            _validate_archive_member_name(member)
            info = infos[member]
            full_backup._validate_member(info)
            output_fd = _open_stage_file(stage_fd, member)
            with bundle.open(info) as source, os.fdopen(output_fd, "wb") as output:
                digest, size = _digest_stream(source, output)
            if size != expected_size or digest != expected_digest:
                raise BackupRestoreIntegrityError("تغير عضو الأرشيف أثناء الاسترجاع")
    return stage / full_backup._DB_MEMBER


def _rewrite_database_paths(database: Path, destination: Path, manifest: dict[str, Any]) -> None:
    """Bind restored evidence rows to files under the new destination."""
    evidence = manifest.get("evidence")
    if not isinstance(evidence, list):
        raise BackupRestoreIntegrityError("سجلات الأدلة في البيان غير صالحة")
    by_id: dict[str, str] = {}
    for item in evidence:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not isinstance(item.get("file"), str):
            raise BackupRestoreIntegrityError("سجلات الأدلة في البيان غير صالحة")
        raw_file = item["file"]
        if "\\" in raw_file or ntpath.isabs(raw_file) or ntpath.splitdrive(raw_file)[0]:
            raise BackupRestoreIntegrityError("مسار دليل غير آمن")
        relative = Path(raw_file)
        if (relative.is_absolute() or not relative.parts or ".." in relative.parts
                or "" in relative.parts or any(part in (".",) for part in relative.parts)):
            raise BackupRestoreIntegrityError("مسار دليل غير آمن")
        for part in relative.parts:
            _validate_portable_component(part)
        if item["id"] in by_id:
            raise BackupRestoreIntegrityError("سجلات الأدلة في البيان مكررة")
        by_id[item["id"]] = str(destination / full_backup._EVIDENCE_PREFIX / relative)

    connection = sqlite3.connect(str(database))
    try:
        with connection:
            rows = connection.execute("SELECT id FROM evidence").fetchall()
            if len(rows) != len(by_id) or {str(row[0]) for row in rows} != set(by_id):
                raise BackupRestoreIntegrityError("سجلات الأدلة لا تطابق قاعدة البيانات")
            for row in rows:
                connection.execute("UPDATE evidence SET file_path=? WHERE id=?", (by_id[str(row[0])], row[0]))
            if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise BackupRestoreIntegrityError("قاعدة البيانات المستعادة تالفة")
    except sqlite3.Error as exc:
        raise BackupRestoreIntegrityError("تعذر تحديث قاعدة البيانات المستعادة") from exc
    finally:
        connection.close()


def _publish_without_replace(
    stage: Path, destination: Path, parent_fd: int, parent_identity: tuple[int, int]
) -> None:
    """Atomically publish a complete tree; never expose a partial destination."""
    try:
        for source in sorted(stage.rglob("*")):
            relative = source.relative_to(stage)
            target = destination / relative
            if source.is_symlink() or (not source.is_file() and not source.is_dir()):
                raise BackupRestoreIntegrityError("المنطقة المؤقتة تحتوي نوع ملف غير صالح")
            _validate_archive_member_name(relative.as_posix())
        _assert_parent_unchanged(destination.parent, parent_fd, parent_identity)
        _rename_noreplace(parent_fd, stage.name, destination.name)
        # The dirfd pins where publication happened, but the returned Path is
        # pathname-based.  Refuse to report success if its parent was replaced
        # during publication; otherwise callers could be handed a path that
        # resolves somewhere different from the tree just published.
        _assert_parent_unchanged(destination.parent, parent_fd, parent_identity)
    except (OSError, BackupRestoreError) as exc:
        if isinstance(exc, BackupRestoreError):
            raise
        raise BackupRestoreError("تعذر نشر الاسترجاع الذري دون استبدال") from exc


def _seal_stage(stage: Path) -> None:
    """Make the staged tree non-writable before its final validation."""
    for path in sorted(stage.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        if path.is_dir() and not path.is_symlink():
            path.chmod(0o500)
        elif path.is_file() and not path.is_symlink():
            path.chmod(0o400)
    stage.chmod(0o500)


def _unseal_stage_for_cleanup(stage: Path) -> None:
    """Restore owner write permission solely so failed restores can be removed."""
    for path in sorted(stage.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        try:
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o700)
            elif path.is_file() and not path.is_symlink():
                path.chmod(0o600)
        except OSError:
            pass
    try:
        stage.chmod(0o700)
    except OSError:
        pass


def restore_full_backup(
    archive_path: str | os.PathLike[str], destination: str | os.PathLike[str]
) -> Path:
    """Restore a full-backup ZIP into a new directory and return that directory.

    The destination is never replaced. Existing destinations, symlinks, unsafe
    members, duplicate members, digest mismatches, oversized payloads, invalid
    SQLite, and evidence/database reference mismatches are rejected before
    publication. The source archive is not authenticated and must not be
    concurrently modified by the caller.
    """
    archive = Path(archive_path).expanduser()
    if os.name != "posix":
        raise BackupRestoreError("استعادة النسخ مدعومة على Linux فقط")
    if not archive.is_file() or archive.is_symlink():
        raise BackupRestoreError("الأرشيف غير موجود أو ليس ملفاً عادياً")
    destination_path, parent = _safe_destination(destination)
    parent_fd, parent_identity = _open_destination_parent(parent)
    snapshot: Path | None = None
    try:
        snapshot = _snapshot_archive(archive, parent_fd)
        # Both operations use the same immutable-in-this-operation snapshot.
        report = full_backup.inspect_full_backup(snapshot)
        del report
        with zipfile.ZipFile(snapshot, "r") as bundle:
            manifest = _read_manifest(bundle)
        stage = Path(tempfile.mkdtemp(prefix=".nubl-restore-", dir=f"/proc/self/fd/{parent_fd}"))
        stage_fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            database = _extract_staged(snapshot, stage, stage_fd, manifest)
            expected_db = manifest["database"]
            if database.stat().st_size != expected_db["bytes"]:
                raise BackupRestoreIntegrityError("حجم قاعدة البيانات لا يطابق البيان")
            with sqlite3.connect(str(database)) as connection:
                if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise BackupRestoreIntegrityError("قاعدة البيانات داخل الأرشيف تالفة")
            _rewrite_database_paths(database, destination_path, manifest)
            _seal_stage(stage)
            _publish_without_replace(stage, destination_path, parent_fd, parent_identity)
            return destination_path
        finally:
            os.close(stage_fd)
            # Cleanup is pathname-based after the stage fd is closed.  Do
            # not follow a parent that changed during publication; a
            # leaked old stage is safer than chmod/rmtree in a new tree.
            try:
                _assert_parent_unchanged(parent, parent_fd, parent_identity)
            except BackupRestoreError:
                pass
            else:
                _unseal_stage_for_cleanup(stage)
                shutil.rmtree(stage, ignore_errors=True)
    except full_backup.FullBackupIntegrityError as exc:
        raise BackupRestoreIntegrityError(str(exc)) from exc
    except full_backup.FullBackupError as exc:
        raise BackupRestoreError(str(exc)) from exc
    except (zipfile.BadZipFile, OSError, sqlite3.Error) as exc:
        if isinstance(exc, BackupRestoreError):
            raise
        raise BackupRestoreError("تعذر استرجاع النسخة الكاملة") from exc
    finally:
        if snapshot is not None:
            snapshot.unlink(missing_ok=True)
        os.close(parent_fd)


restore_backup = restore_full_backup
