"""Local, offline SQLite backups for Nubl.

The module deliberately has no network access, credential handling, or logging.
Backups are ZIP archives containing one SQLite database and a JSON manifest.  A
backup is made with SQLite's online backup API, so a source database in WAL
mode is copied as a consistent snapshot without copying ``-wal`` or ``-shm``
sidecars.

Restoration is intentionally conservative: the archive format and every member
name are validated, the SHA-256 digest is checked before SQLite opens the
payload, and the destination must not already exist.  Restores are staged in a
new temporary file and atomically installed, avoiding partial destination
files.  This module does not restore evidence files or any application data
outside the SQLite database.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import zipfile
from pathlib import Path
from typing import Any

_ARCHIVE_VERSION = 1
_DB_MEMBER = "database.sqlite3"
_MANIFEST_MEMBER = "manifest.json"
_MAX_DB_BYTES = 2 * 1024 * 1024 * 1024
_MAX_MANIFEST_BYTES = 64 * 1024


class BackupError(Exception):
    """Base class for expected backup and restoration failures."""


class BackupIntegrityError(BackupError):
    """Raised when a backup archive or SQLite payload fails validation."""


class RestoreDestinationError(BackupError):
    """Raised when restoring would overwrite existing or live database data."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _source_connection(source: Any) -> tuple[sqlite3.Connection, bool]:
    """Return a connection and whether this function owns it.

    ``source`` may be a path, a ``sqlite3.Connection``, or Nubl's Database
    wrapper (identified without importing it, avoiding a circular dependency).
    In-memory connections are supported only when passed as a live connection.
    """
    if isinstance(source, sqlite3.Connection):
        return source, False
    connection = getattr(source, "_conn", None)
    if isinstance(connection, sqlite3.Connection):
        return connection, False
    path = Path(source).expanduser()
    if not path.is_file():
        raise BackupError("مصدر قاعدة البيانات غير موجود")
    return sqlite3.connect(str(path)), True


def create_backup(source: Any, archive_path: str | os.PathLike[str]) -> Path:
    """Create a verified local ZIP backup and return its path.

    ``source`` is a SQLite path, live ``sqlite3.Connection``, or Nubl
    ``Database`` instance. ``archive_path`` must not already exist; its parent
    is created as needed. The archive contains only SQLite bytes and a manifest
    (no WAL/SHM sidecars, secrets, logs, or external evidence files).

    The operation is offline and does not close caller-owned connections. An
    existing archive is never replaced. A failure removes temporary files and
    leaves the destination archive absent.
    """
    archive = Path(archive_path).expanduser()
    if archive.exists():
        raise BackupError("ملف الأرشيف موجود مسبقاً")
    archive.parent.mkdir(parents=True, exist_ok=True)

    connection, owned = _source_connection(source)
    temp_db: Path | None = None
    temp_archive: Path | None = None
    try:
        if connection.in_transaction:
            raise BackupError("أغلق المعاملة غير المحفوظة قبل إنشاء النسخة")
        fd, temp_name = tempfile.mkstemp(prefix=".nubl-backup-", suffix=".sqlite3", dir=archive.parent)
        os.close(fd)
        temp_db = Path(temp_name)
        destination = sqlite3.connect(str(temp_db))
        try:
            with destination:
                page_size = connection.execute("PRAGMA page_size").fetchone()[0]
                def check_size(_status: int, _remaining: int, total: int) -> None:
                    if total * page_size > _MAX_DB_BYTES:
                        raise BackupError("حجم قاعدة البيانات يتجاوز حد النسخ الاحتياطي")
                if connection.execute("PRAGMA page_count").fetchone()[0] * page_size > _MAX_DB_BYTES:
                    raise BackupError("حجم قاعدة البيانات يتجاوز حد النسخ الاحتياطي")
                connection.backup(destination, pages=16, progress=check_size)
                result = destination.execute("PRAGMA integrity_check").fetchone()
                if not result or result[0] != "ok":
                    raise BackupIntegrityError("فشل فحص سلامة نسخة SQLite")
                destination.commit()
        finally:
            destination.close()
        digest = _sha256(temp_db)
        manifest = {
            "format": "nubl-sqlite-backup",
            "version": _ARCHIVE_VERSION,
            "database": _DB_MEMBER,
            "sha256": digest,
        }
        fd, temp_archive_name = tempfile.mkstemp(prefix=".nubl-archive-", suffix=".zip", dir=archive.parent)
        os.close(fd)
        temp_archive = Path(temp_archive_name)
        with zipfile.ZipFile(temp_archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
            bundle.write(temp_db, _DB_MEMBER)
            bundle.writestr(_MANIFEST_MEMBER, json.dumps(manifest, sort_keys=True, separators=(",", ":")))
        # An atomic hard-link creation fails if destination appeared concurrently.
        os.link(temp_archive, archive)
        return archive
    except (sqlite3.Error, OSError, zipfile.BadZipFile) as exc:
        raise BackupError("تعذر إنشاء النسخة الاحتياطية") from exc
    finally:
        if owned:
            connection.close()
        if temp_db is not None:
            temp_db.unlink(missing_ok=True)
        if temp_archive is not None:
            temp_archive.unlink(missing_ok=True)


def restore_backup(archive_path: str | os.PathLike[str], destination: str | os.PathLike[str]) -> Path:
    """Safely restore an archive into a new SQLite database and return its path.

    The archive must be a regular ZIP containing exactly ``database.sqlite3``
    and ``manifest.json``. Member names are rejected unless they are exact,
    relative, non-symlink names; this prevents traversal and extra-file attacks.
    The manifest digest and SQLite integrity check are mandatory. ``destination``
    and its ``-wal``/``-shm`` sidecars must not exist. The caller must ensure no
    other process can create or open the database or its sidecars concurrently;
    sidecar checks cannot provide an atomic multi-file lock. The destination is
    installed only after all checks pass. Evidence files are not restored.
    """
    archive = Path(archive_path).expanduser()
    target = Path(destination).expanduser()
    if not archive.is_file():
        raise BackupError("الأرشيف غير موجود")
    if target.exists() or Path(str(target) + "-wal").exists() or Path(str(target) + "-shm").exists():
        raise RestoreDestinationError("وجهة الاستعادة موجودة أو قيد الاستخدام")
    if archive.resolve() == target.resolve():
        raise RestoreDestinationError("لا يمكن أن تكون الوجهة هي الأرشيف نفسه")
    target.parent.mkdir(parents=True, exist_ok=True)

    staged: Path | None = None
    try:
        with zipfile.ZipFile(archive, "r") as bundle:
            names = bundle.namelist()
            if len(names) != 2 or set(names) != {_DB_MEMBER, _MANIFEST_MEMBER} or any(
                name != name.replace("\\", "/") or name.startswith("/") or ".." in Path(name).parts
                for name in names
            ):
                raise BackupIntegrityError("أعضاء الأرشيف أو مساراته غير صالحة")
            info = bundle.getinfo(_DB_MEMBER)
            if info.file_size > _MAX_DB_BYTES or bundle.getinfo(_MANIFEST_MEMBER).file_size > _MAX_MANIFEST_BYTES:
                raise BackupIntegrityError("حجم محتوى الأرشيف يتجاوز الحد المسموح")
            for member in (info, bundle.getinfo(_MANIFEST_MEMBER)):
                if member.is_dir() or (member.external_attr >> 16) & 0o170000 == 0o120000:
                    raise BackupIntegrityError("عضو في الأرشيف غير صالح")
            try:
                manifest = json.loads(bundle.read(_MANIFEST_MEMBER).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise BackupIntegrityError("بيان الأرشيف غير صالح") from exc
            if (
                not isinstance(manifest, dict)
                or manifest.get("format") != "nubl-sqlite-backup"
                or manifest.get("version") != _ARCHIVE_VERSION
                or manifest.get("database") != _DB_MEMBER
                or not isinstance(manifest.get("sha256"), str)
                or len(manifest["sha256"]) != 64
            ):
                raise BackupIntegrityError("إصدار أو بيان الأرشيف غير صالح")
            fd, staged_name = tempfile.mkstemp(prefix=".nubl-restore-", suffix=".sqlite3", dir=target.parent)
            os.close(fd)
            staged = Path(staged_name)
            with staged.open("wb") as output:
                with bundle.open(_DB_MEMBER, "r") as input_stream:
                    shutil.copyfileobj(input_stream, output)
            if _sha256(staged) != manifest["sha256"]:
                raise BackupIntegrityError("فشل التحقق من سلامة محتوى الأرشيف")
        connection = sqlite3.connect(str(staged))
        try:
            with connection:
                result = connection.execute("PRAGMA integrity_check").fetchone()
                if not result or result[0] != "ok":
                    raise BackupIntegrityError("قاعدة البيانات المستعادة تالفة")
        finally:
            connection.close()
        if target.exists() or Path(str(target) + "-wal").exists() or Path(str(target) + "-shm").exists():
            raise RestoreDestinationError("وجهة الاستعادة ظهرت أثناء العملية")
        # Never replace a destination created since our earlier existence check.
        try:
            os.link(staged, target)
        except FileExistsError as exc:
            raise RestoreDestinationError("وجهة الاستعادة ظهرت أثناء العملية") from exc
        return target
    except (zipfile.BadZipFile, OSError, sqlite3.Error) as exc:
        if isinstance(exc, BackupError):
            raise
        raise BackupError("تعذر استعادة النسخة الاحتياطية") from exc
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


# Descriptive aliases for callers that prefer verb-based names.
backup_database = create_backup
