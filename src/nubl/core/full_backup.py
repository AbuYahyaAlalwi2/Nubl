"""Offline export and verification of Nubl's SQLite database plus evidence files.

This is deliberately an export/inspection format, not a restore API.  It is not
encrypted, and it is not a concurrent snapshot: callers must stop all writes to
the database and evidence root for the duration of the operation.  A ZIP archive
is never treated as trusted input; member names, types, counts, sizes, compression
ratios, manifest references, and SHA-256 digests are checked before SQLite is
opened or evidence bytes are accepted.  These checks are integrity checks, not
cryptographic authentication: an attacker who can rewrite the entire archive can
rewrite the manifest and matching digests as well.
"""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
import shutil
import sqlite3
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_ARCHIVE_VERSION = 1
_DB_MEMBER = "database.sqlite3"
_MANIFEST_MEMBER = "manifest.json"
_EVIDENCE_PREFIX = "evidence/"
_MAX_DB_BYTES = 2 * 1024 * 1024 * 1024
_MAX_EVIDENCE_FILE_BYTES = 512 * 1024 * 1024
_MAX_EVIDENCE_TOTAL_BYTES = 4 * 1024 * 1024 * 1024
_MAX_MEMBERS = 100_000
_MAX_MANIFEST_BYTES = 32 * 1024 * 1024
_MAX_COMPRESSION_RATIO = 200


class FullBackupError(Exception):
    """Expected failure while exporting or inspecting a full backup."""


class FullBackupIntegrityError(FullBackupError):
    """The source or archive failed an integrity/security check."""


@dataclass(frozen=True)
class FullBackupReport:
    """Read-only inspection result; no files are extracted to a destination."""

    database_bytes: int
    evidence_files: int
    evidence_bytes: int
    encrypted: bool = False


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _connection(source: Any) -> tuple[sqlite3.Connection, bool]:
    if isinstance(source, sqlite3.Connection):
        return source, False
    connection = getattr(source, "_conn", None)
    if isinstance(connection, sqlite3.Connection):
        return connection, False
    path = Path(source).expanduser()
    if not path.is_file() or path.is_symlink():
        raise FullBackupError("مصدر قاعدة البيانات غير موجود أو ليس ملفاً عادياً")
    return sqlite3.connect(str(path)), True


def _regular_no_symlink(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise FullBackupIntegrityError(f"ملف دليل غير منتظم أو رابط: {path}")
    try:
        mode = path.stat().st_mode
    except OSError as exc:
        raise FullBackupIntegrityError("تعذر فحص ملف دليل") from exc
    if not os.path.isfile(path) or not __import__("stat").S_ISREG(mode):
        raise FullBackupIntegrityError("ملف الدليل ليس ملفاً عادياً")


def _safe_relative(root: Path, raw: Any) -> Path:
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise FullBackupIntegrityError("مسار دليل غير صالح")
    parsed = urlsplit(raw)
    # urlsplit treats the drive letter in a native Windows absolute path as a
    # URL scheme (for example, ``C:\\evidence\\file``).  It is still a local
    # path, not a URL; Path.resolve/relative_to below performs the containment
    # check using the host platform's native path semantics.
    windows_drive_path = len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":" and ntpath.isabs(raw)
    if (parsed.scheme and not windows_drive_path) or parsed.netloc or "://" in raw:
        raise FullBackupIntegrityError("روابط الأدلة مرفوضة")
    candidate = Path(raw).expanduser()
    # Inspect the input spelling before resolve(): a symlink that resolves back
    # inside root must still not be accepted as an evidence path.
    lexical = candidate if candidate.is_absolute() else Path.cwd() / candidate
    probe = Path(lexical.anchor)
    for part in lexical.parts[1:] if lexical.anchor else lexical.parts:
        probe /= part
        if probe.is_symlink():
            raise FullBackupIntegrityError("مسار الدليل يمر عبر رابط رمزي")
    try:
        resolved = candidate.resolve(strict=False)
        relative = resolved.relative_to(root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise FullBackupIntegrityError("مسار الدليل خارج جذر الأدلة") from exc
    if relative == Path(".") or any(part in ("", ".", "..") for part in relative.parts):
        raise FullBackupIntegrityError("مسار الدليل غير آمن")
    return relative


def _copy_with_digest(source: Path, output: Any, limit: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            size += len(chunk)
            if size > limit:
                raise FullBackupIntegrityError("حجم ملف دليل يتجاوز الحد")
            digest.update(chunk)
            output.write(chunk)
    return digest.hexdigest(), size


def _collect_evidence(root: Path, rows: list[sqlite3.Row]) -> list[tuple[Path, str, int, tuple[int, int]]]:
    if root.is_symlink() or not root.is_dir():
        raise FullBackupError("جذر الأدلة غير موجود أو ليس مجلداً عادياً")
    root = root.resolve()
    found: dict[str, tuple[Path, str, int, tuple[int, int]]] = {}
    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        for name in list(dirs):
            path = current_path / name
            if path.is_symlink():
                raise FullBackupIntegrityError("الروابط الرمزية داخل الأدلة مرفوضة")
        for name in files:
            path = current_path / name
            rel = path.relative_to(root)
            _regular_no_symlink(path)
            if len(rel.parts) < 2:
                raise FullBackupIntegrityError("ملف دليل خارج تخطيط المخزن")
            stat = path.stat()
            if stat.st_size > _MAX_EVIDENCE_FILE_BYTES:
                raise FullBackupIntegrityError("حجم ملف دليل يتجاوز الحد")
            digest = _sha256(path)
            found[rel.as_posix()] = (path, digest, stat.st_size, (stat.st_ino, stat.st_mtime_ns))
    referenced: dict[str, tuple[Path, str, int, tuple[int, int]]] = {}
    for row in rows:
        rel = _safe_relative(root, row[1])
        key = rel.as_posix()
        item = found.get(key)
        if item is None:
            raise FullBackupIntegrityError("سجل دليل يشير إلى ملف غير موجود")
        if item[1] != row[2]:
            raise FullBackupIntegrityError("SHA-256 سجل الدليل لا يطابق الملف")
        referenced[key] = item
    # Export every regular evidence file, including unreferenced content, so the
    # directory is not silently truncated. The DB relation remains explicit.
    return [found[key] for key in sorted(found)]


def _manifest_rows(rows: list[sqlite3.Row], root: Path) -> list[dict[str, str]]:
    result = []
    for row in rows:
        rel = _safe_relative(root, row[1])
        result.append({"id": str(row[0]), "file": rel.as_posix(), "sha256": str(row[2])})
    return result


def create_full_backup(source: Any, evidence_root: str | os.PathLike[str], archive_path: str | os.PathLike[str]) -> Path:
    """Export DB and evidence into a new, unencrypted ZIP archive.

    The caller must stop writes first.  The function refuses an open transaction,
    refuses an archive inside the evidence source, and removes all temporary
    artifacts on failure.  It never overwrites an existing archive.
    """
    archive = Path(archive_path).expanduser()
    root_requested = Path(evidence_root).expanduser()
    if archive.exists():
        raise FullBackupError("ملف الأرشيف موجود مسبقاً")
    if root_requested.is_symlink() or not root_requested.is_dir():
        raise FullBackupError("جذر الأدلة غير موجود أو ليس مجلداً عادياً")
    root = root_requested.resolve()
    try:
        archive.resolve().relative_to(root)
        raise FullBackupError("مخرج النسخ داخل مصدر الأدلة مرفوض")
    except ValueError:
        pass
    archive.parent.mkdir(parents=True, exist_ok=True)
    connection, owned = _connection(source)
    temp_db: Path | None = None
    temp_archive: Path | None = None
    try:
        if connection.in_transaction:
            raise FullBackupError("يجب إيقاف أو إتمام المعاملة قبل التصدير")
        rows = connection.execute("SELECT id, file_path, sha256 FROM evidence ORDER BY id").fetchall()
        files = _collect_evidence(root, rows)
        total = sum(item[2] for item in files)
        if total > _MAX_EVIDENCE_TOTAL_BYTES or len(files) > _MAX_MEMBERS - 2:
            raise FullBackupIntegrityError("حجم أو عدد ملفات الأدلة يتجاوز الحد")
        fd, name = tempfile.mkstemp(prefix=".nubl-full-db-", suffix=".sqlite3", dir=archive.parent)
        os.close(fd); temp_db = Path(name)
        destination = sqlite3.connect(str(temp_db))
        try:
            with destination:
                page_size = connection.execute("PRAGMA page_size").fetchone()[0]
                if connection.execute("PRAGMA page_count").fetchone()[0] * page_size > _MAX_DB_BYTES:
                    raise FullBackupError("حجم قاعدة البيانات يتجاوز الحد")
                connection.backup(destination, pages=16)
                if destination.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise FullBackupIntegrityError("فشل فحص سلامة SQLite")
        finally:
            destination.close()
        db_digest = _sha256(temp_db)
        manifest = {
            "format": "nubl-full-backup", "version": _ARCHIVE_VERSION,
            "encrypted": False, "database": {"member": _DB_MEMBER, "sha256": db_digest, "bytes": temp_db.stat().st_size},
            "evidence": _manifest_rows(rows, root),
            "files": [{"member": _EVIDENCE_PREFIX + path.relative_to(root).as_posix(), "sha256": digest, "bytes": size} for path, digest, size, _ in files],
        }
        fd, name = tempfile.mkstemp(prefix=".nubl-full-", suffix=".zip", dir=archive.parent)
        os.close(fd); temp_archive = Path(name)
        # Store members rather than deflating them: highly repetitive evidence
        # can otherwise exceed the inspection bomb-ratio limit immediately
        # after a successful export.
        with zipfile.ZipFile(temp_archive, "w", compression=zipfile.ZIP_STORED) as bundle:
            bundle.write(temp_db, _DB_MEMBER)
            for path, digest, size, before in files:
                if path.stat().st_ino != before[0] or path.stat().st_mtime_ns != before[1]:
                    raise FullBackupError("تغير ملف دليل أثناء التصدير؛ أوقف الكتابة وأعد المحاولة")
                bundle.write(path, _EVIDENCE_PREFIX + path.relative_to(root).as_posix())
                after = path.stat()
                if after.st_ino != before[0] or after.st_mtime_ns != before[1] or _sha256(path) != digest:
                    raise FullBackupError("تغير ملف دليل أثناء التصدير؛ أوقف الكتابة وأعد المحاولة")
            bundle.writestr(_MANIFEST_MEMBER, json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
        os.link(temp_archive, archive)
        return archive
    except (sqlite3.Error, OSError, zipfile.BadZipFile) as exc:
        if isinstance(exc, FullBackupError):
            raise
        raise FullBackupError("تعذر إنشاء النسخة الكاملة") from exc
    finally:
        if owned:
            connection.close()
        if temp_db:
            temp_db.unlink(missing_ok=True)
        if temp_archive:
            temp_archive.unlink(missing_ok=True)


def _validate_member(info: zipfile.ZipInfo) -> None:
    name = info.filename
    path = Path(name)
    if not name or "\\" in name or name.startswith("/") or ".." in path.parts or path.is_absolute():
        raise FullBackupIntegrityError("مسار عضو الأرشيف غير صالح")
    mode = (info.external_attr >> 16) & 0o170000
    if info.is_dir() or mode in (0o120000, 0o060000, 0o010000) or (mode and mode != 0o100000):
        raise FullBackupIntegrityError("عضو الأرشيف ليس ملفاً عادياً")
    if info.compress_size and info.file_size / info.compress_size > _MAX_COMPRESSION_RATIO:
        raise FullBackupIntegrityError("نسبة ضغط عضو الأرشيف تتجاوز الحد")


def inspect_full_backup(archive_path: str | os.PathLike[str]) -> FullBackupReport:
    """Validate a full archive without restoring or writing any destination file.

    This verifies internal consistency and detects tampering that does not update
    all bound fields; it is not cryptographic authentication against someone who
    can rewrite the archive, manifest, and digests together.
    """
    archive = Path(archive_path).expanduser()
    if not archive.is_file() or archive.is_symlink():
        raise FullBackupError("الأرشيف غير موجود أو ليس ملفاً عادياً")
    staged: Path | None = None
    try:
        with zipfile.ZipFile(archive, "r") as bundle:
            infos = bundle.infolist()
            if len(infos) > _MAX_MEMBERS or len(infos) < 2:
                raise FullBackupIntegrityError("عدد أعضاء الأرشيف غير صالح")
            if len({info.filename for info in infos}) != len(infos):
                raise FullBackupIntegrityError("أعضاء الأرشيف مكررة")
            for info in infos:
                _validate_member(info)
            manifest_info = next((info for info in infos if info.filename == _MANIFEST_MEMBER), None)
            if manifest_info is None:
                raise FullBackupIntegrityError("بيان الأرشيف مفقود")
            if manifest_info.file_size > _MAX_MANIFEST_BYTES:
                raise FullBackupIntegrityError("بيان الأرشيف كبير جداً")
            raw_buffer = bytearray()
            with bundle.open(manifest_info) as stream:
                while True:
                    chunk = stream.read(min(1024 * 1024, _MAX_MANIFEST_BYTES + 1 - len(raw_buffer)))
                    if not chunk:
                        break
                    raw_buffer.extend(chunk)
                    if len(raw_buffer) > _MAX_MANIFEST_BYTES:
                        raise FullBackupIntegrityError("بيان الأرشيف كبير جداً")
            raw = bytes(raw_buffer)
            manifest = json.loads(raw.decode("utf-8"))
            if not isinstance(manifest, dict) or manifest.get("format") != "nubl-full-backup" or manifest.get("version") != _ARCHIVE_VERSION or manifest.get("encrypted") is not False:
                raise FullBackupIntegrityError("إصدار أو تشفير الأرشيف غير صالح")
            db = manifest.get("database")
            if not isinstance(db, dict) or db.get("member") != _DB_MEMBER or not isinstance(db.get("sha256"), str) or len(db["sha256"]) != 64:
                raise FullBackupIntegrityError("بيان قاعدة البيانات غير صالح")
            db_info = bundle.getinfo(_DB_MEMBER)
            if db_info.file_size > _MAX_DB_BYTES or not isinstance(db.get("bytes"), int) or db.get("bytes") != db_info.file_size:
                raise FullBackupIntegrityError("حجم قاعدة البيانات لا يطابق البيان")
            file_entries = manifest.get("files")
            if not isinstance(file_entries, list) or len(file_entries) > _MAX_MEMBERS - 2:
                raise FullBackupIntegrityError("قائمة ملفات الأدلة غير صالحة")
            expected = {_DB_MEMBER, _MANIFEST_MEMBER}
            seen_members: set[str] = set()
            total = 0
            for entry in file_entries:
                if (not isinstance(entry, dict) or not isinstance(entry.get("member"), str)
                        or not entry["member"].startswith(_EVIDENCE_PREFIX)
                        or not isinstance(entry.get("sha256"), str) or len(entry["sha256"]) != 64
                        or not isinstance(entry.get("bytes"), int) or entry["bytes"] < 0
                        or entry["bytes"] > _MAX_EVIDENCE_FILE_BYTES):
                    raise FullBackupIntegrityError("مرجع ملف دليل غير صالح")
                if entry["member"] in seen_members:
                    raise FullBackupIntegrityError("تكرار عضو دليل في البيان")
                seen_members.add(entry["member"])
                try:
                    evidence_info = bundle.getinfo(entry["member"])
                except KeyError as exc:
                    raise FullBackupIntegrityError("بيان الدليل يشير إلى عضو مفقود") from exc
                _validate_member(evidence_info)
                if evidence_info.file_size > _MAX_EVIDENCE_FILE_BYTES or evidence_info.file_size != entry["bytes"]:
                    raise FullBackupIntegrityError("حجم ملف الدليل لا يطابق البيان")
                expected.add(entry["member"]); total += entry["bytes"]
                if total > _MAX_EVIDENCE_TOTAL_BYTES:
                    raise FullBackupIntegrityError("حجم الأدلة يتجاوز الحد")
                with bundle.open(entry["member"]) as stream:
                    digest = hashlib.sha256()
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                    if digest.hexdigest() != entry["sha256"]:
                        raise FullBackupIntegrityError("SHA-256 ملف الدليل غير صحيح")
            if len(infos) != len(expected) or {i.filename for i in infos} != expected:
                raise FullBackupIntegrityError("أعضاء الأرشيف لا تطابق البيان")
            fd, name = tempfile.mkstemp(prefix=".nubl-inspect-", suffix=".sqlite3", dir=archive.parent)
            os.close(fd); staged = Path(name)
            with staged.open("wb") as out, bundle.open(_DB_MEMBER) as inp:
                shutil.copyfileobj(inp, out)
            if staged.stat().st_size != db.get("bytes") or _sha256(staged) != db["sha256"]:
                raise FullBackupIntegrityError("SHA-256 قاعدة البيانات غير صحيح")
            conn = sqlite3.connect(str(staged))
            try:
                if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise FullBackupIntegrityError("قاعدة البيانات داخل الأرشيف تالفة")
                try:
                    db_rows = conn.execute("SELECT id, file_path, sha256 FROM evidence").fetchall()
                except sqlite3.Error as exc:
                    raise FullBackupIntegrityError("جدول الأدلة مفقود من قاعدة البيانات") from exc
            finally:
                conn.close()
            evidence_entries = manifest.get("evidence")
            if not isinstance(evidence_entries, list) or len(evidence_entries) != len(db_rows):
                raise FullBackupIntegrityError("سجلات الأدلة في البيان لا تطابق قاعدة البيانات")
            file_members = {entry["member"] for entry in file_entries}
            if any(not isinstance(item, dict) for item in evidence_entries):
                raise FullBackupIntegrityError("مراجع الأدلة في البيان غير صالحة")
            ids = [str(item.get("id")) for item in evidence_entries]
            if len(set(ids)) != len(ids):
                raise FullBackupIntegrityError("مراجع الأدلة في البيان مكررة أو غير صالحة")
            by_id = {str(item["id"]): item for item in evidence_entries}
            files_by_member = {entry["member"]: entry for entry in file_entries}
            for row in db_rows:
                raw_file = row[1]
                if not isinstance(raw_file, str) or not raw_file:
                    raise FullBackupIntegrityError("مسار دليل قاعدة البيانات غير صالح")
                item = by_id.get(str(row[0]))
                if item is None or item.get("sha256") != str(row[2]) or not isinstance(item.get("file"), str):
                    raise FullBackupIntegrityError("مراجع الأدلة في البيان لا تطابق قاعدة البيانات")
                manifest_file = item["file"].replace("\\", "/")
                if (not manifest_file or manifest_file.startswith("/") or ".." in Path(manifest_file).parts
                        or _EVIDENCE_PREFIX + manifest_file not in file_members):
                    raise FullBackupIntegrityError("ملف الدليل في البيان غير موجود")
                file_entry = files_by_member.get(_EVIDENCE_PREFIX + manifest_file)
                if file_entry is None or file_entry["sha256"] != str(row[2]):
                    raise FullBackupIntegrityError("SHA-256 سجل الدليل لا يطابق ملف الأرشيف")
                db_file = raw_file.replace("\\", "/").rstrip("/")
                if not (db_file == manifest_file or db_file.endswith("/" + manifest_file)):
                    raise FullBackupIntegrityError("ملف الدليل في البيان لا يطابق مسار قاعدة البيانات")
            if any(item.get("file") is None or _EVIDENCE_PREFIX + item["file"] not in file_members for item in evidence_entries):
                raise FullBackupIntegrityError("مراجع الأدلة في البيان لا تطابق قاعدة البيانات")
            return FullBackupReport(staged.stat().st_size, len(file_entries), total, encrypted=False)
    except (zipfile.BadZipFile, json.JSONDecodeError, UnicodeDecodeError, KeyError, OSError, sqlite3.Error) as exc:
        if isinstance(exc, FullBackupError):
            raise
        raise FullBackupError("تعذر فحص النسخة الكاملة") from exc
    finally:
        if staged:
            staged.unlink(missing_ok=True)


export_full_backup = create_full_backup
verify_full_backup = inspect_full_backup
