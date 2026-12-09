"""Local, content-addressed evidence storage with SHA-256 integrity metadata."""
from __future__ import annotations

import hashlib
import os
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .database import Database


class EvidenceDatabaseCommitError(RuntimeError):
    """SQLite insert failed after an evidence object was safely published.

    Filesystem publication and SQLite commit are not one atomic transaction.
    ``recovery`` is diagnostic/audit-only; the object must not be deleted
    automatically because content-addressed objects may be shared. Callers
    must audit the store and decide how to repair the missing row; this
    exception does not claim that database and filesystem can be rolled back
    as one transaction.
    """

    def __init__(self, item: dict[str, Any], cause: Exception) -> None:
        self.item = dict(item)
        self.published = True
        self.recovery = {
            "action": "audit_evidence_consistency",
            "sha256": item["sha256"],
            "file_path": item["file_path"],
            "database_row_committed": False,
            "object_may_be_shared": True,
            "automatic_delete": False,
        }
        super().__init__(
            "SQLite evidence insert failed after object publication; "
            "run read-only evidence consistency audit before recovery"
        )
        self.__cause__ = cause


def _is_reparse_or_symlink(path: Path) -> bool:
    """Recognize symlinks and Windows reparse points where observable."""
    try:
        if path.is_symlink():
            return True
        if os.name == "nt":
            attributes = getattr(os.stat(path, follow_symlinks=False), "st_file_attributes", 0)
            return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    except (OSError, RuntimeError):
        return False
    return False


def _assert_trusted_parent(path: Path) -> None:
    """Reject a root whose existing parent chain contains a link/reparse point.

    This is a construction-time trust check, not a same-user concurrency
    primitive. A local process able to replace a directory after this check
    can still win a check-then-use race; callers need an exclusive, trusted
    parent when that threat matters.
    """
    candidate = path.absolute()
    while not candidate.exists():
        parent = candidate.parent
        if parent == candidate:
            break
        candidate = parent
    while True:
        if _is_reparse_or_symlink(candidate):
            raise ValueError("أب مخزن الأدلة يجب أن يكون موثوقاً بلا symlink أو reparse point")
        parent = candidate.parent
        if parent == candidate:
            break
        candidate = parent


def _verify_legacy(item: dict[str, Any]) -> bool:
    """Implement the historical class-level, path-and-digest-only API."""
    path = Path(item["file_path"])
    return path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"]


class _VerifyCompatibility:
    """Expose both ``EvidenceStore.verify(item)`` and ``store.verify(item)``.

    A normal instance method cannot preserve the former static call because
    the first positional argument would be interpreted as ``self``. This
    descriptor keeps that class-level call available without weakening the
    instance-level store-bound validation.
    """

    def __get__(self, instance: "EvidenceStore | None", owner: type["EvidenceStore"]):
        if instance is None:
            return _verify_legacy
        return instance._verify_instance


class EvidenceStore:
    """Content-addressed evidence store under a caller-owned trusted parent.

    The parent and root are checked for links/reparse points before use and
    every read re-checks containment. These checks are fail closed, but path
    resolution followed by I/O remains check-then-use and cannot defend
    against a concurrent local process able to mutate the same directories.
    """

    def __init__(self, root: str | Path, database: Database):
        requested = Path(root).expanduser()
        # Check before resolve: resolving first silently accepts a symlinked
        # root and differs from the read-only audit contract.
        _assert_trusted_parent(requested.parent)
        if _is_reparse_or_symlink(requested):
            raise ValueError("مخزن الأدلة يجب ألا يكون symlink أو Windows reparse point")
        self.root = requested.absolute()
        self.database = database
        self.root.mkdir(parents=True, exist_ok=True)
        if _is_reparse_or_symlink(self.root):
            raise ValueError("مخزن الأدلة يجب ألا يكون symlink أو Windows reparse point")
        self.root = self.root.resolve()

    def _safe_path(self, path: Path) -> Path:
        """Return *path* only when it stays in this store and has no symlink leaf."""
        try:
            if path.is_symlink():
                raise OSError("مسار الدليل يشير إلى symlink")
            resolved = path.resolve(strict=False)
            resolved.relative_to(self.root)
        except (OSError, RuntimeError, ValueError) as exc:
            raise OSError("مسار الدليل خارج المخزن أو يمر عبر symlink") from exc
        return path

    def _existing_file_digest(self, path: Path, digest: str) -> None:
        self._safe_path(path)
        try:
            if not path.is_file() or path.is_symlink():
                raise OSError("ملف دليل موجود ليس ملفاً عادياً")
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            raise
        if actual != digest:
            raise IOError("ملف دليل موجود ببصمة لا تطابق اسمه")

    @staticmethod
    def _cleanup_temporary(path: Path) -> None:
        """Remove a staging file, including Windows' read-only file attribute."""
        try:
            path.unlink()
            return
        except FileNotFoundError:
            return
        except PermissionError:
            if os.name != "nt":
                raise
            try:
                os.chmod(path, stat.S_IWRITE)
                path.unlink()
            except FileNotFoundError:
                return

    def save(self, content: bytes, *, kind: str, tool_name: str, tool_version: str,
             program_id: int | None = None, asset_host: str | None = None,
             source_url: str | None = None, capability_id: str | None = None,
             sensitivity: str = "unclassified", metadata: dict[str, Any] | None = None) -> dict[str, Any]:
        """Publish bytes without replacing a competing content-addressed file.

        Staging plus hard-link is atomic for publication, but is not an
        inter-process lock and does not eliminate check-then-use races against
        a local writer with access to the trusted parent.
        """
        if not isinstance(content, bytes):
            raise TypeError("يجب تمرير الدليل كبيانات bytes")
        if not kind.strip() or not tool_name.strip() or not tool_version.strip():
            raise ValueError("نوع الدليل واسم الأداة وإصدارها مطلوبة")
        if sensitivity not in {"unclassified", "public", "sensitive", "redacted"}:
            raise ValueError("تصنيف الحساسية غير صالح")

        digest = hashlib.sha256(content).hexdigest()
        folder = self._safe_path(self.root / digest[:2])
        folder.mkdir(parents=True, exist_ok=True)
        self._safe_path(folder)
        path = self._safe_path(folder / f"{digest}.bin")
        temporary = folder / f".{digest}.{uuid.uuid4().hex}.tmp"
        published = False
        try:
            # The temporary file is in the destination directory, so a hard-link
            # publication is atomic and cannot expose partially written content.
            self._safe_path(temporary)
            with temporary.open("xb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(temporary, path)
                published = True
            except FileExistsError:
                # Never replace an existing object; it must independently verify.
                self._existing_file_digest(path, digest)
            else:
                # On Windows chmod(0o400) is a read-only DOS attribute, not an
                # ACL. It prevents legitimate cleanup without providing the
                # POSIX permission guarantee. Integrity remains enforced by the
                # content-addressed name and every verify/derive read.
                if os.name != "nt":
                    try:
                        path.chmod(0o400)
                    except OSError:
                        pass
        finally:
            try:
                self._cleanup_temporary(temporary)
            except OSError:
                # Do not hide the original write/publication error.
                if not published:
                    raise

        item = {
            "id": str(uuid.uuid4()), "program_id": program_id, "asset_host": asset_host,
            "kind": kind.strip(), "source_url": source_url,
            "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tool_name": tool_name.strip(), "tool_version": tool_version.strip(),
            "capability_id": capability_id, "sha256": digest, "file_path": str(path),
            "sensitivity": sensitivity, "metadata": metadata or {},
        }
        try:
            self.database.insert_evidence(item)
        except Exception as exc:
            # Never unlink ``path``: a concurrent writer may already share it.
            raise EvidenceDatabaseCommitError(item, exc) from exc
        return item

    verify = _VerifyCompatibility()

    def _verify_instance(self, item: dict[str, Any]) -> bool:
        try:
            path = self._safe_path(Path(item["file_path"]))
            return path.is_file() and not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"]
        except (KeyError, OSError, ValueError, TypeError):
            return False
