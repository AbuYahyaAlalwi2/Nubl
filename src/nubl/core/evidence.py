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


class EvidenceStore:
    def __init__(self, root: str | Path, database: Database):
        self.root = Path(root).expanduser().resolve(strict=False)
        self.database = database
        self.root.mkdir(parents=True, exist_ok=True)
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
        self.database.insert_evidence(item)
        return item

    def verify(self, item: dict[str, Any]) -> bool:
        try:
            path = self._safe_path(Path(item["file_path"]))
            return path.is_file() and not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"]
        except (KeyError, OSError, ValueError, TypeError):
            return False
