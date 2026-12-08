"""Local, content-addressed evidence storage with SHA-256 integrity metadata."""
from __future__ import annotations

import hashlib
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .database import Database


class EvidenceStore:
    def __init__(self, root: str | Path, database: Database):
        self.root = Path(root).expanduser().resolve()
        self.database = database
        self.root.mkdir(parents=True, exist_ok=True)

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
        folder = self.root / digest[:2]
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{digest}.bin"
        try:
            with path.open("xb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                path.chmod(0o400)
            except OSError:
                pass
        except FileExistsError:
            if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise IOError("ملف دليل موجود ببصمة لا تطابق اسمه")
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

    @staticmethod
    def verify(item: dict[str, Any]) -> bool:
        path = Path(item["file_path"])
        return path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"]
