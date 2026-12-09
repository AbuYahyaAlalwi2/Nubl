"""Bounded local evidence import worker.

This is a UI responsiveness mechanism, not a security boundary.  It reads one
user-selected local regular file outside Qt, enforces a fixed byte limit before
materialising it, and writes through a worker-owned Database/EvidenceStore.
Cancellation is cooperative: it prevents publication while reading, but cannot
undo a publication that has already started.
"""
from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nubl.core.database import Database
from nubl.core.evidence import EvidenceStore

MAX_IMPORT_BYTES = 64 * 1024 * 1024
IMPORT_CHUNK_BYTES = 1024 * 1024


class ImportCancelledError(RuntimeError):
    """The window closed or a newer import superseded this import."""


class ImportContractError(ValueError):
    """The selected path is not an acceptable local regular file."""


@dataclass
class EvidenceImportWorkerState:
    _lock: threading.Lock = None  # type: ignore[assignment]
    _cancel: threading.Event = None  # type: ignore[assignment]
    done: bool = False
    result: dict[str, Any] | Exception | None = None

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def finish(self, result: dict[str, Any] | Exception) -> None:
        with self._lock:
            self.result = result
            self.done = True


def _read_bounded(path: Path, state: EvidenceImportWorkerState) -> bytes:
    try:
        before = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise ImportContractError("تعذر قراءة الملف المحلي المحدد") from exc
    if not path.is_file() or path.is_symlink() or not os.path.isfile(path):
        raise ImportContractError("يجب اختيار ملف محلي عادي، وليس مجلداً أو symlink")
    if before.st_size > MAX_IMPORT_BYTES:
        raise ValueError(f"حجم ملف الدليل يتجاوز الحد المحافظ ({MAX_IMPORT_BYTES:,} bytes)")
    chunks: list[bytes] = []
    total = 0
    remaining = before.st_size
    try:
        with path.open("rb") as handle:
            while remaining:
                if state.cancelled:
                    raise ImportCancelledError("تم إلغاء الاستيراد قبل الحفظ")
                chunk = handle.read(min(IMPORT_CHUNK_BYTES, remaining))
                if not chunk:
                    raise ImportContractError("تغير الملف أو تعذر إكمال قراءته")
                chunks.append(chunk)
                total += len(chunk)
                remaining -= len(chunk)
                if len(chunk) > before.st_size or total > MAX_IMPORT_BYTES:
                    raise ValueError("تجاوز ملف الدليل حد الحجم أثناء القراءة")
        after = path.stat(follow_symlinks=False)
    except (OSError, ValueError):
        raise
    if (after.st_dev, after.st_ino, after.st_size) != (before.st_dev, before.st_ino, before.st_size):
        raise ImportContractError("تغير الملف أثناء القراءة؛ لم يُحفظ الدليل")
    return b"".join(chunks)


def run_evidence_import_worker(
    state: EvidenceImportWorkerState,
    source_path: str | Path,
    store_root: str | Path,
    database_path: str | Path,
    *,
    kind: str,
    program_id: int,
) -> None:
    """Daemon target; owns its DB connection and never touches Qt objects."""
    worker_db: Database | None = None
    try:
        content = _read_bounded(Path(source_path), state)
        if state.cancelled:
            raise ImportCancelledError("تم إلغاء الاستيراد قبل الحفظ")
        worker_db = Database(database_path)
        store = EvidenceStore(store_root, worker_db)
        item = store.save(
            content,
            kind=kind,
            tool_name="manual-import",
            tool_version="0.1.0",
            program_id=program_id,
            sensitivity="unclassified",
            metadata={"source_filename": Path(source_path).name},
        )
        state.finish(item)
    except Exception as exc:
        state.finish(exc)
    finally:
        if worker_db is not None:
            worker_db.close()
