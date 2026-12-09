"""Non-Qt worker for bounded, consistent local evidence catalog snapshots.

The worker intentionally owns its SQLite connection.  SQL preflight checks the
projected columns before any text is fetched into Python; Python then applies the
same limits incrementally before appending a record.  These are input/materialized
limits, not hard RSS limits: SQLite and Python allocators, rows, JSON encoding and
thread/runtime overhead consume additional memory.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Any
from urllib.parse import urlsplit

from nubl.core.evidence_catalog_snapshot import EvidenceCatalogSnapshot, create_snapshot

MAX_SNAPSHOT_RECORDS = 10_000
MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
MAX_RECORD_BYTES = 128 * 1024
# One process-wide permit prevents multiple windows from accumulating snapshot
# workers.  It is deliberately non-blocking: contention is reported as BUSY.
SNAPSHOT_WORKER_SEMAPHORE = threading.BoundedSemaphore(1)

_PROJECTED_FIELDS = (
    "id", "kind", "captured_at", "tool_name", "tool_version", "sha256", "sensitivity"
)
# SQL measures UTF-8 bytes of the projected values. JSON escaping can expand a
# value, so the Python canonical encoder remains the final authoritative check.
_SQL_FIXED_BYTES = 128


class SnapshotBusyError(RuntimeError):
    """Another snapshot worker already owns the process-wide permit."""


class SnapshotContractError(ValueError):
    """The database row cannot satisfy the safe UI projection contract."""


@dataclass
class SnapshotWorkerState:
    """Thread-safe handoff; it never contains Qt objects."""

    _lock: threading.Lock = None  # type: ignore[assignment]
    done: bool = False
    result: EvidenceCatalogSnapshot | Exception | None = None

    def __post_init__(self) -> None:
        self._lock = threading.Lock()

    def finish(self, result: EvidenceCatalogSnapshot | Exception) -> None:
        with self._lock:
            self.result = result
            self.done = True


def _projected_bytes_sql() -> str:
    terms = " + ".join(
        f"length(CAST({field} AS BLOB))" for field in _PROJECTED_FIELDS
    )
    return f"({terms})"


def _preflight(connection: sqlite3.Connection) -> None:
    """Check count, field types and byte budgets without fetching text values."""
    projected = _projected_bytes_sql()
    invalid_types = " OR ".join(f"typeof({field}) <> 'text'" for field in _PROJECTED_FIELDS)
    row = connection.execute(
        f"""
        SELECT COUNT(*) AS row_count,
               COALESCE(MAX({projected}), 0) AS max_projected_bytes,
               COALESCE(SUM({projected} + {_SQL_FIXED_BYTES}), 0) AS total_projected_bytes,
               COALESCE(SUM(CASE WHEN {invalid_types} THEN 1 ELSE 0 END), 0) AS invalid_rows
        FROM evidence
        """
    ).fetchone()
    count = int(row[0])
    if count > MAX_SNAPSHOT_RECORDS:
        raise ValueError(
            f"لقطة الأدلة تتجاوز الحد المحافظ ({MAX_SNAPSHOT_RECORDS:,} سجل)؛ "
            "استخدم القائمة الحية أو قلّل البيانات محلياً."
        )
    if int(row[3]):
        raise SnapshotContractError("حقول إسقاط الأدلة لا تطابق عقد النص الآمن")
    if int(row[1]) + _SQL_FIXED_BYTES > MAX_RECORD_BYTES:
        raise ValueError("حقل إسقاط واحد يتجاوز حد سجل اللقطة")
    if int(row[2]) + 2 > MAX_SNAPSHOT_BYTES:
        raise ValueError("حقول إسقاط الأدلة تتجاوز حد اللقطة التراكمي")


def _readonly_sqlite_uri_for_resolved_path(
    resolved_path: PurePath, *, windows: bool
) -> str:
    """Return a standard SQLite read-only URI for an existing local path.

    SQLite's URI handling for Windows UNC paths is not proven by this worker;
    reject those paths on Windows rather than claiming unsupported behavior.
    ``windows`` is explicit so the conversion contract can be tested without
    pretending that a Linux test provides Windows coverage.
    """
    uri = resolved_path.as_uri()
    parsed = urlsplit(uri)
    if parsed.scheme != "file" or (windows and parsed.netloc):
        raise ValueError("مسارات UNC غير مدعومة لقراءة SQLite في عامل اللقطة")
    return f"{uri}?mode=ro"


def _readonly_sqlite_uri(path: str | Path) -> str:
    # strict=True is intentional: read-only opening must not create a missing
    # database before sqlite3 gets a chance to reject it.
    resolved_path = Path(path).expanduser().resolve(strict=True)
    return _readonly_sqlite_uri_for_resolved_path(
        resolved_path, windows=(os.name == "nt")
    )


def capture_evidence_snapshot(path: str | Path) -> EvidenceCatalogSnapshot:
    """Capture displayed evidence metadata from one SQLite read transaction.

    Only fields rendered by the UI are selected.  The SQL preflight runs first,
    so oversized or contract-invalid rows are rejected before their text is
    materialized in Python.  SQLite's and Python's own memory use is additional;
    the byte limits bound this operation's inputs/materialized JSON, not RSS.
    """
    # A normal SQLite path creates a writable database when it is missing.
    # Use pathlib's standard file URI and strict resolution so a stale/mistyped
    # path is never silently turned into a new catalog.
    connection = sqlite3.connect(
        _readonly_sqlite_uri(path), uri=True, timeout=2.0
    )
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("BEGIN")
        _preflight(connection)
        cursor = connection.execute(
            "SELECT id, kind, captured_at, tool_name, tool_version, sha256, sensitivity "
            "FROM evidence ORDER BY captured_at DESC, id DESC"
        )
        records: list[dict[str, Any]] = []
        total_bytes = 2
        for row in cursor:
            record = {field: row[field] for field in _PROJECTED_FIELDS}
            # Re-check the contract at the Python boundary, including adapters
            # that may return an unexpected value despite a changing schema.
            if any(type(value) is not str for value in record.values()):
                raise SnapshotContractError("حقول إسقاط الأدلة لا تطابق عقد النص الآمن")
            encoded = json.dumps(
                record, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"), allow_nan=False,
            ).encode("utf-8")
            additional = len(encoded) + (1 if records else 0)
            # Check before append: a rejected row is never retained by this list.
            if len(encoded) > MAX_RECORD_BYTES:
                raise ValueError("record exceeds the per-record size limit")
            if total_bytes + additional > MAX_SNAPSHOT_BYTES:
                raise ValueError("records exceed the total byte limit")
            if len(records) >= MAX_SNAPSHOT_RECORDS:
                raise ValueError("records exceed max_records")
            records.append(record)
            total_bytes += additional
        return create_snapshot(
            records,
            identity_fields=("id",),
            max_records=MAX_SNAPSHOT_RECORDS,
            max_record_bytes=MAX_RECORD_BYTES,
            max_total_bytes=MAX_SNAPSHOT_BYTES,
        )
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def run_snapshot_worker(state: SnapshotWorkerState, path: str | Path) -> None:
    """Daemon target; contention is immediate and the permit always releases."""
    if not SNAPSHOT_WORKER_SEMAPHORE.acquire(blocking=False):
        state.finish(SnapshotBusyError("BUSY: snapshot worker already running"))
        return
    try:
        try:
            state.finish(capture_evidence_snapshot(path))
        except Exception as exc:  # boundary: UI receives only exception type safely
            state.finish(exc)
    finally:
        SNAPSHOT_WORKER_SEMAPHORE.release()
