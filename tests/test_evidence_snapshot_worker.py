from __future__ import annotations

import sqlite3
import threading
import os
from pathlib import Path, PureWindowsPath

import pytest

from nubl.core.database import Database
from nubl.ui.evidence_snapshot_worker import (
    MAX_RECORD_BYTES,
    SNAPSHOT_WORKER_SEMAPHORE,
    SnapshotBusyError,
    SnapshotContractError,
    SnapshotWorkerState,
    _readonly_sqlite_uri_for_resolved_path,
    capture_evidence_snapshot,
    run_snapshot_worker,
)


def _add(db: Database, evidence_id: str, **overrides: object) -> None:
    item = {
        "id": evidence_id,
        "kind": "local_note",
        "captured_at": "2026-12-09T00:00:00+00:00",
        "tool_name": "test",
        "tool_version": "1",
        "sha256": "a" * 64,
        "file_path": "/tmp/not-materialized",
    }
    item.update(overrides)
    db.insert_evidence(item)


def test_worker_snapshot_is_consistent_and_excludes_sensitive_columns(tmp_path: Path) -> None:
    db = Database(tmp_path / "nubl.sqlite3")
    try:
        _add(db, "a", metadata={"secret": "do-not-copy"})
        _add(db, "b")
        snapshot = capture_evidence_snapshot(db.path)
        assert snapshot.total == 2
        assert set(snapshot.records[0]) == {
            "id", "kind", "captured_at", "tool_name", "tool_version", "sha256", "sensitivity"
        }
        assert "metadata_json" not in snapshot.records[0]
        assert "file_path" not in snapshot.records[0]
    finally:
        db.close()


def test_worker_rejects_contract_types_before_projected_text_fetch(tmp_path: Path) -> None:
    db = Database(tmp_path / "nubl.sqlite3")
    try:
        _add(db, "bad")
        db._conn.execute("UPDATE evidence SET tool_name = CAST('bad' AS BLOB) WHERE id = 'bad'")
        db._conn.commit()
        with pytest.raises(SnapshotContractError):
            capture_evidence_snapshot(db.path)
    finally:
        db.close()


def test_worker_rejects_oversized_projected_field_in_sql_preflight(tmp_path: Path) -> None:
    db = Database(tmp_path / "nubl.sqlite3")
    try:
        _add(db, "huge", kind="x" * MAX_RECORD_BYTES)
        with pytest.raises(ValueError, match="سجل|record"):
            capture_evidence_snapshot(db.path)
    finally:
        db.close()


def test_worker_reports_busy_without_blocking_and_releases_after_completion(tmp_path: Path) -> None:
    db = Database(tmp_path / "nubl.sqlite3")
    try:
        _add(db, "one")
        assert SNAPSHOT_WORKER_SEMAPHORE.acquire(blocking=False)
        try:
            state = SnapshotWorkerState()
            thread = threading.Thread(target=run_snapshot_worker, args=(state, db.path))
            thread.start()
            thread.join(2)
            assert not thread.is_alive()
            assert isinstance(state.result, SnapshotBusyError)
            assert state.done
        finally:
            SNAPSHOT_WORKER_SEMAPHORE.release()

        state = SnapshotWorkerState()
        thread = threading.Thread(target=run_snapshot_worker, args=(state, db.path))
        thread.start()
        thread.join(2)
        assert not thread.is_alive()
        assert state.done
        assert not isinstance(state.result, Exception)
        assert SNAPSHOT_WORKER_SEMAPHORE.acquire(blocking=False)
        SNAPSHOT_WORKER_SEMAPHORE.release()
    finally:
        db.close()


@pytest.mark.parametrize("path_kind", ["missing", "directory"])
def test_worker_read_only_open_does_not_create_missing_path_or_open_directory(
    tmp_path: Path, path_kind: str
) -> None:
    path = tmp_path / ("missing catalog.sqlite3" if path_kind == "missing" else "catalog dir")
    if path_kind == "directory":
        path.mkdir()
    with pytest.raises((FileNotFoundError, sqlite3.OperationalError, sqlite3.DatabaseError)):
        capture_evidence_snapshot(path)
    if path_kind == "missing":
        assert not path.exists()


def test_worker_read_only_uri_handles_special_path(tmp_path: Path) -> None:
    path = tmp_path / "catalog #1% with spaces—é.sqlite3"
    db = Database(path)
    try:
        _add(db, "special")
    finally:
        db.close()
    snapshot = capture_evidence_snapshot(path)
    assert snapshot.total == 1


def test_windows_drive_uri_uses_standard_file_uri_encoding() -> None:
    path = PureWindowsPath(r"C:\evidence #1%\café with spaces.sqlite3")
    assert _readonly_sqlite_uri_for_resolved_path(path, windows=True) == (
        "file:///C:/evidence%20%231%25/caf%C3%A9%20with%20spaces.sqlite3?mode=ro"
    )


def test_windows_unc_uri_fails_closed() -> None:
    path = PureWindowsPath(r"\\server\share\catalog.sqlite3")
    with pytest.raises(ValueError, match="UNC"):
        _readonly_sqlite_uri_for_resolved_path(path, windows=True)


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows SQLite/path semantics")
def test_native_windows_drive_path_with_special_characters(tmp_path: Path) -> None:
    path = tmp_path / "catalog Unicode #1% with spaces.sqlite3"
    assert path.drive
    db = Database(path)
    try:
        _add(db, "native-windows")
    finally:
        db.close()
    assert capture_evidence_snapshot(path).total == 1
