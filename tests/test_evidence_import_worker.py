from __future__ import annotations

import threading
from pathlib import Path

import pytest

from nubl.core.database import Database
from nubl.ui.evidence_import_worker import (
    MAX_IMPORT_BYTES,
    EvidenceImportWorkerState,
    ImportCancelledError,
    ImportContractError,
    _read_bounded,
    run_evidence_import_worker,
)


def test_import_worker_reads_and_persists_off_gui_thread(tmp_path: Path) -> None:
    source = tmp_path / "observation.bin"
    source.write_bytes(b"local evidence")
    db_path = tmp_path / "catalog.sqlite3"
    database = Database(db_path)
    program_id = database.add_program("worker test")
    database.close()
    state = EvidenceImportWorkerState()
    thread = threading.Thread(
        target=run_evidence_import_worker,
        args=(state, source, tmp_path / "evidence", db_path),
        kwargs={"kind": "local_note", "program_id": program_id},
    )
    assert threading.get_ident() != thread.ident
    thread.start()
    thread.join(2)
    assert not thread.is_alive()
    assert state.done and isinstance(state.result, dict)
    check = Database(db_path)
    try:
        rows = check.list_evidence()
        assert len(rows) == 1
        assert rows[0]["program_id"] == program_id
        assert rows[0]["metadata"]["source_filename"] == "observation.bin"
    finally:
        check.close()


def test_import_worker_rejects_large_file_before_opening_payload(tmp_path: Path) -> None:
    source = tmp_path / "large.bin"
    with source.open("wb") as handle:
        handle.truncate(MAX_IMPORT_BYTES + 1)
    state = EvidenceImportWorkerState()
    run_evidence_import_worker(
        state, source, tmp_path / "evidence", tmp_path / "catalog.sqlite3",
        kind="local_note", program_id=1,
    )
    assert isinstance(state.result, ValueError)
    assert "الحد" in str(state.result)
    assert not (tmp_path / "catalog.sqlite3").exists()


def test_import_worker_rejects_directory_and_symlink(tmp_path: Path) -> None:
    state = EvidenceImportWorkerState()
    run_evidence_import_worker(
        state, tmp_path, tmp_path / "evidence", tmp_path / "catalog.sqlite3",
        kind="local_note", program_id=1,
    )
    assert isinstance(state.result, ImportContractError)
    source = tmp_path / "real.bin"
    source.write_bytes(b"x")
    link = tmp_path / "link.bin"
    link.symlink_to(source)
    with pytest.raises(ImportContractError):
        _read_bounded(link, EvidenceImportWorkerState())


def test_import_worker_cancel_before_save_is_deterministic(tmp_path: Path) -> None:
    source = tmp_path / "observation.bin"
    source.write_bytes(b"local evidence")
    state = EvidenceImportWorkerState()
    state.cancel()
    run_evidence_import_worker(
        state, source, tmp_path / "evidence", tmp_path / "catalog.sqlite3",
        kind="local_note", program_id=1,
    )
    assert isinstance(state.result, ImportCancelledError)
    assert not (tmp_path / "catalog.sqlite3").exists()


def test_import_worker_concurrent_writes_have_distinct_rows(tmp_path: Path) -> None:
    db_path = tmp_path / "catalog.sqlite3"
    database = Database(db_path)
    program_id = database.add_program("concurrency")
    database.close()
    states = []
    threads = []
    for number in range(2):
        source = tmp_path / f"observation-{number}.bin"
        source.write_bytes(f"evidence-{number}".encode())
        state = EvidenceImportWorkerState()
        states.append(state)
        threads.append(threading.Thread(
            target=run_evidence_import_worker,
            args=(state, source, tmp_path / "evidence", db_path),
            kwargs={"kind": "local_note", "program_id": program_id},
        ))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(3)
    assert all(state.done and isinstance(state.result, dict) for state in states)
    check = Database(db_path)
    try:
        assert len(check.list_evidence()) == 2
    finally:
        check.close()
