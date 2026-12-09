from __future__ import annotations

import hashlib
import sqlite3
import threading
from pathlib import Path

import pytest

from nubl.core.database import Database
from nubl.core.evidence import EvidenceDatabaseCommitError, EvidenceStore
from nubl.core.evidence_consistency import audit_evidence_consistency


def _save(store: EvidenceStore, content: bytes) -> dict:
    return store.save(content, kind="note", tool_name="test", tool_version="1")


def test_database_failure_after_publish_is_explicit_and_audit_only(tmp_path: Path) -> None:
    database = Database(tmp_path / "db.sqlite3")
    try:
        store = EvidenceStore(tmp_path / "evidence", database)
        content = b"db failure leaves a recoverable object"
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(
                database,
                "insert_evidence",
                lambda item: (_ for _ in ()).throw(
                    sqlite3.IntegrityError("FOREIGN KEY constraint failed")
                ),
            )
            with pytest.raises(EvidenceDatabaseCommitError) as caught:
                _save(store, content)

        error = caught.value
        digest = hashlib.sha256(content).hexdigest()
        path = Path(error.item["file_path"])
        assert error.published is True
        assert error.__cause__ is not None
        assert isinstance(error.__cause__, sqlite3.IntegrityError)
        assert error.recovery == {
            "action": "audit_evidence_consistency",
            "sha256": digest,
            "file_path": str(path),
            "database_row_committed": False,
            "object_may_be_shared": True,
            "automatic_delete": False,
        }
        assert path.read_bytes() == content
        report = audit_evidence_consistency(database, store.root)
        assert report.database_rows == 0
        assert report.unreferenced_files == (f"{digest[:2]}/{digest}.bin",)
        assert not report.ok
    finally:
        database.close()


def test_verify_preserves_historical_class_api_without_bypassing_instance_bounds(tmp_path: Path) -> None:
    database = Database(tmp_path / "db.sqlite3")
    try:
        store = EvidenceStore(tmp_path / "evidence", database)
        item = _save(store, b"class API compatibility")
        assert EvidenceStore.verify(item) is True
        assert EvidenceStore.verify(item=item) is True
        assert store.verify(item) is True

        outside = tmp_path / "outside.bin"
        outside.write_bytes(b"class API compatibility")
        outside_item = dict(item, file_path=str(outside))
        # The legacy class call has no store root to enforce; the instance
        # call must retain the stronger trusted-store boundary.
        assert EvidenceStore.verify(outside_item) is True
        assert store.verify(outside_item) is False
    finally:
        database.close()


def test_shared_published_object_is_never_deleted_on_second_db_failure(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    first_db = Database(tmp_path / "first.sqlite3")
    second_db = Database(tmp_path / "second.sqlite3")
    try:
        first = EvidenceStore(root, first_db)
        second = EvidenceStore(root, second_db)
        content = b"shared content-addressed object"
        original = _save(first, content)
        path = Path(original["file_path"])
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(
                second_db,
                "insert_evidence",
                lambda item: (_ for _ in ()).throw(sqlite3.DatabaseError("locked")),
            )
            with pytest.raises(EvidenceDatabaseCommitError):
                _save(second, content)
        assert path.exists()
        assert path.read_bytes() == content
        assert audit_evidence_consistency(first_db, root).ok
        digest = hashlib.sha256(content).hexdigest()
        assert audit_evidence_consistency(second_db, root).unreferenced_files == (
            f"{digest[:2]}/{digest}.bin",
        )
    finally:
        first_db.close()
        second_db.close()


def test_concurrent_publish_with_one_db_failure_keeps_one_valid_object(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    databases = [Database(tmp_path / f"db-{index}.sqlite3") for index in range(2)]
    stores = [EvidenceStore(root, database) for database in databases]
    content = b"concurrent publication" * 4096
    barrier = threading.Barrier(2)
    successes: list[dict] = []
    failures: list[EvidenceDatabaseCommitError] = []

    def worker(store: EvidenceStore, fail_db: bool) -> None:
        barrier.wait()
        if fail_db:
            original = store.database.insert_evidence
            store.database.insert_evidence = lambda item: (_ for _ in ()).throw(
                sqlite3.DatabaseError("simulated failure")
            )
        try:
            successes.append(_save(store, content))
        except EvidenceDatabaseCommitError as error:
            failures.append(error)
        finally:
            if fail_db:
                store.database.insert_evidence = original

    threads = [
        threading.Thread(target=worker, args=(stores[0], False)),
        threading.Thread(target=worker, args=(stores[1], True)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
    try:
        assert all(not thread.is_alive() for thread in threads)
        assert len(successes) == 1
        assert len(failures) == 1
        path = Path(successes[0]["file_path"])
        assert path.read_bytes() == content
        assert hashlib.sha256(path.read_bytes()).hexdigest() == successes[0]["sha256"]
        assert list(path.parent.glob(".*.tmp")) == []
        assert audit_evidence_consistency(databases[0], root).ok
        digest = hashlib.sha256(content).hexdigest()
        assert audit_evidence_consistency(databases[1], root).unreferenced_files == (
            f"{digest[:2]}/{digest}.bin",
        )
    finally:
        for database in databases:
            database.close()


def test_evidence_store_rejects_symlink_root_before_resolution(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "evidence-link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"symlink creation is unavailable: {exc}")
    database = Database(tmp_path / "db.sqlite3")
    try:
        with pytest.raises(ValueError, match="symlink"):
            EvidenceStore(link, database)
    finally:
        database.close()


def test_evidence_store_rejects_symlinked_parent(tmp_path: Path) -> None:
    target = tmp_path / "trusted-target"
    target.mkdir()
    parent_link = tmp_path / "parent link"
    try:
        parent_link.symlink_to(target, target_is_directory=True)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"symlink creation is unavailable: {exc}")
    database = Database(tmp_path / "db.sqlite3")
    try:
        with pytest.raises(ValueError, match="موثوقاً"):
            EvidenceStore(parent_link / "evidence", database)
    finally:
        database.close()


@pytest.mark.skipif(__import__("os").name != "nt", reason="Windows reparse-point check")
def test_windows_reparse_root_is_rejected_when_platform_exposes_it(tmp_path: Path) -> None:
    # A directory junction is a reparse point.  Keep spaces in every relevant
    # path component so the quoted mklink command is exercised on Windows.
    parent = tmp_path / "parent with spaces"
    root = parent / "root with spaces"
    target = root / "target with spaces"
    target.mkdir(parents=True)
    link = root / "junction with spaces"
    import subprocess

    command = f'mklink /J "{link}" "{target}"'
    result = subprocess.run(
        ["cmd", "/d", "/c", command],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.fail(
            "mklink failed (this is not treated as a test skip): "
            f"{result.stderr.strip() or result.stdout.strip()}"
        )
    database = Database(tmp_path / "db.sqlite3")
    try:
        with pytest.raises(ValueError):
            EvidenceStore(link, database)
    finally:
        database.close()
