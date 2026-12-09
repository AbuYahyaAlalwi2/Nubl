from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from nubl.core.database import Database
from nubl.core.evidence import EvidenceStore
from nubl.core.evidence_consistency import audit_evidence_consistency


def test_consistent_store_and_database_are_clean(tmp_path: Path) -> None:
    database = Database(tmp_path / "nubl.sqlite3")
    try:
        store = EvidenceStore(tmp_path / "evidence", database)
        item = store.save(b"recorded", kind="note", tool_name="test", tool_version="1")
        report = audit_evidence_consistency(database, store.root)
        assert report.ok
        assert report.database_rows == 1
        assert report.missing_files == ()
        assert report.outside_root == ()
        assert report.unreferenced_files == ()
        assert report.hash_mismatches == ()
        assert item["file_path"]
    finally:
        database.close()


def test_missing_and_orphaned_files_are_reported(tmp_path: Path) -> None:
    database = Database(tmp_path / "nubl.sqlite3")
    try:
        store = EvidenceStore(tmp_path / "evidence", database)
        item = store.save(b"will disappear", kind="note", tool_name="test", tool_version="1")
        Path(item["file_path"]).unlink()
        orphan = b"orphan"
        digest = hashlib.sha256(orphan).hexdigest()
        orphan_path = store.root / digest[:2] / f"{digest}.bin"
        orphan_path.parent.mkdir(parents=True)
        orphan_path.write_bytes(orphan)

        report = audit_evidence_consistency(database, store.root)
        assert not report.ok
        missing_digest = hashlib.sha256(b"will disappear").hexdigest()
        assert report.missing_files == (f"{missing_digest[:2]}/{missing_digest}.bin",)
        assert report.unreferenced_files == (f"{digest[:2]}/{digest}.bin",)
    finally:
        database.close()


def test_database_hash_mismatch_is_reported(tmp_path: Path) -> None:
    database = Database(tmp_path / "nubl.sqlite3")
    try:
        store = EvidenceStore(tmp_path / "evidence", database)
        item = store.save(b"recorded", kind="note", tool_name="test", tool_version="1")
        with database.transaction() as connection:
            connection.execute(
                "UPDATE evidence SET sha256=? WHERE id=?", ("0" * 64, item["id"])
            )
        report = audit_evidence_consistency(database, store.root)
        assert not report.ok
        digest = hashlib.sha256(b"recorded").hexdigest()
        assert report.hash_mismatches == (f"{digest[:2]}/{digest}.bin",)
    finally:
        database.close()


def test_database_path_outside_store_is_reported_without_reading_it(tmp_path: Path) -> None:
    database = Database(tmp_path / "nubl.sqlite3")
    try:
        store = EvidenceStore(tmp_path / "evidence", database)
        outside = tmp_path / "outside.bin"
        outside.write_bytes(b"not in store")
        digest = hashlib.sha256(outside.read_bytes()).hexdigest()
        database.insert_evidence({
            "id": "outside-row",
            "program_id": None,
            "asset_host": None,
            "kind": "fixture",
            "source_url": None,
            "captured_at": "2026-01-01T00:00:00+00:00",
            "tool_name": "test",
            "tool_version": "1",
            "capability_id": None,
            "sha256": digest,
            "file_path": str(outside),
            "sensitivity": "unclassified",
            "metadata": {},
        })
        report = audit_evidence_consistency(database, store.root)
        assert not report.ok
        assert report.outside_root == (str(outside),)
        assert report.missing_files == ()
    finally:
        database.close()


def test_database_path_through_symlinked_parent_is_outside_store(
    tmp_path: Path,
) -> None:
    database = Database(tmp_path / "nubl.sqlite3")
    try:
        store = EvidenceStore(tmp_path / "evidence", database)
        outside = tmp_path / "outside"
        outside.mkdir()
        target = outside / "evidence.bin"
        target.write_bytes(b"outside through parent symlink")
        symlinked_parent = store.root / "linked"
        try:
            symlinked_parent.symlink_to(outside, target_is_directory=True)
        except (NotImplementedError, OSError) as exc:
            pytest.skip(f"creating directory symlinks is unavailable: {exc}")

        database.insert_evidence({
            "id": "symlink-parent-row",
            "program_id": None,
            "asset_host": None,
            "kind": "fixture",
            "source_url": None,
            "captured_at": "2026-01-01T00:00:00+00:00",
            "tool_name": "test",
            "tool_version": "1",
            "capability_id": None,
            "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
            "file_path": str(symlinked_parent / target.name),
            "sensitivity": "unclassified",
            "metadata": {},
        })

        report = audit_evidence_consistency(database, store.root)
        assert not report.ok
        assert report.outside_root == (str(symlinked_parent / target.name),)
        assert report.missing_files == ()
    finally:
        database.close()


def test_invalid_store_file_remains_a_store_audit_failure(tmp_path: Path) -> None:
    database = Database(tmp_path / "nubl.sqlite3")
    try:
        store = EvidenceStore(tmp_path / "evidence", database)
        digest = "a" * 64
        path = store.root / "aa" / f"{digest}.bin"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"tampered")
        report = audit_evidence_consistency(database, store.root)
        assert not report.ok
        assert report.store_audit.invalid_files == ("aa/" + f"{digest}.bin",)
        assert report.unreferenced_files == ()
    finally:
        database.close()


def test_rejects_non_database_argument(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        audit_evidence_consistency(object(), tmp_path)
