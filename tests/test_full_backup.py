from __future__ import annotations

import json
import sqlite3
import zipfile
from pathlib import Path

import pytest

from nubl.core.full_backup import (
    FullBackupError,
    FullBackupIntegrityError,
    create_full_backup,
    inspect_full_backup,
)


def make_source(tmp_path: Path) -> tuple[Path, Path, Path, str]:
    db = tmp_path / "nubl.sqlite3"
    root = tmp_path / "evidence"
    root.mkdir()
    content = b"shared evidence bytes"
    digest = __import__("hashlib").sha256(content).hexdigest()
    path = root / digest[:2] / f"{digest}.bin"
    path.parent.mkdir()
    path.write_bytes(content)
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE evidence (id TEXT, file_path TEXT, sha256 TEXT)")
        conn.execute("INSERT INTO evidence VALUES (?, ?, ?)", ("one", str(path), digest))
        conn.execute("INSERT INTO evidence VALUES (?, ?, ?)", ("two", str(path), digest))
        conn.commit()
    return db, root, path, digest


def test_full_export_and_inspection_preserve_shared_file_once(tmp_path: Path) -> None:
    db, root, _, digest = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    assert create_full_backup(db, root, archive) == archive
    report = inspect_full_backup(archive)
    assert report.evidence_files == 1
    assert report.evidence_bytes == len(b"shared evidence bytes")
    with zipfile.ZipFile(archive) as bundle:
        names = bundle.namelist()
        assert names.count(f"evidence/{digest[:2]}/{digest}.bin") == 1
        manifest = json.loads(bundle.read("manifest.json"))
        assert manifest["encrypted"] is False
        assert len(manifest["evidence"]) == 2
        assert manifest["evidence"][0]["file"] == manifest["evidence"][1]["file"]
    assert not list(tmp_path.glob(".nubl-inspect-*.sqlite3"))


def test_manifest_file_sha256_must_match_database_record(tmp_path: Path) -> None:
    db, root, _, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    create_full_backup(db, root, archive)
    changed = tmp_path / "sha-mismatch.zip"
    replacement = b"different evidence!!!"
    replacement_digest = __import__("hashlib").sha256(replacement).hexdigest()
    with zipfile.ZipFile(archive) as original, zipfile.ZipFile(changed, "w") as output:
        for info in original.infolist():
            data = original.read(info.filename)
            if info.filename == "manifest.json":
                manifest = json.loads(data)
                manifest["files"][0]["sha256"] = replacement_digest
                data = json.dumps(manifest).encode()
            elif info.filename.startswith("evidence/"):
                data = replacement
            output.writestr(info, data)
    with pytest.raises(FullBackupIntegrityError, match="SHA-256 سجل الدليل"):
        inspect_full_backup(changed)


def test_duplicate_manifest_evidence_ids_are_rejected(tmp_path: Path) -> None:
    db, root, _, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    create_full_backup(db, root, archive)
    changed = tmp_path / "duplicate-evidence-id.zip"
    with zipfile.ZipFile(archive) as original, zipfile.ZipFile(changed, "w") as output:
        for info in original.infolist():
            data = original.read(info.filename)
            if info.filename == "manifest.json":
                manifest = json.loads(data)
                manifest["evidence"][1]["id"] = manifest["evidence"][0]["id"]
                data = json.dumps(manifest).encode()
            output.writestr(info, data)
    with pytest.raises(FullBackupIntegrityError, match="مكررة"):
        inspect_full_backup(changed)


def test_output_inside_evidence_and_existing_output_are_rejected(tmp_path: Path) -> None:
    db, root, _, _ = make_source(tmp_path)
    with pytest.raises(FullBackupError):
        create_full_backup(db, root, root / "nested.zip")
    archive = tmp_path / "full.zip"
    archive.write_bytes(b"keep")
    with pytest.raises(FullBackupError):
        create_full_backup(db, root, archive)
    assert archive.read_bytes() == b"keep"


def test_symlink_and_missing_or_mismatched_evidence_are_rejected(tmp_path: Path) -> None:
    db, root, path, digest = make_source(tmp_path)
    link = root / "link.bin"
    try:
        link.symlink_to(path)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(FullBackupIntegrityError):
        create_full_backup(db, root, tmp_path / "full.zip")

    link.unlink()
    path.write_bytes(b"changed")
    with pytest.raises(FullBackupIntegrityError):
        create_full_backup(db, root, tmp_path / "mismatch.zip")


def test_open_transaction_is_rejected_and_failure_leaves_no_archive(tmp_path: Path) -> None:
    db, root, _, _ = make_source(tmp_path)
    conn = sqlite3.connect(db)
    try:
        conn.execute("INSERT INTO evidence VALUES ('unsaved', 'x', '" + "0" * 64 + "')")
        with pytest.raises(FullBackupError, match="المعاملة"):
            create_full_backup(conn, root, tmp_path / "full.zip")
    finally:
        conn.rollback()
        conn.close()
    assert not (tmp_path / "full.zip").exists()
    assert not list(tmp_path.glob(".nubl-full-*.zip"))


def test_tampered_member_and_traversal_are_rejected_without_restore(tmp_path: Path) -> None:
    db, root, _, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    create_full_backup(db, root, archive)
    tampered = tmp_path / "tampered.zip"
    with zipfile.ZipFile(archive) as original, zipfile.ZipFile(tampered, "w") as changed:
        for info in original.infolist():
            data = original.read(info.filename)
            if info.filename.startswith("evidence/"):
                data += b"tamper"
            changed.writestr(info.filename, data)
    with pytest.raises(FullBackupIntegrityError):
        inspect_full_backup(tampered)

    traversal = tmp_path / "traversal.zip"
    with zipfile.ZipFile(traversal, "w") as bundle:
        bundle.writestr("../escape", b"bad")
        bundle.writestr("manifest.json", b"{}")
    with pytest.raises(FullBackupIntegrityError):
        inspect_full_backup(traversal)
    assert not (tmp_path.parent / "escape").exists()


def test_archive_is_unencrypted_and_no_restore_api_is_exposed() -> None:
    import nubl.core.full_backup as module

    assert module.FullBackupReport.encrypted is False
    assert not hasattr(module, "restore_full_backup")


def test_manifest_file_must_bind_to_db_path_and_existing_member(tmp_path: Path) -> None:
    db, root, _, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    create_full_backup(db, root, archive)
    changed = tmp_path / "fake-file.zip"
    with zipfile.ZipFile(archive) as original, zipfile.ZipFile(changed, "w") as output:
        for info in original.infolist():
            data = original.read(info.filename)
            if info.filename == "manifest.json":
                manifest = json.loads(data)
                manifest["evidence"][0]["file"] = "00/not-present.bin"
                data = json.dumps(manifest).encode()
            output.writestr(info, data)
    with pytest.raises(FullBackupIntegrityError):
        inspect_full_backup(changed)


def test_duplicate_zip_members_are_rejected_even_when_sets_match(tmp_path: Path) -> None:
    db, root, _, _ = make_source(tmp_path)
    archive = tmp_path / "full.zip"
    create_full_backup(db, root, archive)
    duplicate = tmp_path / "duplicate.zip"
    with zipfile.ZipFile(archive) as original, zipfile.ZipFile(duplicate, "w") as output:
        for info in original.infolist():
            output.writestr(info, original.read(info.filename))
        output.writestr("manifest.json", original.read("manifest.json"))
    with pytest.raises(FullBackupIntegrityError, match="مكررة"):
        inspect_full_backup(duplicate)


def test_manifest_size_is_rejected_before_reading_it(tmp_path: Path) -> None:
    archive = tmp_path / "oversized-manifest.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as bundle:
        bundle.writestr("database.sqlite3", b"not a database")
        bundle.writestr("manifest.json", b"x" * (32 * 1024 * 1024 + 1))
    with pytest.raises(FullBackupIntegrityError, match="كبير جداً"):
        inspect_full_backup(archive)


def test_each_evidence_member_limit_is_checked_before_extraction(tmp_path: Path) -> None:
    archive = tmp_path / "oversized-evidence.zip"
    digest = "0" * 64
    manifest = {
        "format": "nubl-full-backup", "version": 1, "encrypted": False,
        "database": {"member": "database.sqlite3", "sha256": digest, "bytes": 0},
        "evidence": [],
        "files": [{"member": "evidence/a.bin", "sha256": digest, "bytes": 512 * 1024 * 1024 + 1}],
    }
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as bundle:
        bundle.writestr("database.sqlite3", b"")
        bundle.writestr("evidence/a.bin", b"")
        bundle.writestr("manifest.json", json.dumps(manifest))
    with pytest.raises(FullBackupIntegrityError):
        inspect_full_backup(archive)


def test_windows_drive_path_is_not_misclassified_as_a_url() -> None:
    import nubl.core.full_backup as module

    # On Windows this reaches native Path containment; on POSIX the path is
    # correctly rejected as outside the local root, but never as a URL scheme.
    with pytest.raises(FullBackupIntegrityError) as failure:
        module._safe_relative(Path("/tmp/evidence").resolve(), r"C:\\tmp\\evidence\\file.bin")
    assert "روابط" not in str(failure.value)
