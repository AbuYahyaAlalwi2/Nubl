from __future__ import annotations

import hashlib
import os
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from nubl.core.database import Database
from nubl.core.evidence import EvidenceStore


class EvidenceHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = Database(self.root / "test.sqlite3")
        self.store = EvidenceStore(self.root / "evidence", self.db)

    def tearDown(self) -> None:
        self.db.close()
        self.tmp.cleanup()

    def _save(self, store: EvidenceStore, content: bytes) -> dict:
        return store.save(content, kind="note", tool_name="test", tool_version="1")

    @staticmethod
    def _make_writable(path: Path) -> None:
        """Allow the test to replace a POSIX read-only published object."""
        if os.name == "nt":
            path.chmod(0o600)

    def test_concurrent_same_digest_never_publishes_partial_content(self) -> None:
        content = b"immutable evidence" * 1024
        stores = [EvidenceStore(self.root / "evidence", Database(self.root / f"db-{i}.sqlite3")) for i in range(2)]
        results: list[dict] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(2)

        def worker(store: EvidenceStore) -> None:
            try:
                barrier.wait()
                results.append(self._save(store, content))
            except BaseException as exc:  # make both worker failures visible
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(store,)) for store in stores]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        for store in stores:
            store.database.close()

        self.assertFalse(errors)
        self.assertEqual(len(results), 2)
        final_path = Path(results[0]["file_path"])
        self.assertEqual(final_path.read_bytes(), content)
        self.assertEqual(hashlib.sha256(final_path.read_bytes()).hexdigest(), results[0]["sha256"])
        self.assertEqual(list(final_path.parent.glob(".*.tmp")), [])

    def test_existing_mismatched_file_is_rejected_without_replacement(self) -> None:
        content = b"expected"
        digest = hashlib.sha256(content).hexdigest()
        path = self.root / "evidence" / digest[:2] / f"{digest}.bin"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"tampered")

        with self.assertRaises(IOError):
            self._save(self.store, content)
        self.assertEqual(path.read_bytes(), b"tampered")
        self.assertEqual(list(path.parent.glob(".*.tmp")), [])

    def test_write_error_removes_temporary_file(self) -> None:
        content = b"failure case"
        with patch("nubl.core.evidence.os.fsync", side_effect=OSError("disk error")):
            with self.assertRaises(OSError):
                self._save(self.store, content)

        digest = hashlib.sha256(content).hexdigest()
        folder = self.root / "evidence" / digest[:2]
        self.assertEqual(list(folder.glob(".*.tmp")), [])
        self.assertFalse((folder / f"{digest}.bin").exists())

    def test_temporary_cleanup_removes_read_only_staging_file(self) -> None:
        staging = self.root / "evidence" / ".staging.tmp"
        staging.write_bytes(b"partial")
        staging.chmod(0o400)

        EvidenceStore._cleanup_temporary(staging)

        self.assertFalse(staging.exists())

    def test_symlinked_storage_subdirectory_is_rejected(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        content = b"symlink escape"
        digest = hashlib.sha256(content).hexdigest()
        folder = self.root / "evidence" / digest[:2]
        try:
            folder.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable on this platform")

        with self.assertRaises(OSError):
            self._save(self.store, content)
        self.assertEqual(list(outside.iterdir()), [])

    def test_verify_rejects_path_symlink_and_wrong_digest(self) -> None:
        content = b"verified"
        item = self._save(self.store, content)
        self.assertTrue(self.store.verify(item))
        item["sha256"] = "0" * 64
        self.assertFalse(self.store.verify(item))

        outside = self.root / "outside.bin"
        outside.write_bytes(content)
        stored = Path(item["file_path"])
        self._make_writable(stored)
        stored.unlink()
        try:
            stored.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable on this platform")
        self.assertFalse(self.store.verify(item))


if __name__ == "__main__":
    unittest.main()
