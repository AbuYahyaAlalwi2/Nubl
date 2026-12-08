from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nubl.core.database import Database
from nubl.core.derivation import (
    MAX_EVIDENCE_COUNT,
    MAX_MARKER_LENGTH,
    MAX_MARKERS,
    DerivationEngine,
    DerivationError,
    EvidenceIntegrityError,
)
from nubl.core.evidence import EvidenceStore


class DerivationHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.db = Database(root / "nubl.sqlite3")
        self.store = EvidenceStore(root / "evidence", self.db)
        self.engine = DerivationEngine(self.db, self.store)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def add(self, content: bytes):
        return self.store.save(content, kind="fixture", tool_name="test", tool_version="1")

    @staticmethod
    def _make_writable(path: Path) -> None:
        """Allow the test to replace a POSIX read-only published object."""
        if os.name == "nt":
            path.chmod(0o600)

    def test_evidence_count_limit_is_rejected(self):
        ids = [self.add(f"evidence-{i}".encode())["id"] for i in range(MAX_EVIDENCE_COUNT + 1)]
        with self.assertRaises(DerivationError):
            self.engine.derive(ids)

    def test_marker_count_and_length_limits_are_rejected(self):
        too_many = self.add(("\n".join("NUBL-FINDING: x" for _ in range(MAX_MARKERS + 1))).encode())
        with self.assertRaises(DerivationError):
            self.engine.derive([too_many["id"]])

        too_long = self.add(("NUBL-FINDING: " + "x" * (MAX_MARKER_LENGTH + 1)).encode())
        with self.assertRaises(DerivationError):
            self.engine.derive([too_long["id"]])

    def test_total_evidence_size_limit_is_rejected(self):
        first = self.add(b"a" * 8)
        second = self.add(b"b" * 8)
        with patch("nubl.core.derivation.MAX_TOTAL_EVIDENCE_BYTES", 15):
            with self.assertRaises(DerivationError):
                self.engine.derive([first["id"], second["id"]])

    def test_database_lock_is_not_held_during_file_read(self):
        lock_owned = []
        original = self.engine._read_verified_file

        def read(item):
            lock_owned.append(self.db._lock._is_owned())
            return original(item)

        item = self.add(b"NUBL-FINDING: outside lock")
        with patch.object(self.engine, "_read_verified_file", side_effect=read):
            self.engine.derive([item["id"]])
        self.assertEqual(lock_owned, [False])

    def test_symlink_leaf_is_rejected_when_supported(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlink unavailable")
        item = self.add(b"NUBL-FINDING: safe")
        path = Path(item["file_path"])
        target = path.with_name("target.bin")
        target.write_bytes(path.read_bytes())
        self._make_writable(path)
        path.unlink()
        try:
            path.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        with self.assertRaises(EvidenceIntegrityError):
            self.engine.derive([item["id"]])


if __name__ == "__main__":
    unittest.main()
