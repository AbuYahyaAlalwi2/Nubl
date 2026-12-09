from __future__ import annotations

import tempfile
import unittest
import sqlite3
from pathlib import Path

from nubl.core.database import Database
from nubl.core.derivation import DerivationEngine, DerivationError
from nubl.core.evidence import EvidenceStore


class DerivationReplayAtomicTests(unittest.TestCase):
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

    def _counts(self):
        return (
            self.db._conn.execute("SELECT COUNT(*) FROM derivation_results").fetchone()[0],
            self.db._conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE event_type='derivation.created'"
            ).fetchone()[0],
        )

    def test_hash_mismatch_leaves_no_result_or_audit(self):
        item = self.add(b"NUBL-FINDING: atomic replay")
        original = self.engine.derive([item["id"]])
        before = self._counts()
        self.db._conn.execute(
            "UPDATE derivation_results SET result_sha256=? WHERE id=?",
            ("0" * 64, original.id),
        )
        self.db._conn.commit()

        with self.assertRaisesRegex(DerivationError, "غير حتمية"):
            self.engine.replay(original.id)

        self.assertEqual(self._counts(), before)
        self.assertEqual(len(self.engine.list_results()), 1)

    def test_successful_replay_persists_result_and_audit(self):
        item = self.add(b"NUBL-FINDING: successful replay")
        original = self.engine.derive([item["id"]])

        replayed = self.engine.replay(original.id)

        self.assertNotEqual(replayed.id, original.id)
        self.assertEqual(replayed.result_sha256, original.result_sha256)
        self.assertEqual(self._counts(), (2, 2))

    def test_database_error_rolls_back_result_and_audit_together(self):
        item = self.add(b"NUBL-FINDING: rollback")
        original = self.engine.derive([item["id"]])
        before = self._counts()
        self.db._conn.execute(
            """CREATE TRIGGER fail_derivation_audit
               BEFORE INSERT ON audit_log
               WHEN NEW.event_type = 'derivation.created'
               BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END"""
        )
        self.db._conn.commit()

        with self.assertRaisesRegex(sqlite3.IntegrityError, "injected audit failure"):
            self.engine.replay(original.id)

        self.assertEqual(self._counts(), before)


if __name__ == "__main__":
    unittest.main()
