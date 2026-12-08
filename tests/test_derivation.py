from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from nubl.core.database import Database
from nubl.core.derivation import (
    RULE_ID,
    RULE_VERSION,
    DerivationEngine,
    DerivationError,
    EvidenceIntegrityError,
)
from nubl.core.evidence import EvidenceStore


class DerivationTests(unittest.TestCase):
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

    def test_versioned_local_rule_derives_candidate_and_links_evidence(self):
        item = self.add(b"observation\nNUBL-FINDING: unsafe redirect\n")
        result = self.engine.derive([item["id"]])
        self.assertEqual((result.rule_id, result.rule_version), (RULE_ID, RULE_VERSION))
        self.assertEqual(result.status, "candidate")
        self.assertFalse(result.confirmed)
        self.assertEqual(result.title, "unsafe redirect")
        self.assertEqual(result.evidence_ids, (item["id"],))
        self.assertEqual(result.evidence_hashes, (item["sha256"],))
        self.assertEqual(len(self.engine.list_results()), 1)
        linked = self.db._conn.execute(
            "SELECT evidence_id,evidence_sha256 FROM derivation_result_evidence WHERE result_id=?",
            (result.id,),
        ).fetchone()
        self.assertEqual(tuple(linked), (item["id"], item["sha256"]))

    def test_same_inputs_are_byte_for_byte_deterministic(self):
        item = self.add(b"NUBL-FINDING: repeatable\n")
        first = self.engine.derive([item["id"]])
        second = self.engine.derive([item["id"]])
        self.assertEqual(first.result_sha256, second.result_sha256)
        self.assertEqual(first.title, second.title)
        self.assertEqual(first.detail, second.detail)
        self.assertEqual(first.confidence, second.confidence)

    def test_replay_works_without_network_and_preserves_hash(self):
        item = self.add(b"NUBL-FINDING: replay me")
        original = self.engine.derive([item["id"]])
        replayed = self.engine.replay(original.id)
        self.assertEqual(replayed.result_sha256, original.result_sha256)
        self.assertFalse(replayed.confirmed)
        self.assertEqual(len(self.engine.list_results()), 2)

    def test_tampered_file_is_rejected_and_no_result_is_saved(self):
        item = self.add(b"NUBL-FINDING: protected")
        Path(item["file_path"]).chmod(0o600)
        Path(item["file_path"]).write_bytes(b"NUBL-FINDING: altered")
        with self.assertRaises(EvidenceIntegrityError):
            self.engine.derive([item["id"]])
        self.assertEqual(self.engine.list_results(), [])

    def test_missing_evidence_and_unknown_rule_are_rejected(self):
        with self.assertRaises(EvidenceIntegrityError):
            self.engine.derive(["missing"])
        item = self.add(b"x")
        with self.assertRaises(DerivationError):
            self.engine.derive([item["id"]], rule_id="other.rule")
        with self.assertRaises(DerivationError):
            self.engine.derive([item["id"]], rule_version="9.9.9")

    def test_non_marker_evidence_is_a_safe_non_finding_candidate(self):
        item = self.add(b"ordinary local note")
        result = self.engine.derive([item["id"]])
        self.assertEqual(result.confidence, 0.0)
        self.assertEqual(result.title, "No deterministic finding")
        self.assertFalse(result.confirmed)

    def test_result_hash_covers_rule_and_evidence_hashes(self):
        item = self.add(b"NUBL-FINDING: hash coverage")
        result = self.engine.derive([item["id"]])
        payload = {
            "rule_id": RULE_ID, "rule_version": RULE_VERSION,
            "evidence_ids": [item["id"]], "evidence_hashes": [item["sha256"]],
            "title": result.title, "detail": result.detail, "confidence": result.confidence,
            "status": "candidate", "confirmed": False,
        }
        expected = hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(result.result_sha256, expected)


if __name__ == "__main__":
    unittest.main()
