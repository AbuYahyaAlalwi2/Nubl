import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.runner.evidence_store import EvidenceStore
from storage import Database


class RunnerEvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program("Local evidence test")
        self.source = self.root / "evidence.txt"
        self.source.write_text("synthetic local evidence\n", encoding="utf-8")
        self.evidence_id = self.db.add_evidence(
            self.program_id,
            "test",
            self.source,
        )
        self.store = EvidenceStore(self.db)

    def tearDown(self):
        self.temporary.cleanup()

    def test_registers_existing_evidence_with_hash_and_audit(self):
        artifact_id = self.store.register_artifact(
            self.evidence_id,
            "source",
            {"source_kind": "local_import"},
        )
        artifacts = self.store.artifacts_for_evidence(self.evidence_id)
        expected_hash = hashlib.sha256(self.source.read_bytes()).hexdigest()

        self.assertEqual(artifacts[0]["id"], artifact_id)
        self.assertEqual(artifacts[0]["source_sha256"], expected_hash)
        self.assertEqual(artifacts[0]["artifact_sha256"], expected_hash)
        self.assertEqual(artifacts[0]["metadata"], {"source_kind": "local_import"})
        self.assertTrue(self.store.verify_evidence(self.evidence_id)["ok"])
        self.assertTrue(self.db.verify_audit_chain()["ok"])

    def test_migration_is_idempotent_and_does_not_change_core_schema_version(self):
        with self.db.connect() as connection:
            version_before = connection.execute("PRAGMA user_version").fetchone()[0]

        self.store.initialize()

        with self.db.connect() as connection:
            version_after = connection.execute("PRAGMA user_version").fetchone()[0]
            table = connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name = 'runner_artifacts'"
            ).fetchone()
        self.assertEqual(version_after, version_before)
        self.assertIsNotNone(table)

    def test_rejects_sensitive_or_unapproved_metadata(self):
        with self.assertRaises(ValueError):
            self.store.register_artifact(
                self.evidence_id,
                "source",
                {"tool_name": "api_key=example"},
            )
        with self.assertRaises(ValueError):
            self.store.register_artifact(
                self.evidence_id,
                "source",
                {"absolute_path": "C:\\private\\evidence.txt"},
            )

    def test_artifact_rows_are_append_only(self):
        artifact_id = self.store.register_artifact(self.evidence_id, "source")
        with (
            self.assertRaises(sqlite3.IntegrityError),
            self.db.connect(write=True) as connection,
        ):
            connection.execute(
                "UPDATE runner_artifacts SET artifact_type = 'report' WHERE id = ?",
                (artifact_id,),
            )


if __name__ == "__main__":
    unittest.main()
