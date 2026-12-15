import hashlib
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from storage import Database


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program(
            "Example Program", "Test platform", "https://example.invalid/policy"
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_policy_versions_are_hashed_and_diffed(self):
        self.db.add_policy(self.program_id, "https://example.invalid/policy", "Allowed: a.example")
        self.db.add_policy(self.program_id, "https://example.invalid/policy", "Allowed: b.example")
        versions = self.db.policies(self.program_id)
        self.assertEqual(len(versions), 2)
        self.assertEqual(
            versions[0]["sha256"],
            hashlib.sha256(versions[0]["content"].encode("utf-8")).hexdigest(),
        )
        self.assertIn("-Allowed: a.example", self.db.policy_diff(self.program_id))
        self.assertIn("+Allowed: b.example", self.db.policy_diff(self.program_id))

    def test_conversations_and_messages_persist_without_logging_message_content(self):
        conversation_id = self.db.create_conversation()
        self.db.add_message(conversation_id, "user", "اعرض البرامج")
        self.db.add_message(conversation_id, "assistant", "لا توجد برامج أخرى")
        conversations = self.db.conversations()
        self.assertEqual(conversations[0]["id"], conversation_id)
        self.assertEqual(conversations[0]["title"], "اعرض البرامج")
        self.assertEqual(
            [item["role"] for item in self.db.conversation_messages(conversation_id)],
            ["user", "assistant"],
        )
        self.assertNotIn("اعرض البرامج", str(self.db.audit_entries()))
        with self.assertRaises(ValueError):
            self.db.add_message(conversation_id, "shell", "whoami")

    def test_version_two_database_is_backed_up_before_chat_schema_migration(self):
        with self.db.connect(write=True) as connection:
            connection.execute("DROP TABLE messages")
            connection.execute("DROP TABLE conversations")
            connection.execute("PRAGMA user_version = 2")
        migrated = Database(self.db.path)
        conversation_id = migrated.create_conversation()
        migrated.add_message(conversation_id, "user", "اعرض النتائج")
        self.assertEqual(len(migrated.conversation_messages(conversation_id)), 1)
        self.assertTrue(list(self.root.glob("nubl.pre-migration-*.zip")))

    def test_policy_capture_saves_text_and_screenshot_together(self):
        screenshot = b"\x89PNG\r\n\x1a\nsynthetic screenshot"
        policy_id, evidence_id = self.db.add_policy_capture(
            self.program_id,
            "https://example.invalid/policy",
            "Public policy text",
            screenshot,
        )
        self.assertEqual(self.db.policies(self.program_id)[0]["id"], policy_id)
        evidence = self.db.evidence()[0]
        self.assertEqual(evidence["id"], evidence_id)
        stored_path = self.db.resolve_evidence_path(evidence["stored_path"])
        self.assertEqual(stored_path.read_bytes(), screenshot)

    def test_evidence_rows_cannot_be_updated_or_deleted(self):
        _, evidence_id = self.db.add_policy_capture(
            self.program_id,
            "https://example.invalid/policy",
            "Public policy text",
            b"\x89PNG\r\n\x1a\nsynthetic screenshot",
        )
        with self.db.connect(write=True) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE evidence SET sha256 = 'tampered' WHERE id = ?",
                    (evidence_id,),
                )
        with self.db.connect(write=True) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM evidence WHERE id = ?", (evidence_id,))
        self.assertEqual(self.db.evidence()[0]["id"], evidence_id)

    def test_evidence_scope_findings_and_backup_persist(self):
        self.db.add_asset(
            self.program_id, "domain", "a.example", "in_scope",
            "https://example.invalid/policy",
        )
        source = self.root / "note.txt"
        source.write_text("Sanitized evidence", encoding="utf-8")
        evidence_id = self.db.add_evidence(self.program_id, "note", source)
        evidence = self.db.evidence()[0]
        self.assertEqual(evidence["id"], evidence_id)
        self.assertEqual(
            evidence["sha256"],
            hashlib.sha256(source.read_bytes()).hexdigest(),
        )
        other_program = self.db.add_program("Other program")
        with self.assertRaises(ValueError):
            self.db.add_finding(
                other_program, "Wrong link", "", "candidate", "low", evidence_id
            )
        self.db.add_finding(
            self.program_id, "Manual observation", "Needs review",
            "candidate", "low", evidence_id,
        )
        self.assertIn("Manual observation", self.db.report(self.program_id))
        self.assertGreaterEqual(len(self.db.audit_entries()), 3)

        backup_path = self.root / "backup.zip"
        self.db.backup_archive(backup_path)
        with zipfile.ZipFile(backup_path) as archive:
            names = archive.namelist()
            self.assertIn("nubl.sqlite3", names)
            self.assertTrue(any(name.startswith("evidence/") for name in names))
        verification = self.db.verify_backup(backup_path)
        self.assertTrue(verification["ok"])
        restored_database = Database.restore_archive(
            backup_path, self.root / "restored"
        )
        restored = Database(restored_database)
        self.assertEqual(restored.counts()["programs"], 2)
        self.assertTrue(all(item["ok"] for item in restored.verify_evidence()))
        with self.assertRaises(ValueError):
            self.db.backup_archive(self.db.path)

    def test_evidence_tampering_is_detected(self):
        source = self.root / "note.txt"
        source.write_text("original evidence", encoding="utf-8")
        self.db.add_evidence(self.program_id, "note", source)
        record = self.db.evidence()[0]
        self.db.resolve_evidence_path(record["stored_path"]).write_text(
            "changed evidence", encoding="utf-8"
        )
        result = self.db.verify_evidence()
        self.assertFalse(result[0]["ok"])
        self.assertIn("SHA-256", result[0]["message"])

    def test_import_rejects_fake_file_signatures(self):
        source = self.root / "fake.png"
        source.write_bytes(b"not a PNG")
        with self.assertRaisesRegex(ValueError, "لا يطابق صيغة PNG"):
            self.db.add_evidence(self.program_id, "image", source)
        self.assertEqual(self.db.evidence(), [])

    def test_backup_manifest_detects_modified_evidence(self):
        source = self.root / "note.txt"
        source.write_text("backup evidence", encoding="utf-8")
        self.db.add_evidence(self.program_id, "note", source)
        backup = self.root / "backup.zip"
        self.db.backup_archive(backup)
        tampered = self.root / "tampered.zip"
        with zipfile.ZipFile(backup, "r") as source_archive:
            with zipfile.ZipFile(tampered, "w") as target_archive:
                for name in source_archive.namelist():
                    payload = source_archive.read(name)
                    if name.startswith("evidence/"):
                        payload += b"tampered"
                    target_archive.writestr(name, payload)
        with self.assertRaisesRegex(ValueError, "حجم ملف|بصمة"):
            self.db.verify_backup(tampered)

    def test_audit_chain_detects_changes_and_sqlite_triggers_block_edits(self):
        self.db.record_audit("test", "unit", None, "password=not-logged")
        self.assertTrue(self.db.verify_audit_chain()["ok"])
        self.assertNotIn("not-logged", str(self.db.audit_entries()))
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.connect(write=True) as connection:
                connection.execute("UPDATE audit_log SET details = 'changed' WHERE id = 1")
        with self.db.connect() as connection:
            connection.execute("DROP TRIGGER audit_log_no_update")
        with self.db.connect(write=True) as connection:
            connection.execute("UPDATE audit_log SET details = 'changed' WHERE id = 1")
        self.assertFalse(self.db.verify_audit_chain()["ok"])

    def test_legacy_absolute_evidence_path_migrates_with_pre_migration_backup(self):
        source = self.root / "legacy.txt"
        source.write_text("old evidence", encoding="utf-8")
        evidence_id = self.db.add_evidence(self.program_id, "note", source)
        record = self.db.evidence()[0]
        absolute_path = self.db.resolve_evidence_path(record["stored_path"])
        with self.db.connect() as connection:
            connection.execute("DROP TRIGGER audit_log_no_update")
            connection.execute("DROP TRIGGER audit_log_no_delete")
            connection.execute("DROP TRIGGER evidence_no_update")
            connection.execute("DROP TRIGGER evidence_no_delete")
            connection.execute(
                "UPDATE evidence SET stored_path = ? WHERE id = ?",
                (str(absolute_path), evidence_id),
            )
            connection.execute("PRAGMA user_version = 0")

        migrated = Database(self.db.path)
        item = next(row for row in migrated.evidence() if row["id"] == evidence_id)
        self.assertFalse(Path(item["stored_path"]).is_absolute())
        self.assertTrue(migrated.verify_evidence()[0]["ok"])
        self.assertTrue(list(self.root.glob("nubl.pre-migration-*.zip")))

    def test_invalid_scope_status_is_rejected(self):
        with self.assertRaises(ValueError):
            self.db.add_asset(self.program_id, "domain", "a.example", "approved")

    def test_asset_and_finding_statuses_can_be_updated_with_audit(self):
        asset_id = self.db.add_asset(
            self.program_id, "domain", "review.example", "review"
        )
        updated_asset = self.db.update_asset_status(asset_id, "in_scope")
        self.assertEqual(updated_asset["status"], "in_scope")
        self.assertEqual(self.db.assets()[0]["status"], "in_scope")

        finding_id = self.db.add_finding(
            self.program_id, "Candidate issue", "desc", "candidate", "low"
        )
        updated_finding = self.db.update_finding_status(finding_id, "verified")
        self.assertEqual(updated_finding["status"], "verified")
        self.assertEqual(self.db.findings()[0]["status"], "verified")
        with self.assertRaises(ValueError):
            self.db.update_finding_status(finding_id, "invalid")
        self.assertTrue(self.db.verify_audit_chain()["ok"])


if __name__ == "__main__":
    unittest.main()
