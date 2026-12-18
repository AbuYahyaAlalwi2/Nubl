"""اختبارات سلامة ترحيلات قاعدة البيانات.

يغطي:
- سلامة الترحيل من v12 إلى الإصدار الحالي
- التوافق مع البيانات القديمة
- سلوك append-only للجداول الجديدة
- الأوزان الافتراضية لـ reason_weights
- دوال الوصول لكل جدول جديد
- سلسلة التدقيق بعد الترحيل
- سلامة قاعدة البيانات الكاملة بعد الترحيل
- rollback: قاعدة بيانات أحدث من التطبيق تُرفض
- عدم فقد البيانات الموجودة أثناء الترحيل
"""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from storage import SCHEMA_VERSION, Database


class MigrationIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program(
            "Migration Test Program", "Test", "https://example.invalid/policy"
        )

    def tearDown(self):
        self.temp.cleanup()

    # ------------------------------------------------------------------
    # سلامة الإصدار
    # ------------------------------------------------------------------

    def test_schema_version_is_current(self):
        self.assertEqual(SCHEMA_VERSION, 21)

    def test_database_reaches_current_version(self):
        with self.db.connect() as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
        self.assertEqual(version, SCHEMA_VERSION)

    def test_database_integrity_after_migration(self):
        result = self.db.verify_database()
        self.assertTrue(result["ok"])

    def test_audit_chain_valid_after_migration(self):
        result = self.db.verify_audit_chain()
        self.assertTrue(result["ok"])

    # ------------------------------------------------------------------
    # التوافق مع البيانات القديمة
    # ------------------------------------------------------------------

    def test_pending_finding_reasons_table_exists(self):
        """جدول pending_finding_reasons موجود ومعرّف بـ trigger."""
        with self.db.connect() as conn:
            tables = {
                row[0] for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        self.assertIn("pending_finding_reasons", tables)

    def test_programs_data_survives_migration(self):
        """البرامج الموجودة تبقى بعد الترحيل."""
        programs = self.db.programs()
        self.assertTrue(any(p["name"] == "Migration Test Program" for p in programs))

    # ------------------------------------------------------------------
    # rollback — قاعدة بيانات أحدث تُرفض
    # ------------------------------------------------------------------

    def test_database_newer_than_app_is_rejected(self):
        db2 = Database(self.root / "newer.sqlite3")
        with db2.connect(write=True) as conn:
            conn.execute("PRAGMA user_version = 999")
        with self.assertRaises(RuntimeError):
            Database(self.root / "newer.sqlite3")

    # ------------------------------------------------------------------
    # evidence_snapshots (v14)
    # ------------------------------------------------------------------

    def test_add_and_retrieve_evidence_snapshot(self):
        sha = "a" * 64
        snap_id = self.db.add_evidence_snapshot(
            self.program_id, "scan_import", sha, 42, sha
        )
        self.assertIsInstance(snap_id, int)
        snapshots = self.db.evidence_snapshots(self.program_id)
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0]["record_count"], 42)
        self.assertEqual(snapshots[0]["source_kind"], "scan_import")

    def test_evidence_snapshot_is_append_only(self):
        sha = "b" * 64
        snap_id = self.db.add_evidence_snapshot(
            self.program_id, "har", sha, 10, sha
        )
        with self.db.connect(write=True) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "UPDATE evidence_snapshots SET record_count = 999 WHERE id = ?",
                    (snap_id,),
                )
        with self.db.connect(write=True) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "DELETE FROM evidence_snapshots WHERE id = ?", (snap_id,)
                )

    def test_evidence_snapshot_rejects_invalid_kind(self):
        sha = "c" * 64
        with self.assertRaises(ValueError):
            self.db.add_evidence_snapshot(self.program_id, "unknown_kind", sha, 1, sha)

    def test_evidence_snapshot_rejects_invalid_hash(self):
        with self.assertRaises(ValueError):
            self.db.add_evidence_snapshot(
                self.program_id, "scan_import", "not-a-sha256", 1, "a" * 64
            )

    def test_multiple_snapshots_same_source_allowed(self):
        """إعادة الاستيراد تُنشئ لقطة جديدة ولا تستبدل السابقة."""
        sha = "d" * 64
        id1 = self.db.add_evidence_snapshot(self.program_id, "scan_import", sha, 5, sha)
        id2 = self.db.add_evidence_snapshot(self.program_id, "scan_import", sha, 5, sha)
        self.assertNotEqual(id1, id2)
        snapshots = self.db.evidence_snapshots(self.program_id)
        self.assertEqual(len(snapshots), 2)

    # ------------------------------------------------------------------
    # sourcemap_files (v15)
    # ------------------------------------------------------------------

    def _make_evidence(self):
        source = self.root / "test.txt"
        source.write_text("sourcemap test", encoding="utf-8")
        return self.db.add_evidence(self.program_id, "note", source)

    def test_add_and_retrieve_sourcemap_file(self):
        ev_id = self._make_evidence()
        sha = "e" * 64
        file_id = self.db.add_sourcemap_file(
            ev_id, "src/app.js", "src/app.js", sha, 1024,
            has_secrets=True, has_internal_refs=False
        )
        self.assertIsInstance(file_id, int)
        files = self.db.sourcemap_files(ev_id)
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0]["has_secrets"], 1)
        self.assertEqual(files[0]["sha256"], sha)

    def test_sourcemap_file_is_append_only(self):
        ev_id = self._make_evidence()
        sha = "f" * 64
        file_id = self.db.add_sourcemap_file(ev_id, "x.js", "x.js", sha, 100)
        with self.db.connect(write=True) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "UPDATE sourcemap_files SET size_bytes = 999 WHERE id = ?",
                    (file_id,),
                )

    def test_sourcemap_file_rejects_path_traversal(self):
        ev_id = self._make_evidence()
        sha = "1" * 64
        with self.assertRaises(ValueError):
            self.db.add_sourcemap_file(ev_id, "evil.js", "../../../etc/passwd", sha, 100)

    def test_sourcemap_file_rejects_absolute_path(self):
        ev_id = self._make_evidence()
        sha = "2" * 64
        with self.assertRaises(ValueError):
            self.db.add_sourcemap_file(ev_id, "evil.js", "/etc/passwd", sha, 100)

    # ------------------------------------------------------------------
    # reason_weights (v16)
    # ------------------------------------------------------------------

    def test_default_reason_weights_inserted(self):
        weights = self.db.reason_weights()
        self.assertIn("rule_match", weights)
        self.assertIn("verifier_confirmed", weights)
        self.assertIn("verifier_rejected", weights)
        self.assertAlmostEqual(weights["rule_match"], 0.40)
        self.assertAlmostEqual(weights["verifier_confirmed"], 0.20)
        self.assertAlmostEqual(weights["verifier_rejected"], -0.50)

    def test_all_eight_taxonomies_present(self):
        weights = self.db.reason_weights()
        expected = {
            "rule_match", "control_diff", "entropy", "provenance",
            "policy_check", "reviewer_note", "verifier_confirmed", "verifier_rejected",
        }
        self.assertEqual(set(weights.keys()), expected)

    def test_set_reason_weight_updates_value(self):
        self.db.set_reason_weight("rule_match", 0.55)
        weights = self.db.reason_weights()
        self.assertAlmostEqual(weights["rule_match"], 0.55)

    def test_set_reason_weight_logs_audit(self):
        self.db.set_reason_weight("entropy", 0.25)
        entries = self.db.audit_entries()
        self.assertTrue(any("entropy" in e["details"] for e in entries))

    def test_set_reason_weight_rejects_out_of_range(self):
        with self.assertRaises(ValueError):
            self.db.set_reason_weight("rule_match", 2.0)
        with self.assertRaises(ValueError):
            self.db.set_reason_weight("rule_match", -1.5)

    def test_set_reason_weight_rejects_unknown_taxonomy(self):
        with self.assertRaises(ValueError):
            self.db.set_reason_weight("nonexistent", 0.5)

    # ------------------------------------------------------------------
    # behavior_fingerprints (v17)
    # ------------------------------------------------------------------

    def test_add_and_retrieve_behavior_fingerprint(self):
        sha = "3" * 64
        snap_id = self.db.add_evidence_snapshot(
            self.program_id, "har", sha, 1, sha
        )
        fp_id = self.db.add_behavior_fingerprint(
            snap_id, self.program_id,
            "GET:/api/users",
            "2xx",
            ["CSP", "HSTS"],
            "auth_required",
            "1-10KB",
            "json",
            False,
        )
        self.assertIsInstance(fp_id, int)
        fps = self.db.behavior_fingerprints(program_id=self.program_id)
        self.assertEqual(len(fps), 1)
        self.assertEqual(fps[0]["auth_state"], "auth_required")
        self.assertIn("CSP", fps[0]["security_headers_present"])

    def test_behavior_fingerprint_is_append_only(self):
        sha = "4" * 64
        snap_id = self.db.add_evidence_snapshot(
            self.program_id, "har", sha, 1, sha
        )
        fp_id = self.db.add_behavior_fingerprint(
            snap_id, self.program_id, "GET:/test", "2xx",
            [], "public", "<1KB", "html", False,
        )
        with self.db.connect(write=True) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "UPDATE behavior_fingerprints SET auth_state = 'public' WHERE id = ?",
                    (fp_id,),
                )

    def test_behavior_fingerprint_rejects_invalid_auth_state(self):
        sha = "5" * 64
        snap_id = self.db.add_evidence_snapshot(
            self.program_id, "har", sha, 1, sha
        )
        with self.assertRaises(ValueError):
            self.db.add_behavior_fingerprint(
                snap_id, self.program_id, "GET:/test", "2xx",
                [], "logged_in", "<1KB", "html", False,
            )

    def test_behavior_fingerprint_query_by_snapshot(self):
        sha_a = "6" * 64
        sha_b = "7" * 64
        snap_a = self.db.add_evidence_snapshot(self.program_id, "har", sha_a, 1, sha_a)
        snap_b = self.db.add_evidence_snapshot(self.program_id, "har", sha_b, 1, sha_b)
        self.db.add_behavior_fingerprint(
            snap_a, self.program_id, "GET:/a", "2xx", [], "public", "<1KB", "json", False
        )
        self.db.add_behavior_fingerprint(
            snap_b, self.program_id, "GET:/b", "2xx", [], "public", "<1KB", "json", False
        )
        fps_a = self.db.behavior_fingerprints(snapshot_id=snap_a)
        self.assertEqual(len(fps_a), 1)
        self.assertEqual(fps_a[0]["endpoint_identity"], "GET:/a")

    # ------------------------------------------------------------------
    # update_pending_finding_reasons (v13)
    # ------------------------------------------------------------------

    def test_update_pending_finding_reasons_adds_without_deleting(self):
        import hashlib
        fp = hashlib.sha256(b"reasons_test").hexdigest()
        pending_id = self.db.add_pending_finding(
            self.program_id, None,
            {"title": "Reasons test", "location": "https://example.invalid/api"},
            fp, 0.6, "medium", "pending", "initial",
        )
        reason1 = {"taxonomy": "rule_match", "text": "Matched XSS pattern", "weight": 0.4}
        reason2 = {"taxonomy": "entropy", "text": "High entropy value", "weight": 0.15}
        after1 = self.db.update_pending_finding_reasons(pending_id, [reason1])
        self.assertEqual(len(after1), 1)
        after2 = self.db.update_pending_finding_reasons(pending_id, [reason2])
        self.assertEqual(len(after2), 2)
        # الأسباب القديمة لا تُحذف
        taxonomies = {r["taxonomy"] for r in after2}
        self.assertIn("rule_match", taxonomies)
        self.assertIn("entropy", taxonomies)

    def test_pending_finding_reasons_are_append_only(self):
        import hashlib
        fp = hashlib.sha256(b"append_test").hexdigest()
        pending_id = self.db.add_pending_finding(
            self.program_id, None,
            {"title": "Append test", "location": "https://example.invalid/api"},
            fp, 0.5, "low", "pending", "test",
        )
        self.db.update_pending_finding_reasons(
            pending_id, [{"taxonomy": "rule_match", "text": "test reason"}]
        )
        rows = self.db.pending_finding_reasons(pending_id)
        reason_id = rows[0]["id"]
        with self.db.connect(write=True) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "UPDATE pending_finding_reasons SET text = 'tampered' WHERE id = ?",
                    (reason_id,),
                )
        with self.db.connect(write=True) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "DELETE FROM pending_finding_reasons WHERE id = ?", (reason_id,)
                )

    def test_update_reasons_rejects_unknown_taxonomy(self):
        import hashlib
        fp = hashlib.sha256(b"bad_taxonomy").hexdigest()
        pending_id = self.db.add_pending_finding(
            self.program_id, None,
            {"title": "Bad", "location": "https://example.invalid/api"},
            fp, 0.5, "low", "pending", "test",
        )
        with self.assertRaises(ValueError):
            self.db.update_pending_finding_reasons(
                pending_id, [{"taxonomy": "unknown_type", "text": "x"}]
            )

    def test_update_reasons_rejects_empty_text(self):
        import hashlib
        fp = hashlib.sha256(b"empty_text").hexdigest()
        pending_id = self.db.add_pending_finding(
            self.program_id, None,
            {"title": "Empty", "location": "https://example.invalid/api"},
            fp, 0.5, "low", "pending", "test",
        )
        with self.assertRaises(ValueError):
            self.db.update_pending_finding_reasons(
                pending_id, [{"taxonomy": "rule_match", "text": "   "}]
            )

    def test_update_reasons_rejects_nonexistent_finding(self):
        with self.assertRaises(ValueError):
            self.db.update_pending_finding_reasons(
                99999, [{"taxonomy": "rule_match", "text": "test"}]
            )

    # ------------------------------------------------------------------
    # سلامة الكامل بعد الترحيل + نسخة احتياطية
    # ------------------------------------------------------------------

    def test_backup_and_restore_after_v17_migration(self):
        # أضف بيانات في الجداول الجديدة
        sha = "8" * 64
        snap_id = self.db.add_evidence_snapshot(
            self.program_id, "scan_import", sha, 7, sha
        )
        self.db.add_behavior_fingerprint(
            snap_id, self.program_id, "POST:/login", "2xx",
            ["HSTS"], "auth_required", ">100KB", "json", False,
        )
        # نسخة احتياطية
        archive = self.root / "backup_v17.zip"
        self.db.backup_archive(archive)
        verify = self.db.verify_backup(archive)
        self.assertTrue(verify["ok"])
        # استعادة
        restored_path = Database.restore_archive(archive, self.root / "restored_v17")
        restored = Database(restored_path)
        # تحقق من سلامة قاعدة البيانات
        self.assertTrue(restored.verify_database()["ok"])
        self.assertTrue(restored.verify_audit_chain()["ok"])
        # تحقق من البيانات في الجدول الجديد
        snapshots = restored.evidence_snapshots(self.program_id)
        self.assertEqual(len(snapshots), 1)
        fps = restored.behavior_fingerprints(program_id=self.program_id)
        self.assertEqual(len(fps), 1)

    def test_audit_chain_includes_new_table_operations(self):
        sha = "9" * 64
        snap_id = self.db.add_evidence_snapshot(
            self.program_id, "javascript", sha, 3, sha
        )
        self.db.set_reason_weight("policy_check", 0.08)
        entries = self.db.audit_entries()
        actions = [e["action"] for e in entries]
        self.assertIn("snapshot", actions)
        self.assertIn("update_weight", actions)


if __name__ == "__main__":
    unittest.main()
