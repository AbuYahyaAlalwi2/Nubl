"""اختبارات انحدار WAL checkpoint ودورة حياة Database.

يغطي:
- checkpoint يكتمل بنجاح في الحالة الطبيعية
- checkpoint آمن عند غياب ملف WAL
- رفض وضع checkpoint غير مدعوم
- سلامة قاعدة البيانات بعد checkpoint ثم إغلاق
- close() يسجّل في سجل التدقيق دون إثارة استثناء
- backup() يُجري PASSIVE checkpoint قبل النسخ
- استعادة البيانات بعد إنشاء النسخة واسترجاعها
- سلامة سلسلة التدقيق بعد close()
- لا يُعطَّل اتصال نشط أثناء checkpoint
"""
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from storage import Database


class WalCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program(
            "WAL Test Program", "Test", "https://example.invalid/policy"
        )

    def tearDown(self):
        self.temp.cleanup()

    # ------------------------------------------------------------------
    # اختبارات checkpoint الأساسية
    # ------------------------------------------------------------------

    def test_checkpoint_truncate_returns_ok_in_normal_state(self):
        result = self.db.checkpoint(mode="TRUNCATE")
        self.assertIn("ok", result)
        self.assertEqual(result["mode"], "TRUNCATE")
        self.assertIn("pages", result)
        self.assertIn("busy", result)
        # في الحالة الطبيعية يجب أن تكتمل بنجاح
        self.assertTrue(result["ok"])

    def test_checkpoint_modes_all_accepted(self):
        for mode in ("PASSIVE", "FULL", "RESTART", "TRUNCATE"):
            with self.subTest(mode=mode):
                result = self.db.checkpoint(mode=mode)
                self.assertEqual(result["mode"], mode)

    def test_checkpoint_case_insensitive(self):
        result = self.db.checkpoint(mode="truncate")
        self.assertEqual(result["mode"], "TRUNCATE")

    def test_checkpoint_invalid_mode_raises(self):
        with self.assertRaises(ValueError):
            self.db.checkpoint(mode="INVALID")

    def test_checkpoint_no_wal_file_returns_ok(self):
        # نُزيل ملف WAL يدوياً لمحاكاة الحالة
        wal = self.db.path.with_suffix(".sqlite3-wal")
        wal.unlink(missing_ok=True)
        result = self.db.checkpoint(mode="TRUNCATE")
        self.assertTrue(result["ok"])
        self.assertEqual(result["busy"], 0)

    def test_checkpoint_busy_zero_after_data_write(self):
        # كتابة بيانات ثم checkpoint يجب ألا يترك صفحات معلّقة
        self.db.add_finding(
            self.program_id, "WAL Finding", "desc", "candidate", "low"
        )
        result = self.db.checkpoint(mode="TRUNCATE")
        self.assertTrue(result["ok"])
        self.assertEqual(result["busy"], 0)

    # ------------------------------------------------------------------
    # close() — الإغلاق المنظم
    # ------------------------------------------------------------------

    def test_close_does_not_raise(self):
        # close() يجب ألا يُثير استثناء حتى في الحالات العادية
        try:
            self.db.close()
        except Exception as error:
            self.fail("close() أثار استثناء: {}".format(error))

    def test_close_logs_shutdown_in_audit_trail(self):
        self.db.close()
        entries = self.db.audit_entries()
        actions = [entry["action"] for entry in entries]
        self.assertIn("shutdown_checkpoint", actions)

    def test_close_audit_chain_remains_valid(self):
        self.db.close()
        result = self.db.verify_audit_chain()
        self.assertTrue(result["ok"])

    def test_database_readable_after_close(self):
        self.db.close()
        # يجب أن تظل قاعدة البيانات قابلة للقراءة بعد الإغلاق
        programs = self.db.programs()
        self.assertGreater(len(programs), 0)

    def test_close_is_idempotent(self):
        # استدعاء close() مرتين يجب ألا يُسبب خطأ
        self.db.close()
        try:
            self.db.close()
        except Exception as error:
            self.fail("close() المكرر أثار استثناء: {}".format(error))

    # ------------------------------------------------------------------
    # backup() — يجري PASSIVE checkpoint قبل النسخ
    # ------------------------------------------------------------------

    def test_backup_produces_valid_archive(self):
        source = self.root / "note.txt"
        source.write_text("backup WAL evidence", encoding="utf-8")
        self.db.add_evidence(self.program_id, "note", source)

        archive_path = self.root / "backup.zip"
        self.db.backup_archive(archive_path)
        result = self.db.verify_backup(archive_path)
        self.assertTrue(result["ok"])

    def test_backup_then_restore_preserves_data(self):
        self.db.add_finding(
            self.program_id, "WAL Restore Test", "desc", "candidate", "low"
        )
        archive_path = self.root / "restore_test.zip"
        self.db.backup_archive(archive_path)

        restored_path = Database.restore_archive(archive_path, self.root / "restored")
        restored = Database(restored_path)
        findings = restored.findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["title"], "WAL Restore Test")

    def test_backup_database_is_valid_sqlite(self):
        snapshot = self.root / "snapshot.sqlite3"
        self.db.backup(snapshot)
        import contextlib
        with contextlib.closing(sqlite3.connect(snapshot)) as conn:
            result = conn.execute("PRAGMA integrity_check").fetchone()[0]
        self.assertEqual(result, "ok")

    # ------------------------------------------------------------------
    # الإغلاق المفاجئ — محاكاة
    # ------------------------------------------------------------------

    def test_data_written_before_abrupt_close_is_readable(self):
        """يتحقق أن البيانات المكتوبة بنجاح تبقى بعد إغلاق غير منظم."""
        self.db.add_finding(
            self.program_id, "Before Crash", "desc", "candidate", "low"
        )
        # محاكاة إغلاق مفاجئ: نفتح قاعدة البيانات من جديد دون checkpoint
        db2 = Database(self.db.path)
        findings = db2.findings()
        self.assertTrue(any(f["title"] == "Before Crash" for f in findings))

    def test_wal_checkpoint_does_not_disrupt_active_reader(self):
        """يتحقق أن checkpoint لا يُعطّل قارئاً نشطاً."""
        self.db.add_finding(
            self.program_id, "Concurrent Read", "desc", "candidate", "low"
        )

        checkpoint_result = {}

        def do_checkpoint():
            time.sleep(0.05)
            checkpoint_result["result"] = self.db.checkpoint(mode="PASSIVE")

        # نبدأ اتصال قراءة ثم نُجري checkpoint في خيط موازٍ
        with self.db.connect() as reader:
            thread = threading.Thread(target=do_checkpoint)
            thread.start()
            # نقرأ البيانات من الاتصال المفتوح
            rows = reader.execute("SELECT COUNT(*) FROM findings").fetchone()
            thread.join(timeout=5)

        # يجب ألا يُثير checkpoint استثناءً؛ نتيجة busy ممكنة لكن غير كارثية
        self.assertIn("ok", checkpoint_result.get("result", {}))
        self.assertGreater(rows[0], 0)

    # ------------------------------------------------------------------
    # اختبار سلامة قاعدة البيانات بعد تسلسل العمليات
    # ------------------------------------------------------------------

    def test_database_integrity_after_full_lifecycle(self):
        """دورة حياة كاملة: كتابة → checkpoint → backup → restore → verify."""
        source = self.root / "lifecycle.txt"
        source.write_text("lifecycle evidence", encoding="utf-8")
        evidence_id = self.db.add_evidence(self.program_id, "note", source)
        self.db.add_finding(
            self.program_id, "Lifecycle Finding", "full test",
            "verified", "high", evidence_id,
        )

        # checkpoint منظم
        cp = self.db.checkpoint(mode="TRUNCATE")
        self.assertTrue(cp["ok"])

        # نسخة احتياطية
        archive = self.root / "lifecycle.zip"
        self.db.backup_archive(archive)
        verify = self.db.verify_backup(archive)
        self.assertTrue(verify["ok"])

        # استعادة
        restored_path = Database.restore_archive(archive, self.root / "lifecycle_restored")
        restored_db = Database(restored_path)

        # تحقق من سلامة قاعدة البيانات المستعادة
        db_check = restored_db.verify_database()
        self.assertTrue(db_check["ok"])

        # تحقق من سلامة سلسلة التدقيق
        audit_check = restored_db.verify_audit_chain()
        self.assertTrue(audit_check["ok"])

        # تحقق من سلامة الأدلة
        evidence_check = restored_db.verify_evidence()
        self.assertTrue(all(item["ok"] for item in evidence_check))

        # تحقق من البيانات
        findings = restored_db.findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["title"], "Lifecycle Finding")

    def test_no_data_loss_claim_on_failed_save(self):
        """يتحقق أن الكتابة الفاشلة لا تُكمل دون الإبلاغ عن الفشل."""
        # نُنشئ قاعدة بيانات للقراءة فقط لمحاكاة فشل الكتابة
        readonly_db = Database(self.root / "readonly.sqlite3")
        # نضيف برنامجاً حتى تكون قاعدة البيانات صالحة
        readonly_db.add_program("Readonly Program")
        # نجعلها للقراءة فقط
        import os
        os.chmod(str(readonly_db.path), 0o444)
        try:
            # محاولة كتابة يجب أن تُثير استثناء
            with self.assertRaises(Exception):
                readonly_db.add_program("Should Fail")
        finally:
            os.chmod(str(readonly_db.path), 0o644)


if __name__ == "__main__":
    unittest.main()
