import json
import tempfile
import threading
import unittest
from pathlib import Path

from storage import Database
from workspace import is_local_command, run_local_command


class LocalConversationCommandTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    def test_arabic_list_command_reads_saved_programs(self):
        self.db.add_program("Example Program")
        result = run_local_command(self.db, "اعرض البرامج", threading.Event())
        self.assertIn("Example Program", result)

    def test_unsupported_commands_are_not_executed(self):
        self.db.add_program("Example Program")
        result = run_local_command(self.db, "delete all data", threading.Event())
        self.assertIn("لا أستطيع تنفيذ هذا الأمر", result)
        self.assertEqual(self.db.counts()["programs"], 1)

    def test_cancelled_command_stops_before_reading(self):
        event = threading.Event()
        event.set()
        result = run_local_command(self.db, "اعرض البرامج", event)
        self.assertEqual(result, "أُوقفت المهمة قبل التنفيذ.")

    def test_program_dependent_command_without_program_explains_setup(self):
        result = run_local_command(
            self.db,
            "جهز خطة المراجعة المحلية",
            threading.Event(),
        )
        self.assertIn("لا يوجد برنامج مكافآت مرتبط", result)
        self.assertIn("رابط السياسة", result)
        self.assertIn("لن تُنفذ أي فحص", result)

    def test_policy_review_command_only_analyzes_saved_policy(self):
        program_id = self.db.add_program(
            "Example",
            policy_url="https://example.test/policy",
        )
        self.db.add_policy(
            program_id,
            "https://example.test/policy",
            "In scope: *.example.test",
        )
        result = run_local_command(
            self.db,
            "حلل السياسة Example",
            threading.Event(),
        )
        self.assertIn("للمراجعة البشرية", result)
        self.assertIn("*.example.test", result)
        self.assertIn("لا تُشغّل فحصاً", result)

    def test_local_plan_command_reads_sqlite_and_keeps_network_disabled(self):
        program_id = self.db.add_program("Example")
        self.db.add_policy(program_id, "", "Saved local policy.")
        self.db.add_asset(program_id, "domain", "in.example.test", "in_scope")
        self.db.add_asset(program_id, "domain", "out.example.test", "out_of_scope")

        command = "جهز خطة المراجعة المحلية Example"
        result = json.loads(run_local_command(self.db, command, threading.Event()))

        self.assertTrue(is_local_command(command))
        self.assertFalse(result["network_enabled"])
        self.assertEqual(result["scope"]["in_scope"], ["in.example.test"])
        self.assertEqual(result["scope"]["excluded"], ["out.example.test"])
        self.assertEqual(result["approve_action"], "review_local_data")
        self.assertTrue(self.db.verify_audit_chain()["ok"])

    def test_scope_and_report_commands_use_local_records(self):
        program_id = self.db.add_program("Example")
        self.db.add_asset(program_id, "domain", "example.test", "in_scope")
        scope_result = run_local_command(
            self.db,
            "راجع النطاق https://example.test/path",
            threading.Event(),
        )
        self.assertIn("recorded_in_scope", scope_result)
        self.assertIn('"authorization_confirmed": false', scope_result)
        report_result = run_local_command(
            self.db,
            "صغ تقرير Example",
            threading.Event(),
        )
        self.assertIn("لا توجد نتائج بحالة مراجعة بشرية", report_result)


if __name__ == "__main__":
    unittest.main()
