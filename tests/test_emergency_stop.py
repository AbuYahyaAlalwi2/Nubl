"""اختبارات الإيقاف الطارئ المركزي: إيقاف فعلي، منع الجديد، حفظ الحالة، تقرير."""

import tempfile
import unittest
from pathlib import Path

from core.emergency_stop import EmergencyStop, EmergencyStopActive
from storage import Database


class EmergencyStopControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.controller = EmergencyStop(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def test_trigger_stops_registered_resources(self):
        stopped_flags = {}

        def cancel_a():
            stopped_flags["a"] = True

        def cancel_b():
            stopped_flags["b"] = True

        self.controller.register("a", cancel_a)
        self.controller.register("b", cancel_b)
        report = self.controller.trigger()
        self.assertTrue(stopped_flags.get("a"))
        self.assertTrue(stopped_flags.get("b"))
        self.assertEqual(sorted(report["stopped"]), ["a", "b"])
        self.assertTrue(report["active"])
        self.assertTrue(self.controller.is_stopped())

    def test_blocks_new_operations_until_reset(self):
        self.controller.register("noop", lambda: None)
        self.controller.trigger()
        with self.assertRaises(EmergencyStopActive):
            self.controller.assert_ready("مهمة محادثة")
        self.controller.reset()
        self.assertFalse(self.controller.is_stopped())
        self.controller.assert_ready("مهمة محادثة")

    def test_failed_cancel_is_reported_not_raised(self):
        def broken():
            raise RuntimeError("تعذّر الإلغاء")

        self.controller.register("broken", broken)
        self.controller.register("ok", lambda: None)
        report = self.controller.trigger()
        self.assertIn("ok", report["stopped"])
        self.assertEqual(len(report["failed"]), 1)
        self.assertEqual(report["failed"][0]["name"], "broken")

    def test_trigger_cancels_active_runs(self):
        conversation_id = self.db.create_conversation()
        run_id = self.db.create_run(
            conversation_id,
            "passive",
            {"steps": []},
        )
        self.db.update_run(run_id, "running")
        report = self.controller.trigger()
        self.assertEqual(report["runs_cancelled"], 1)
        run = next(row for row in self.db.runs() if row["id"] == run_id)
        self.assertEqual(run["status"], "cancelled")

    def test_completed_runs_are_untouched(self):
        conversation_id = self.db.create_conversation()
        run_id = self.db.create_run(conversation_id, "passive", {"steps": []})
        self.db.update_run(run_id, "completed")
        report = self.controller.trigger()
        self.assertEqual(report["runs_cancelled"], 0)
        run = next(row for row in self.db.runs() if row["id"] == run_id)
        self.assertEqual(run["status"], "completed")

    def test_audit_entry_recorded(self):
        self.controller.trigger()
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("emergency_stop", actions)

    def test_unregister_removes_resource(self):
        self.controller.register("temp", lambda: None)
        self.controller.unregister("temp")
        report = self.controller.trigger()
        self.assertEqual(report["stopped"], [])

    def test_register_requires_callable(self):
        with self.assertRaises(TypeError):
            self.controller.register("bad", "not-callable")


if __name__ == "__main__":
    unittest.main()
