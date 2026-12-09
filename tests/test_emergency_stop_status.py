from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from nubl.core.database import Database
from nubl.core.jobs import JobManager

try:
    from PySide6.QtWidgets import QApplication
    from nubl.ui.main_window import MainWindow
except ImportError:  # pragma: no cover - optional GUI dependency
    QApplication = None
    MainWindow = None


class EmergencyStopStatusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp.name) / "runs.sqlite3")

    def tearDown(self) -> None:
        self.db.close()
        self.tmp.cleanup()

    def test_snapshot_distinguishes_running_and_starting_until_both_finish(self) -> None:
        manager = JobManager(self.db, max_workers=2)
        entered = threading.Event()
        release = threading.Event()
        original_create = self.db.create_run

        def blocked_create(run_id, name, target, capability_id):
            if name == "starting":
                entered.set()
                release.wait(2)
            return original_create(run_id, name, target, capability_id)

        try:
            with patch.object(self.db, "create_run", side_effect=blocked_create):
                starter = threading.Thread(
                    target=lambda: manager.start_local("starting", lambda cancel: "done")
                )
                starter.start()
                self.assertTrue(entered.wait(2))

                before = manager.status_snapshot()
                self.assertFalse(before["emergency_stop_requested"])
                self.assertEqual(before["starting_count"], 1)
                self.assertEqual(before["running_count"], 0)
                self.assertEqual(before["queued_count"], 0)
                self.assertEqual(before["active_count"], 1)

                self.assertEqual(manager.emergency_stop(), 1)
                with self.assertRaisesRegex(RuntimeError, "الإيقاف الطارئ"):
                    manager.start_local("rejected", lambda cancel: None)
                requested = manager.status_snapshot()
                self.assertTrue(requested["emergency_stop_requested"])
                self.assertEqual(requested["active_count"], 1)
                self.assertEqual(requested["starting_count"], 1)
                self.assertEqual(requested["emergency_finished"], 0)

                release.set()
                starter.join(2)
                self.assertFalse(starter.is_alive())
            deadline = time.time() + 2
            while time.time() < deadline and manager.status_snapshot()["active_count"]:
                time.sleep(0.01)
            after = manager.status_snapshot()
            self.assertEqual(after["active_count"], 0)
            self.assertEqual(after["emergency_finished"], 1)
            self.assertEqual(self.db.list_runs()[0]["status"], "cancelled")
        finally:
            release.set()
            manager.close()

    def test_completed_before_request_is_not_reported_as_emergency_completion(self) -> None:
        manager = JobManager(self.db, max_workers=1)
        try:
            run_id = manager.start_local("already-finished", lambda cancel: "done")
            deadline = time.time() + 2
            while time.time() < deadline and manager.status_snapshot()["active_count"]:
                time.sleep(0.01)
            self.assertEqual(manager.status_snapshot()["active_count"], 0)

            self.assertEqual(manager.emergency_stop(), 0)
            snapshot = manager.status_snapshot()
            self.assertEqual(snapshot["emergency_total"], 0)
            self.assertEqual(snapshot["emergency_finished"], 0)
            self.assertEqual(self.db.list_runs()[0]["id"], run_id)
            self.assertEqual(self.db.list_runs()[0]["status"], "completed")
        finally:
            manager.close()

    def test_finish_failure_is_not_emergency_completion_and_blocks_reset(self) -> None:
        manager = JobManager(self.db, max_workers=1)
        entered = threading.Event()
        release = threading.Event()
        finished = threading.Event()
        try:
            def worker(cancel):
                entered.set()
                release.wait(2)
                return "done"

            run_id = manager.start_local("finish-fails-during-stop", worker)
            self.assertTrue(entered.wait(2))

            def failing_finish(*args, **kwargs):
                finished.set()
                raise RuntimeError("audit finish down")

            with patch.object(self.db, "finish_run", side_effect=failing_finish):
                self.assertEqual(manager.emergency_stop(), 1)
                self.assertEqual(manager.emergency_stop(), 1)
                release.set()
                self.assertTrue(finished.wait(2))
                deadline = time.time() + 2
                while time.time() < deadline and manager.status_snapshot()["active_count"]:
                    time.sleep(0.01)
                snapshot = manager.status_snapshot()
                self.assertEqual(snapshot["emergency_finished"], 0)
                self.assertEqual(snapshot["emergency_failed"], 1)
                with self.assertRaisesRegex(RuntimeError, "فشل حفظ الحالة"):
                    manager.reset_emergency_stop()
                self.assertTrue(manager.stopped)
                self.assertIn(run_id, manager._finish_errors)
        finally:
            release.set()
            manager.close()

    def test_finish_failure_during_create_is_not_emergency_completion(self) -> None:
        manager = JobManager(self.db, max_workers=1)
        entered = threading.Event()
        release = threading.Event()
        errors = []
        original_create = self.db.create_run

        def blocked_create(*args, **kwargs):
            entered.set()
            release.wait(2)
            return original_create(*args, **kwargs)

        def start() -> None:
            try:
                manager.start_local("finish-fails-during-create", lambda cancel: None)
            except Exception as exc:
                errors.append(exc)

        try:
            with patch.object(self.db, "create_run", side_effect=blocked_create), \
                    patch.object(self.db, "finish_run", side_effect=RuntimeError("audit finish down")):
                starter = threading.Thread(target=start)
                starter.start()
                self.assertTrue(entered.wait(2))
                self.assertEqual(manager.emergency_stop(), 1)
                release.set()
                starter.join(2)
                self.assertFalse(starter.is_alive())
            snapshot = manager.status_snapshot()
            self.assertEqual(snapshot["active_count"], 0)
            self.assertEqual(snapshot["emergency_finished"], 0)
            self.assertEqual(snapshot["emergency_failed"], 1)
            self.assertEqual(len(errors), 1)
            with self.assertRaisesRegex(RuntimeError, "فشل حفظ الحالة"):
                manager.reset_emergency_stop()
        finally:
            release.set()
            manager.close()


@unittest.skipIf(QApplication is None, "PySide6 is required for this GUI test")
class EmergencyStopStatusQtTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_qt_shows_persistence_failure_not_completion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                failure = {
                    "emergency_stop_requested": True,
                    "active_count": 0,
                    "starting_count": 0,
                    "running_count": 0,
                    "queued_count": 0,
                    "emergency_total": 1,
                    "emergency_finished": 0,
                    "emergency_failed": 1,
                }
                with patch.object(window.jobs, "status_snapshot", return_value=failure):
                    window._refresh_job_status()
                text = window.job_status_label.text()
                self.assertIn("فشل حفظ الحالة النهائية", text)
                self.assertIn("لا يُعد الطلب مكتملاً", text)
                self.assertNotIn("اكتمل تصريف", text)
            finally:
                window.close()

    def test_qt_explains_cooperative_close_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                active = {
                    "emergency_stop_requested": True,
                    "active_count": 1,
                    "starting_count": 0,
                    "running_count": 1,
                    "queued_count": 0,
                    "emergency_total": 1,
                    "emergency_finished": 0,
                    "emergency_failed": 0,
                }
                with patch.object(window.jobs, "status_snapshot", return_value=active):
                    window._refresh_job_status()
                self.assertIn("قد يحجب إغلاق التطبيق", window.job_status_label.text())
            finally:
                window.close()


if __name__ == "__main__":
    unittest.main()
