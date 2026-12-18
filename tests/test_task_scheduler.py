import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from core.emergency_stop import EmergencyStop
from core.runner.task_scheduler import TaskScheduler
from storage import Database, SCHEMA_VERSION


class TaskSchedulerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temporary.name) / "scheduler.sqlite3")

    def tearDown(self):
        self.temporary.cleanup()

    def create_due_schedule(self, scheduler, *, max_retries=2):
        return scheduler.create(
            plan_id="local-plan-1",
            plan_version=1,
            plan_fingerprint="a" * 64,
            program_id="1",
            interval_seconds=60,
            max_retries=max_retries,
            start_at=datetime.now(timezone.utc) - timedelta(seconds=2),
        )

    def test_schema_and_successful_due_run_are_persisted(self):
        run_id = self.db.create_run(None, "scheduler_fixture", {})
        scheduler = TaskScheduler(
            self.db,
            lambda _schedule, _cancel: {"status": "completed", "run_id": run_id},
            start=False,
        )
        self.addCleanup(scheduler.stop)
        schedule = self.create_due_schedule(scheduler)

        result = scheduler.run_due_once()

        self.assertEqual(result["status"], "completed")
        saved = scheduler.get(schedule["id"])
        self.assertEqual(saved["status"], "active")
        self.assertEqual(saved["last_status"], "completed")
        self.assertEqual(saved["last_run_id"], run_id)
        self.assertEqual(SCHEMA_VERSION, 21)
        with self.db.connect() as connection:
            self.assertEqual(
                connection.execute("PRAGMA user_version").fetchone()[0], 21
            )
            events = connection.execute(
                "SELECT event FROM task_schedule_events WHERE schedule_id=? ORDER BY id",
                (schedule["id"],),
            ).fetchall()
        self.assertEqual(
            [row["event"] for row in events],
            ["created", "attempt_started", "attempt_finished"],
        )

    def test_failed_run_retries_with_backoff_then_pauses_at_limit(self):
        scheduler = TaskScheduler(
            self.db,
            lambda _schedule, _cancel: {"status": "failed", "error": "fixture failure"},
            retry_base_seconds=20,
            retry_cap_seconds=20,
            start=False,
        )
        self.addCleanup(scheduler.stop)
        schedule = self.create_due_schedule(scheduler, max_retries=1)
        first = scheduler.run_due_once()

        self.assertEqual(first["status"], "failed")
        saved = scheduler.get(schedule["id"])
        self.assertEqual(saved["status"], "active")
        self.assertEqual(saved["retry_count"], 1)
        due_again = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        with self.db.connect(write=True) as connection:
            connection.execute(
                "UPDATE task_schedules SET next_run_at=? WHERE id=?",
                (due_again, schedule["id"]),
            )

        second = scheduler.run_due_once()

        self.assertEqual(second["status"], "failed")
        saved = scheduler.get(schedule["id"])
        self.assertEqual(saved["status"], "paused")
        self.assertEqual(saved["retry_count"], 1)

    def test_restart_recovers_interrupted_run_and_audits_it(self):
        first_scheduler = TaskScheduler(self.db, lambda *_args: {}, start=False)
        schedule = self.create_due_schedule(first_scheduler)
        with self.db.connect(write=True) as connection:
            connection.execute(
                "UPDATE task_schedules SET status='running' WHERE id=?",
                (schedule["id"],),
            )

        recovered_scheduler = TaskScheduler(self.db, lambda *_args: {}, start=False)
        self.addCleanup(first_scheduler.stop)
        self.addCleanup(recovered_scheduler.stop)

        self.assertEqual(recovered_scheduler.get(schedule["id"])["status"], "active")
        with self.db.connect() as connection:
            event = connection.execute(
                "SELECT event FROM task_schedule_events WHERE schedule_id=? "
                "ORDER BY id DESC LIMIT 1",
                (schedule["id"],),
            ).fetchone()
        self.assertEqual(event["event"], "recovered_after_restart")

    def test_cancel_signals_running_task_and_terminal_state_wins(self):
        started = threading.Event()
        finished = threading.Event()

        def executor(_schedule, cancel):
            started.set()
            cancel.wait(3)
            finished.set()
            return {"status": "cancelled", "error": "cancelled by fixture"}

        scheduler = TaskScheduler(self.db, executor, start=False)
        self.addCleanup(scheduler.stop)
        schedule = self.create_due_schedule(scheduler)
        worker = threading.Thread(target=scheduler.run_due_once)
        worker.start()
        self.assertTrue(started.wait(2))

        scheduler.cancel(schedule["id"])
        worker.join(3)

        self.assertTrue(finished.is_set())
        self.assertFalse(worker.is_alive())
        self.assertEqual(scheduler.get(schedule["id"])["status"], "cancelled")

    def test_emergency_stop_cancels_work_persists_and_requires_explicit_reset(self):
        started = threading.Event()
        control = EmergencyStop(self.db)

        def executor(_schedule, cancel):
            started.set()
            cancel.wait(3)
            return {"status": "cancelled", "error": "emergency stop"}

        scheduler = TaskScheduler(
            self.db,
            executor,
            emergency_control=control,
            start=False,
        )
        self.addCleanup(scheduler.stop)
        schedule = self.create_due_schedule(scheduler)
        worker = threading.Thread(target=scheduler.run_due_once)
        worker.start()
        self.assertTrue(started.wait(2))

        status = scheduler.stop_all_for_emergency()
        worker.join(3)

        self.assertTrue(status["emergency_stopped"])
        self.assertFalse(worker.is_alive())
        self.assertEqual(scheduler.get(schedule["id"])["status"], "paused")
        with self.assertRaises(RuntimeError):
            scheduler.resume(schedule["id"])

        scheduler.reset_emergency_stop()
        self.assertEqual(scheduler.get(schedule["id"])["status"], "paused")
        self.assertEqual(scheduler.resume(schedule["id"])["status"], "active")
        self.assertFalse(scheduler.status()["emergency_stopped"])

    def test_stop_requests_cancellation_of_the_current_execution(self):
        started = threading.Event()
        cancelled = threading.Event()

        def executor(_schedule, cancel):
            started.set()
            cancel.wait(3)
            cancelled.set()
            return {"status": "cancelled"}

        scheduler = TaskScheduler(self.db, executor, start=False)
        schedule = self.create_due_schedule(scheduler)
        worker = threading.Thread(target=scheduler.run_due_once)
        worker.start()
        self.assertTrue(started.wait(2))

        scheduler.stop(timeout=3)
        worker.join(1)

        self.assertTrue(cancelled.is_set())
        self.assertFalse(worker.is_alive())
        self.assertEqual(scheduler.get(schedule["id"])["status"], "paused")


if __name__ == "__main__":
    unittest.main()
