from __future__ import annotations

import tempfile
import threading
import time
import unittest
import multiprocessing
from pathlib import Path
from unittest.mock import patch

from nubl.core.database import Database
from nubl.core.jobs import JobManager


def _deadlock_probe(path, transaction_entered, create_called, allow_stop, result):
    """Run the lock inversion scenario in a killable child process."""
    db = Database(path)
    manager = JobManager(db, max_workers=2)
    holder_id = {}

    def holder(cancel):
        with db.transaction():
            transaction_entered.set()
            allow_stop.wait(3)
            result.put(manager.stop(holder_id["id"]))
        return "released"

    original_create = db.create_run

    def create_run(run_id, name, target, capability_id):
        if name == "blocked-create":
            create_called.set()
        return original_create(run_id, name, target, capability_id)

    db.create_run = create_run
    try:
        holder_id["id"] = manager.start_local("holder", holder)
        if not transaction_entered.wait(3):
            result.put("holder did not enter transaction")
            return
        starter = threading.Thread(
            target=lambda: manager.start_local("blocked-create", lambda cancel: None),
            daemon=True,
        )
        starter.start()
        if not create_called.wait(3):
            result.put("second create_run was not reached")
            return
        allow_stop.set()
        starter.join(3)
        result.put(not starter.is_alive())
    finally:
        allow_stop.set()
        manager.close()
        db.close()


class JobLifecycleHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp.name) / "runs.sqlite3")

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_create_run_failure_does_not_leave_token_or_block_next_start(self):
        manager = JobManager(self.db, max_workers=1)
        try:
            with patch.object(self.db, "create_run", side_effect=RuntimeError("audit down")):
                with self.assertRaisesRegex(RuntimeError, "audit down"):
                    manager.start_local("rejected", lambda cancel: None)

            self.assertEqual(manager._tokens, {})
            self.assertEqual(manager._futures, {})
            run_id = manager.start_local("accepted", lambda cancel: "ok")
            deadline = time.time() + 2
            while time.time() < deadline and manager._tokens:
                time.sleep(0.01)
            self.assertNotIn(run_id, manager._tokens)
            self.assertNotIn(run_id, manager._futures)
        finally:
            manager.close()

    def test_submit_failure_cleans_state_and_finishes_created_run(self):
        manager = JobManager(self.db, max_workers=1)
        try:
            with patch.object(manager._executor, "submit", side_effect=RuntimeError("executor closed")):
                with self.assertRaisesRegex(RuntimeError, "executor closed"):
                    manager.start_local("unscheduled", lambda cancel: None)

            self.assertEqual(manager._tokens, {})
            self.assertEqual(manager._futures, {})
            runs = self.db.list_runs()
            self.assertEqual(len(runs), 1)
            self.assertEqual(runs[0]["status"], "failed")

            manager.emergency_stop()
            manager.reset_emergency_stop()
            self.assertFalse(manager.stopped)
        finally:
            manager.close()

    def test_submit_failure_during_emergency_counts_persisted_failure(self):
        manager = JobManager(self.db, max_workers=1)
        try:
            def rejected_submit(*args, **kwargs):
                manager.emergency_stop()
                raise RuntimeError("executor closed")

            with patch.object(manager._executor, "submit", side_effect=rejected_submit):
                with self.assertRaisesRegex(RuntimeError, "executor closed"):
                    manager.start_local("unscheduled-during-stop", lambda cancel: None)

            snapshot = manager.status_snapshot()
            self.assertEqual(snapshot["emergency_total"], 1)
            self.assertEqual(snapshot["active_count"], 0)
            self.assertEqual(snapshot["emergency_finished"], 1)
            self.assertEqual(snapshot["emergency_failed"], 0)
            self.assertEqual(self.db.list_runs()[0]["status"], "failed")
            manager.reset_emergency_stop()
        finally:
            manager.close()

    def test_submit_failure_during_emergency_does_not_hide_finish_failure(self):
        manager = JobManager(self.db, max_workers=1)
        try:
            def rejected_submit(*args, **kwargs):
                manager.emergency_stop()
                raise RuntimeError("executor closed")

            with patch.object(manager._executor, "submit", side_effect=rejected_submit), \
                    patch.object(self.db, "finish_run", side_effect=RuntimeError("audit finish down")):
                with self.assertRaisesRegex(RuntimeError, "audit finish down"):
                    manager.start_local("unscheduled-finish-fails", lambda cancel: None)

            snapshot = manager.status_snapshot()
            self.assertEqual(snapshot["emergency_total"], 1)
            self.assertEqual(snapshot["emergency_finished"], 0)
            self.assertEqual(snapshot["emergency_failed"], 1)
            with self.assertRaisesRegex(RuntimeError, "فشل حفظ الحالة"):
                manager.reset_emergency_stop()
        finally:
            manager.close()

    def test_create_failure_after_emergency_is_reported_as_failed_request(self):
        manager = JobManager(self.db, max_workers=1)
        try:
            def rejected_create(*args, **kwargs):
                manager.emergency_stop()
                raise RuntimeError("audit create down")

            with patch.object(self.db, "create_run", side_effect=rejected_create):
                with self.assertRaisesRegex(RuntimeError, "audit create down"):
                    manager.start_local("create-fails-during-stop", lambda cancel: None)

            snapshot = manager.status_snapshot()
            self.assertEqual(snapshot["emergency_total"], 1)
            self.assertEqual(snapshot["active_count"], 0)
            self.assertEqual(snapshot["emergency_finished"], 0)
            self.assertEqual(snapshot["emergency_failed"], 1)
            with self.assertRaisesRegex(RuntimeError, "فشل حفظ الحالة"):
                manager.reset_emergency_stop()
        finally:
            manager.close()

    def test_finish_run_failure_still_releases_future_and_token(self):
        manager = JobManager(self.db, max_workers=1)
        finished = threading.Event()
        try:
            original_finish = self.db.finish_run

            def failing_finish(*args, **kwargs):
                finished.set()
                raise RuntimeError("audit finish down")

            with patch.object(self.db, "finish_run", side_effect=failing_finish):
                run_id = manager.start_local("finish-fails", lambda cancel: "done")
                self.assertTrue(finished.wait(2))
                deadline = time.time() + 2
                while time.time() < deadline and (manager._tokens or manager._futures):
                    time.sleep(0.01)

            self.assertNotIn(run_id, manager._tokens)
            self.assertNotIn(run_id, manager._futures)
            self.assertIn(run_id, manager._finish_errors)
            self.assertIsInstance(manager._finish_errors[run_id], RuntimeError)
            manager.emergency_stop()
            manager.reset_emergency_stop()
            self.assertFalse(manager.stopped)
            # The failed persistence call may leave the database row running;
            # the hardening guarantee here is that no fake in-memory state is
            # retained and reset is not blocked.
            self.assertEqual(self.db.list_runs()[0]["status"], "running")
            self.db.finish_run = original_finish
        finally:
            manager.close()

    def test_emergency_stop_racing_after_finish_persisted_counts_captured_run(self):
        manager = JobManager(self.db, max_workers=1)
        persisted = threading.Event()
        release_finish = threading.Event()
        original_finish = self.db.finish_run
        try:
            def finish_then_pause(*args, **kwargs):
                result = original_finish(*args, **kwargs)
                persisted.set()
                release_finish.wait(2)
                return result

            with patch.object(self.db, "finish_run", side_effect=finish_then_pause):
                run_id = manager.start_local("finish-races-stop", lambda cancel: "done")
                self.assertTrue(persisted.wait(2))
                self.assertEqual(self.db.list_runs()[0]["status"], "completed")
                self.assertEqual(manager.emergency_stop(), 1)
                requested = manager.status_snapshot()
                self.assertEqual(requested["emergency_total"], 1)
                self.assertEqual(requested["emergency_finished"], 0)
                release_finish.set()
                deadline = time.time() + 2
                while time.time() < deadline and manager.status_snapshot()["active_count"]:
                    time.sleep(0.01)

            snapshot = manager.status_snapshot()
            self.assertEqual(snapshot["active_count"], 0)
            self.assertEqual(snapshot["emergency_finished"], 1)
            self.assertEqual(snapshot["emergency_failed"], 0)
            self.assertNotIn(run_id, manager._finish_errors)
        finally:
            release_finish.set()
            manager.close()

    def test_instant_worker_does_not_leave_completed_future(self):
        manager = JobManager(self.db, max_workers=1)
        try:
            run_id = manager.start_local("instant", lambda cancel: None)
            deadline = time.time() + 2
            while time.time() < deadline and (manager._tokens or manager._futures):
                time.sleep(0.01)
            self.assertNotIn(run_id, manager._tokens)
            self.assertNotIn(run_id, manager._futures)
            self.assertEqual(self.db.list_runs()[0]["status"], "completed")
        finally:
            manager.close()

    def test_stop_releases_state_after_cooperative_worker_returns(self):
        manager = JobManager(self.db, max_workers=1)
        entered = threading.Event()
        release = threading.Event()
        try:
            def worker(cancel):
                entered.set()
                release.wait(2)
                return "finished"

            run_id = manager.start_local("stoppable", worker)
            self.assertTrue(entered.wait(2))
            self.assertTrue(manager.stop(run_id))
            release.set()
            deadline = time.time() + 2
            while time.time() < deadline and (manager._tokens or manager._futures):
                time.sleep(0.01)
            self.assertNotIn(run_id, manager._tokens)
            self.assertNotIn(run_id, manager._futures)
            self.assertFalse(manager.stop(run_id))
        finally:
            release.set()
            manager.close()

    def test_database_and_manager_lock_order_is_bounded(self):
        context = multiprocessing.get_context("spawn")
        transaction_entered = context.Event()
        create_called = context.Event()
        allow_stop = context.Event()
        result = context.Queue()
        process = context.Process(
            target=_deadlock_probe,
            args=(str(Path(self.tmp.name) / "deadlock.sqlite3"), transaction_entered,
                  create_called, allow_stop, result),
        )
        process.start()
        process.join(6)
        if process.is_alive():
            process.terminate()
            process.join(2)
            self.fail("deadlock probe exceeded bounded timeout")
        self.assertEqual(process.exitcode, 0)
        self.assertTrue(result.get(timeout=1))

    def test_start_reserves_concurrency_slot_before_database_create(self):
        manager = JobManager(self.db, max_workers=1)
        entered = threading.Event()
        release = threading.Event()
        try:
            original_create = self.db.create_run

            def blocked_create(*args, **kwargs):
                entered.set()
                release.wait(2)
                return original_create(*args, **kwargs)

            with patch.object(self.db, "create_run", side_effect=blocked_create):
                starter = threading.Thread(target=lambda: manager.start_local("delayed", lambda cancel: None))
                starter.start()
                self.assertTrue(entered.wait(2))
                with self.assertRaisesRegex(RuntimeError, "حد التزامن"):
                    manager.start_local("over-limit", lambda cancel: None)
                release.set()
                starter.join(2)
                self.assertFalse(starter.is_alive())
        finally:
            release.set()
            manager.close()

    def test_emergency_stop_during_create_cancels_scheduled_worker(self):
        manager = JobManager(self.db, max_workers=1)
        entered = threading.Event()
        release = threading.Event()
        try:
            original_create = self.db.create_run

            def blocked_create(*args, **kwargs):
                entered.set()
                release.wait(2)
                return original_create(*args, **kwargs)

            with patch.object(self.db, "create_run", side_effect=blocked_create):
                starter = threading.Thread(
                    target=lambda: manager.start_local("emergency", lambda cancel: "done")
                )
                starter.start()
                self.assertTrue(entered.wait(2))
                self.assertEqual(manager.emergency_stop(), 1)
                with self.assertRaises(RuntimeError):
                    manager.reset_emergency_stop()
                release.set()
                starter.join(2)
                self.assertFalse(starter.is_alive())
            deadline = time.time() + 2
            while time.time() < deadline and manager._tokens:
                time.sleep(0.01)
            self.assertEqual(manager._tokens, {})
            self.assertEqual(self.db.list_runs()[0]["status"], "cancelled")
        finally:
            release.set()
            manager.close()

    def test_close_waits_for_starter_without_losing_independent_failure(self):
        manager = JobManager(self.db, max_workers=2)
        create_entered = threading.Event()
        release_create = threading.Event()
        worker_entered = threading.Event()
        release_worker = threading.Event()
        starter_errors = []
        try:
            original_create = self.db.create_run

            def blocked_create(*args, **kwargs):
                if args[1] == "delayed-start":
                    create_entered.set()
                    release_create.wait(2)
                return original_create(*args, **kwargs)

            def failing_worker(cancel):
                worker_entered.set()
                release_worker.wait(2)
                raise ValueError("independent failure")

            with patch.object(self.db, "create_run", side_effect=blocked_create):
                manager.start_local("failing-worker", failing_worker)
                starter = threading.Thread(
                    target=lambda: self._capture_start(
                        starter_errors, manager, "delayed-start"
                    )
                )
                starter.start()
                self.assertTrue(create_entered.wait(2))
                self.assertTrue(worker_entered.wait(2))

                closer = threading.Thread(target=manager.close)
                closer.start()
                time.sleep(0.05)
                self.assertTrue(closer.is_alive())

                release_create.set()
                release_worker.set()
                starter.join(2)
                closer.join(2)
                self.assertFalse(starter.is_alive())
                self.assertFalse(closer.is_alive())

            self.assertEqual(starter_errors, [])
            statuses = {run["status"] for run in self.db.list_runs()}
            self.assertIn("failed", statuses)
        finally:
            release_create.set()
            release_worker.set()
            manager.close()

    def test_worker_close_before_submit_bookkeeping_does_not_deadlock(self):
        manager = JobManager(self.db, max_workers=1)
        worker_entered = threading.Event()
        close_returned = threading.Event()
        errors = []

        def worker(cancel):
            worker_entered.set()
            # Reproduce the narrow window where the worker has started but
            # ThreadPoolExecutor has not made it observable through _threads.
            manager._executor._threads.clear()
            manager.close()
            close_returned.set()

        def start():
            try:
                manager.start_local("worker-closes", worker)
            except Exception as exc:
                errors.append(exc)

        starter = threading.Thread(target=start)
        try:
            starter.start()
            self.assertTrue(worker_entered.wait(2))
            self.assertTrue(close_returned.wait(2), "worker close exceeded bounded timeout")
            starter.join(2)
            self.assertFalse(starter.is_alive(), "start remained blocked after worker close")
            self.assertEqual(errors, [])
        finally:
            manager.close()

    def test_close_racing_start_rejects_later_start_and_reset(self):
        manager = JobManager(self.db, max_workers=1)
        create_entered = threading.Event()
        release_create = threading.Event()
        starter_errors = []

        original_create = self.db.create_run

        def blocked_create(*args, **kwargs):
            create_entered.set()
            release_create.wait(2)
            return original_create(*args, **kwargs)

        def start_delayed():
            try:
                manager.start_local("racing-start", lambda cancel: None)
            except Exception as exc:
                starter_errors.append(exc)

        try:
            with patch.object(self.db, "create_run", side_effect=blocked_create):
                starter = threading.Thread(target=start_delayed)
                starter.start()
                self.assertTrue(create_entered.wait(2))

                closer = threading.Thread(target=manager.close)
                closer.start()
                time.sleep(0.05)
                self.assertTrue(closer.is_alive())

                release_create.set()
                starter.join(2)
                closer.join(2)
                self.assertFalse(starter.is_alive())
                self.assertFalse(closer.is_alive())

            self.assertEqual(starter_errors, [])
            runs_before_rejected_start = self.db.list_runs()
            with self.assertRaisesRegex(RuntimeError, "مغلق"):
                manager.start_local("after-close", lambda cancel: None)
            with self.assertRaisesRegex(RuntimeError, "بعد إغلاق"):
                manager.reset_emergency_stop()
            self.assertEqual(self.db.list_runs(), runs_before_rejected_start)
        finally:
            release_create.set()
            manager.close()

    @staticmethod
    def _capture_start(errors, manager, name):
        try:
            manager.start_local(name, lambda cancel: None)
        except Exception as exc:
            errors.append(exc)


if __name__ == "__main__":
    unittest.main()
