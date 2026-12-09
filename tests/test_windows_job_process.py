from __future__ import annotations

import ctypes
import gc
import os
import pathlib
import subprocess
import sys
import threading
import time
import tempfile
import unittest
from types import SimpleNamespace

_SANDBOX_SRC = pathlib.Path(__file__).parents[1] / "sandbox" / "src"
if str(_SANDBOX_SRC) not in sys.path:
    sys.path.insert(0, str(_SANDBOX_SRC))

from nubl.core import windows_job_process as wjp

from nubl.core.windows_job_process import (
    WindowsJobProcess,
    WindowsJobProcessCloseError,
    WindowsJobProcessStartError,
    WindowsJobProcessCapacityError,
    WindowsJobProcessUnavailable,
    WindowsJobProcessWaitError,
    StartupCleanupRegistry,
    _StartupCleanupOwner,
    _IO_COUNTERS,
    _JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    _NativeApi,
)


class FakeApi:
    def __init__(self, *, assignment_fails=False, root_exits=False, wait_fails=False,
                 resume_fails=False, terminate_fails=False, process_terminate_fails=False,
                 process_terminate_failures=0, process_terminate_failure_stops=False,
                 wait_values=(), close_fails=(), active_values=(0,)):
        self.assignment_fails = assignment_fails
        self.root_exits = root_exits
        self.wait_fails = wait_fails
        self.resume_fails = resume_fails
        self.terminate_fails = terminate_fails
        self.process_terminate_fails = process_terminate_fails
        self.process_terminate_failures = process_terminate_failures
        self.process_terminate_failure_stops = process_terminate_failure_stops
        self.wait_values = list(wait_values)
        self.close_fails = set(close_fails)
        self.active_values = list(active_values)
        self.events: list[object] = []
        self.closed: list[object] = []
        self.active = 1

    def create_job(self):
        self.events.append("create_job")
        return "job"

    def configure_job_kill_on_close(self, job):
        self.events.append(("configure", job))

    def create_process_suspended(self, command_line, cwd, env):
        self.events.append(("create_suspended", command_line, cwd, env))
        return "process", "thread"

    def assign_process(self, job, process):
        self.events.append(("assign", job, process))
        if self.assignment_fails:
            raise OSError("nested job rejected")

    def resume_thread(self, thread):
        self.events.append(("resume", thread))
        if not any(isinstance(event, tuple) and event[0] == "assign" for event in self.events):
            raise AssertionError("root resumed before assignment")
        if self.resume_fails:
            raise OSError("resume failed")

    def wait_handle(self, handle, timeout_ms):
        self.events.append(("wait", handle, timeout_ms))
        if self.wait_fails:
            raise WindowsJobProcessWaitError("WAIT_FAILED")
        if self.wait_values:
            return self.wait_values.pop(0)
        return self.root_exits or (handle == "process" and self.active == 0)

    def active_count(self, job):
        self.events.append(("active_count", job))
        if self.active_values:
            self.active = self.active_values.pop(0)
        return self.active

    def terminate_job(self, job, exit_code):
        self.events.append(("terminate", job, exit_code))
        if self.terminate_fails:
            raise OSError("terminate failed")

    def terminate_process(self, process, exit_code):
        self.events.append(("terminate_process", process, exit_code))
        if self.process_terminate_fails or self.process_terminate_failures:
            if self.process_terminate_failures:
                self.process_terminate_failures -= 1
            if self.process_terminate_failure_stops:
                self.active = 0
            raise OSError("process terminate failed")
        self.active = 0

    def close_handle(self, handle):
        self.events.append(("close", handle))
        if handle in self.close_fails:
            raise OSError(f"close failed: {handle}")
        self.closed.append(handle)


class WindowsJobProcessInjectionTests(unittest.TestCase):
    def test_startup_owner_retry_is_serialized_and_closes_each_handle_once(self):
        entered_close = threading.Event()
        release_close = threading.Event()

        class BlockingCloseApi(FakeApi):
            def close_handle(self, handle):
                if handle == "process" and not entered_close.is_set():
                    entered_close.set()
                    self.events.append(("close", handle))
                    self.assert_release = release_close
                    if not release_close.wait(2):
                        raise AssertionError("test did not release first cleanup")
                    self.closed.append(handle)
                    return
                super().close_handle(handle)

        api = BlockingCloseApi()
        owner = _StartupCleanupOwner(api, None, "process", None)
        results = []
        first = threading.Thread(target=lambda: results.append(owner.retry_cleanup(0)))
        second = threading.Thread(target=lambda: results.append(owner.retry_cleanup(0)))
        first.start()
        self.assertTrue(entered_close.wait(1))
        second.start()
        time.sleep(0.02)
        self.assertEqual([event for event in api.events if event == ("close", "process")], [("close", "process")])
        release_close.set()
        first.join(2)
        second.join(2)
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertEqual(api.closed, ["process"])
        self.assertEqual(results[-1], ((), ()))

    def test_baseexception_at_each_startup_stage_preserves_original_and_capacity(self):
        stages = (
            "create_job", "configure_job_kill_on_close",
            "create_process_suspended", "assign_process", "resume_thread",
        )
        for stage in stages:
            class StageApi(FakeApi):
                def _inject(self, name):
                    if name == stage:
                        raise KeyboardInterrupt(stage)

                def create_job(self):
                    self._inject("create_job")
                    return super().create_job()

                def configure_job_kill_on_close(self, job):
                    self._inject("configure_job_kill_on_close")
                    return super().configure_job_kill_on_close(job)

                def create_process_suspended(self, command_line, cwd, env):
                    self._inject("create_process_suspended")
                    return super().create_process_suspended(command_line, cwd, env)

                def assign_process(self, job, process):
                    self._inject("assign_process")
                    return super().assign_process(job, process)

                def resume_thread(self, thread):
                    self._inject("resume_thread")
                    return super().resume_thread(thread)

            api = StageApi()
            before = wjp.startup_cleanup_registry.reserved_count
            with self.subTest(stage=stage), self.assertRaises(WindowsJobProcessStartError) as raised:
                WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
            error = raised.exception
            self.assertIsInstance(error.original_error, KeyboardInterrupt)
            self.assertIs(error.__cause__, error.original_error)
            self.assertEqual(wjp.startup_cleanup_registry.reserved_count, before)
            self.assertEqual(error.unclosed_handles, ())

    def test_baseexception_resume_cleanup_owner_survives_gc_and_retries(self):
        class ResumeInterruptApi(FakeApi):
            def __init__(self):
                super().__init__()
                self.close_interrupt_once = True

            def resume_thread(self, thread):
                super().resume_thread(thread)
                raise KeyboardInterrupt("resume")

            def close_handle(self, handle):
                if handle == "job" and self.close_interrupt_once:
                    self.close_interrupt_once = False
                    raise KeyboardInterrupt("cleanup close")
                return super().close_handle(handle)

        api = ResumeInterruptApi()
        with self.assertRaises(WindowsJobProcessStartError) as raised:
            WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        error = raised.exception
        self.assertIsInstance(error.original_error, KeyboardInterrupt)
        self.assertIsNotNone(error.cleanup_owner)
        owner = error.cleanup_owner
        token = error.cleanup_id
        self.assertIn("job", [name for name, _ in error.cleanup_errors])
        self.assertEqual(error.unclosed_handles, (("job", "job"),))
        del owner
        gc.collect()
        self.assertIsNotNone(token)
        self.assertIn(token, dict(wjp.startup_cleanup_registry.snapshot()))
        self.assertEqual(error.retry_cleanup(), ())
        self.assertNotIn(token, dict(wjp.startup_cleanup_registry.snapshot()))

    def test_baseexception_cleanup_is_recorded_and_owner_retries_without_losing_original(self):
        class CleanupInterruptApi(FakeApi):
            def __init__(self):
                super().__init__(assignment_fails=True)
                self.interrupt_once = True

            def terminate_process(self, process, exit_code):
                if self.interrupt_once:
                    self.interrupt_once = False
                    raise KeyboardInterrupt("cleanup terminate")
                return super().terminate_process(process, exit_code)

        api = CleanupInterruptApi()
        with self.assertRaises(WindowsJobProcessStartError) as raised:
            WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        error = raised.exception
        self.assertIsInstance(error.original_error, OSError)
        self.assertIs(error.__cause__, error.original_error)
        self.assertIn("terminate_process", [name for name, _ in error.cleanup_errors])
        self.assertEqual(error.unclosed_handles, (("process", "process"),))
        self.assertIs(error.cleanup_owner, error.cleanup_owner)
        self.assertEqual(error.retry_cleanup(), ())
        self.assertEqual(error.unclosed_handles, ())
        self.assertEqual(wjp.startup_cleanup_registry.reserved_count, 0)

    def test_baseexception_close_failure_is_retained_until_retry(self):
        class CloseInterruptApi(FakeApi):
            def __init__(self):
                super().__init__(assignment_fails=True)
                self.interrupt_once = True

            def close_handle(self, handle):
                if handle == "job" and self.interrupt_once:
                    self.interrupt_once = False
                    raise KeyboardInterrupt("cleanup close")
                return super().close_handle(handle)

        api = CloseInterruptApi()
        with self.assertRaises(WindowsJobProcessStartError) as raised:
            WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        error = raised.exception
        self.assertIsInstance(error.original_error, OSError)
        self.assertIn("job", [name for name, _ in error.cleanup_errors])
        self.assertEqual(error.unclosed_handles, (("job", "job"),))
        self.assertEqual(error.retry_cleanup(), ())
        self.assertEqual(api.closed, ["thread", "process", "job"])


    def test_suspended_root_is_assigned_before_resume(self):
        api = FakeApi()
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        self.assertLess(api.events.index(("assign", "job", "process")), api.events.index(("resume", "thread")))
        process.close()
        self.assertEqual(api.closed, ["thread", "process", "job"])

    def test_assignment_failure_terminates_unassigned_root_before_closing(self):
        api = FakeApi(assignment_fails=True)
        with self.assertRaises(WindowsJobProcessStartError):
            WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        self.assertIn(("terminate_process", "process", 1), api.events)
        self.assertEqual(api.closed, ["thread", "process", "job"])
        self.assertNotIn(("resume", "thread"), api.events)

    def test_resume_failure_also_terminates_root_before_closing(self):
        api = FakeApi(resume_fails=True)
        with self.assertRaises(WindowsJobProcessStartError):
            WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        self.assertIn(("terminate_process", "process", 1), api.events)
        self.assertEqual(api.closed, ["thread", "process", "job"])

    def test_startup_cleanup_failure_is_exposed_without_losing_original_error(self):
        api = FakeApi(assignment_fails=True, close_fails={"job"})
        with self.assertRaises(WindowsJobProcessStartError) as raised:
            WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        error = raised.exception
        self.assertIsInstance(error.original_error, OSError)
        self.assertEqual(error.unclosed_handles, (("job", "job"),))
        self.assertEqual([name for name, _ in error.cleanup_errors], ["job"])
        self.assertEqual(api.closed, ["thread", "process"])

    def test_startup_termination_failure_preserves_process_handle(self):
        api = FakeApi(assignment_fails=True, process_terminate_fails=True)
        with self.assertRaises(WindowsJobProcessStartError) as raised:
            WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        self.assertEqual(raised.exception.unclosed_handles, (("process", "process"),))
        self.assertIn("terminate_process", [name for name, _ in raised.exception.cleanup_errors])
        self.assertNotIn("process", api.closed)

    def test_startup_async_cleanup_closes_signalled_root_even_when_termination_races(self):
        api = FakeApi(
            assignment_fails=True,
            process_terminate_fails=True,
            process_terminate_failure_stops=True,
        )
        with self.assertRaises(WindowsJobProcessStartError) as raised:
            WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        self.assertEqual(raised.exception.unclosed_handles, ())
        self.assertEqual(raised.exception.cleanup_errors, ())
        self.assertEqual(api.closed, ["thread", "process", "job"])

    def test_startup_timeout_has_exception_owned_retryable_cleanup(self):
        api = FakeApi(assignment_fails=True, wait_values=(False, True))
        with self.assertRaises(WindowsJobProcessStartError) as raised:
            WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        error = raised.exception
        self.assertIsNotNone(error.cleanup_owner)
        self.assertEqual(error.unclosed_handles, (("process", "process"),))
        self.assertIn("wait_process", [name for name, _ in error.cleanup_errors])
        self.assertEqual(api.closed, ["thread", "job"])

        self.assertEqual(error.retry_cleanup(), ())
        self.assertEqual(error.cleanup_errors, ())
        self.assertEqual(api.closed, ["thread", "job", "process"])
        self.assertEqual(
            [event for event in api.events if isinstance(event, tuple) and event[0] == "close"],
            [("close", "thread"), ("close", "job"), ("close", "process")],
        )

    def test_startup_retry_failure_keeps_owner_and_original_error(self):
        api = FakeApi(assignment_fails=True, wait_values=(False, False))
        with self.assertRaises(WindowsJobProcessStartError) as raised:
            WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        error = raised.exception
        original = error.original_error
        self.assertEqual(error.retry_cleanup(), (("process", "process"),))
        self.assertIs(error.original_error, original)
        self.assertIn("wait_process", [name for name, _ in error.cleanup_errors])
        self.assertEqual(api.closed, ["thread", "job"])

    def test_registry_capacity_is_hard_and_owner_survives_gc_until_retry(self):
        registry = StartupCleanupRegistry(capacity=1)
        first = _StartupCleanupOwner(FakeApi(root_exits=True), None, "first", None)
        first_token = registry.register(first)
        with self.assertRaises(WindowsJobProcessCapacityError):
            registry.register(_StartupCleanupOwner(FakeApi(), None, "second", None))
        del first
        gc.collect()
        self.assertEqual(registry.snapshot(), ((first_token, (("process", "first"),)),))
        self.assertEqual(registry.reserved_count, 1)
        self.assertEqual(registry.retry(first_token, 0), ((), ()))
        self.assertEqual(registry.reserved_count, 0)

    def test_registry_discard_refuses_open_handles_until_retry_closes_them(self):
        api = FakeApi()
        registry = StartupCleanupRegistry(capacity=1)
        owner = _StartupCleanupOwner(api, None, "process", None)
        token = registry.register(owner)
        self.assertFalse(registry.discard(token))
        self.assertEqual(registry.snapshot(), ((token, (("process", "process"),)),))
        self.assertEqual(registry.retry(token, 0), ((), ()))
        self.assertFalse(registry.snapshot())
        self.assertFalse(registry.discard(token))

    def test_registry_retry_all_and_snapshot_are_safe_concurrently_and_keep_failures(self):
        class FailingCloseApi(FakeApi):
            def close_handle(self, handle):
                super().close_handle(handle)
                raise OSError("close failed")

        registry = StartupCleanupRegistry(capacity=2)
        failing_owner = _StartupCleanupOwner(FailingCloseApi(), None, "bad", None)
        # FakeApi models a signalled process handle specifically as "process".
        good_owner = _StartupCleanupOwner(FakeApi(), None, "process", None)
        failing_token = registry.register(failing_owner)
        good_token = registry.register(good_owner)
        results = []
        errors = []

        def retry():
            try:
                results.append(registry.retry_all(0))
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=retry) for _ in range(8)]
        for thread in threads:
            thread.start()
        while any(thread.is_alive() for thread in threads):
            try:
                registry.snapshot()
            except Exception as exc:
                errors.append(exc)
        for thread in threads:
            thread.join(2)
        self.assertFalse(errors)
        self.assertTrue(results)
        self.assertTrue(all(failing_token in result for result in results))
        self.assertTrue(any(result[failing_token][0] for result in results))
        self.assertTrue(any(good_token not in result or result[good_token] == ((), ()) for result in results))
        registry.retry_all(0)
        self.assertEqual(registry.snapshot(), ((failing_token, (("process", "bad"),)),))

    def test_start_rejects_at_capacity_before_any_native_resource(self):
        registry = StartupCleanupRegistry(capacity=1)
        held = registry.reserve()
        previous = wjp.startup_cleanup_registry
        wjp.startup_cleanup_registry = registry
        api = FakeApi()
        try:
            with self.assertRaises(WindowsJobProcessCapacityError):
                WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
            self.assertEqual(api.events, [])
            self.assertEqual(registry.reserved_count, 1)
        finally:
            wjp.startup_cleanup_registry = previous
            registry.release(held)

    def test_concurrent_reservations_never_exceed_capacity(self):
        registry = StartupCleanupRegistry(capacity=2)
        barrier = threading.Barrier(8)
        tokens, rejected = [], []
        lock = threading.Lock()

        def reserve_once():
            barrier.wait()
            try:
                token = registry.reserve()
            except WindowsJobProcessCapacityError:
                with lock: rejected.append(True)
            else:
                with lock: tokens.append(token)

        threads = [threading.Thread(target=reserve_once) for _ in range(8)]
        for thread in threads: thread.start()
        for thread in threads: thread.join(2)
        self.assertEqual(len(tokens), 2)
        self.assertEqual(len(rejected), 6)
        self.assertEqual(registry.reserved_count, 2)
        for token in tokens: registry.release(token)
        self.assertEqual(registry.reserved_count, 0)

    def test_stop_requires_observed_empty_job(self):
        api = FakeApi(active_values=(1, 1, 1))
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        report = process.stop(timeout=0)
        self.assertTrue(report.terminate_delivered)
        self.assertEqual(report.active_count, 1)
        self.assertFalse(report.all_processes_observed_stopped)
        self.assertTrue(report.uncertain)

    def test_repeated_stop_after_unobserved_close_does_not_claim_success(self):
        api = FakeApi(active_values=(1,))
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        first = process.stop(timeout=0)
        second = process.stop(timeout=0)
        self.assertEqual(first.active_count, 1)
        self.assertFalse(first.all_processes_observed_stopped)
        self.assertFalse(second.all_processes_observed_stopped)
        self.assertTrue(second.uncertain)
        self.assertEqual(second.active_count, 1)

    def test_direct_close_without_observation_remains_uncertain_on_stop(self):
        api = FakeApi(active_values=(1,))
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        process.close()
        report = process.stop(timeout=0)
        self.assertIsNone(report.active_count)
        self.assertFalse(report.all_processes_observed_stopped)
        self.assertTrue(report.uncertain)

    def test_failed_terminate_does_not_claim_stopped_after_close(self):
        api = FakeApi(terminate_fails=True)
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        report = process.stop(timeout=0)
        self.assertFalse(report.terminate_delivered)
        self.assertIsNone(report.active_count)
        self.assertFalse(report.all_processes_observed_stopped)
        self.assertTrue(report.uncertain)
        repeated = process.stop(timeout=0)
        self.assertFalse(repeated.all_processes_observed_stopped)
        self.assertTrue(repeated.uncertain)

    def test_independent_process_terminate_failure_is_uncertain(self):
        api = FakeApi(process_terminate_fails=True)
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        report = process.stop(timeout=0)
        self.assertTrue(report.uncertain)
        self.assertFalse(report.all_processes_observed_stopped)
        self.assertIn(("terminate_process", "process", 1), api.events)

    def test_racing_process_terminate_failure_is_accepted_only_with_same_handle_and_empty_job(self):
        api = FakeApi(process_terminate_fails=True, process_terminate_failure_stops=True)
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        report = process.stop(timeout=0.1)
        self.assertTrue(report.all_processes_observed_stopped)
        self.assertFalse(report.uncertain)
        self.assertEqual(report.active_count, 0)
        self.assertTrue(any(event[0] == "wait" and event[1] == "process" for event in api.events if isinstance(event, tuple)))

    def test_process_terminate_failure_without_wait_observation_remains_uncertain(self):
        api = FakeApi(
            process_terminate_fails=True,
            process_terminate_failure_stops=True,
            wait_values=(False,),
        )
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        report = process.stop(timeout=0)
        self.assertTrue(report.uncertain)
        self.assertFalse(report.all_processes_observed_stopped)
        self.assertIn("process terminate failed", report.limitation)

    def test_process_terminate_failure_with_job_query_failure_remains_uncertain(self):
        class QueryFailureApi(FakeApi):
            def active_count(self, job):
                self.events.append(("active_count", job))
                raise OSError("query unavailable")

        api = QueryFailureApi(process_terminate_fails=True, process_terminate_failure_stops=True)
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        report = process.stop(timeout=0)
        self.assertTrue(report.uncertain)
        self.assertFalse(report.all_processes_observed_stopped)
        self.assertIn("query unavailable", report.limitation)

    def test_close_retries_process_termination_after_closing_job(self):
        api = FakeApi(process_terminate_failures=1)
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        with self.assertRaises(WindowsJobProcessCloseError):
            process.close()
        self.assertIsNone(process._job)
        self.assertEqual(process._process, "process")
        self.assertEqual(api.closed, ["thread", "job"])

        process.close()
        self.assertTrue(process._closed)
        self.assertEqual(api.closed, ["thread", "job", "process"])
        self.assertEqual(
            [event for event in api.events if isinstance(event, tuple) and event[0] == "terminate_process"],
            [("terminate_process", "process", 1), ("terminate_process", "process", 1)],
        )

    def test_timeout_then_root_signal_releases_process_without_claiming_empty_job(self):
        api = FakeApi(active_values=(1,), wait_values=(False, True), process_terminate_failures=1)
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        report = process.stop(timeout=0)
        self.assertTrue(report.terminate_requested)
        self.assertTrue(report.terminate_delivered)
        self.assertTrue(report.uncertain)
        self.assertIsNone(process._job)
        self.assertEqual(process._process, "process")

        process.close()
        self.assertTrue(process._closed)
        self.assertEqual(api.closed, ["thread", "job", "process"])

    def test_root_signal_before_stop_keeps_root_exit_distinct_from_job_observation(self):
        api = FakeApi(root_exits=True)
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        self.assertTrue(process.wait(0))
        self.assertTrue(process.root_exited)
        report = process.stop(timeout=0)
        self.assertTrue(report.terminate_requested)
        self.assertTrue(report.root_exited)
        self.assertEqual(report.active_count, 0)
        self.assertTrue(report.all_processes_observed_stopped)

    def test_uncertain_report_marks_request_not_delivery(self):
        api = FakeApi(terminate_fails=True)
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        report = process.stop(timeout=0)
        self.assertTrue(report.terminate_requested)
        self.assertFalse(report.terminate_delivered)
        self.assertTrue(report.uncertain)

    def test_stop_reports_observed_active_zero(self):
        api = FakeApi()
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        report = process.stop(timeout=0.1)
        self.assertTrue(report.terminate_delivered)
        self.assertEqual(report.active_count, 0)
        self.assertTrue(report.all_processes_observed_stopped)
        self.assertFalse(report.uncertain)
        self.assertIn(("terminate", "job", 1), api.events)

    def test_root_exit_is_distinguished_from_empty_job(self):
        api = FakeApi(root_exits=True)
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        self.assertTrue(process.wait(0.1))
        self.assertTrue(process.root_exited)
        report = process.stop(timeout=0.1)
        self.assertTrue(report.root_exited)
        self.assertEqual(report.active_count, 0)

    def test_wait_failed_is_not_treated_as_timeout(self):
        api = FakeApi(wait_fails=True)
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        with self.assertRaises(WindowsJobProcessWaitError):
            process.wait(0)
        with self.assertRaises(WindowsJobProcessCloseError):
            process.close()
        self.assertFalse(process._closed)
        self.assertNotIn("process", api.closed)

    def test_close_failure_preserves_handle_and_stop_is_uncertain(self):
        api = FakeApi(close_fails={"job"})
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        report = process.stop(timeout=0.1)
        self.assertTrue(report.uncertain)
        self.assertFalse(report.all_processes_observed_stopped)
        with self.assertRaises(WindowsJobProcessCloseError):
            process.close()
        self.assertFalse(process._closed)
        self.assertNotIn("job", api.closed)

    def test_validation_rejects_invalid_command_environment_and_cwd(self):
        api = FakeApi()
        for command in ([], "python", ["python\x00"]):
            with self.subTest(command=command), self.assertRaises(ValueError):
                WindowsJobProcess.start(command, _api=api)
        with self.assertRaises(ValueError):
            WindowsJobProcess.start(["python"], env={"A=B": "x"}, _api=api)
        with self.assertRaises(ValueError):
            WindowsJobProcess.start(["python"], cwd="\x00", _api=api)

    def test_lifecycle_calls_are_serialized(self):
        api = FakeApi()
        process = WindowsJobProcess.start(["python", "-c", "pass"], _api=api)
        errors: list[Exception] = []
        threads = [threading.Thread(target=lambda: _call_close(process, errors)) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertFalse(errors)
        self.assertEqual(api.closed, ["thread", "process", "job"])


class WindowsJobProcessStructureTests(unittest.TestCase):
    def test_io_counters_has_six_ulongs_and_extended_structure(self):
        self.assertEqual(len(_IO_COUNTERS._fields_), 6)
        self.assertEqual(_IO_COUNTERS.ReadOperationCount.size, 8)
        self.assertEqual(ctypes.sizeof(_IO_COUNTERS), 48)
        self.assertGreaterEqual(ctypes.sizeof(_JOBOBJECT_EXTENDED_LIMIT_INFORMATION), ctypes.sizeof(_IO_COUNTERS))

    @unittest.skipUnless(os.name == "nt", "native ctypes prototype test requires Windows")
    def test_terminate_process_prototype_uses_pointer_and_uint_exit_code(self):
        class Function:
            pass

        names = (
            "CreateJobObjectW", "SetInformationJobObject", "CreateProcessW",
            "AssignProcessToJobObject", "ResumeThread", "WaitForSingleObject",
            "QueryInformationJobObject", "TerminateJobObject", "TerminateProcess",
            "CloseHandle",
        )
        kernel32 = SimpleNamespace(**{name: Function() for name in names})
        api = object.__new__(_NativeApi)
        api.k32 = kernel32
        api._set_prototypes()
        terminate = kernel32.TerminateProcess
        self.assertEqual(terminate.argtypes, [ctypes.c_void_p, ctypes.c_uint])
        self.assertIs(terminate.restype, ctypes.c_int)


@unittest.skipUnless(os.name == "nt", "Windows native Job Object tests require Windows")
class WindowsJobProcessNativeTests(unittest.TestCase):
    def test_root_exit_does_not_mean_job_empty_and_stop_reaps_grandchild(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = pathlib.Path(directory) / "grandchild.identity"
            sentinel = _start_foreign_sentinel()
            grandchild = (
                "import ctypes, pathlib, time, os; "
                "k=ctypes.WinDLL('kernel32', use_last_error=True); "
                "F=type('F',(ctypes.Structure,),{'_fields_':[('lo',ctypes.c_ulong),('hi',ctypes.c_ulong)]}); "
                "k.GetCurrentProcess.argtypes=[]; k.GetCurrentProcess.restype=ctypes.c_void_p; "
                "k.GetProcessTimes.argtypes=[ctypes.c_void_p,ctypes.POINTER(F),ctypes.POINTER(F),ctypes.POINTER(F),ctypes.POINTER(F)]; k.GetProcessTimes.restype=ctypes.c_int; "
                "c,x,u,s=F(),F(),F(),F(); h=k.GetCurrentProcess(); "
                "assert k.GetProcessTimes(h,ctypes.byref(c),ctypes.byref(x),ctypes.byref(u),ctypes.byref(s)); "
                f"pathlib.Path({str(marker)!r}).write_text(f'{{os.getpid()}},{{(c.hi << 32) | c.lo}}', encoding='ascii'); "
                "time.sleep(30)"
            )
            child = (
                "import subprocess,sys,time; "
                f"subprocess.Popen([sys.executable, '-c', {grandchild!r}]); "
                "time.sleep(0.5)"
            )
            owned = WindowsJobProcess.start([sys.executable, "-c", child])
            grandchild_handle = None
            try:
                sentinel_handle, sentinel_identity = _assert_process_running_by_handle(sentinel)
                self.assertTrue(owned.wait(15))
                self.assertTrue(owned.root_exited)
                grandchild_handle, grandchild_identity = _wait_for_process_from_marker(marker, timeout=15)
                self.assertEqual(_process_identity(grandchild_handle), grandchild_identity)
                self.assertFalse(_native_wait_signaled(grandchild_handle, 0))

                report = owned.stop(timeout=15)
                self.assertTrue(report.terminate_delivered)
                self.assertTrue(report.root_exited)
                self.assertEqual(report.active_count, 0)
                self.assertTrue(report.all_processes_observed_stopped)
                self.assertFalse(report.uncertain)
                self.assertTrue(_wait_until_handle_signaled(grandchild_handle, timeout=15))
                # The job must not contain or terminate a process created outside it.
                self.assertEqual(_process_identity(sentinel_handle), sentinel_identity)
                self.assertFalse(_native_wait_signaled(sentinel_handle, 0))
            finally:
                _cleanup_native_test_resources(owned, grandchild_handle, sentinel)

    def test_native_stop_success_requires_observed_zero(self):
        child = "import time; time.sleep(30)"
        owned = WindowsJobProcess.start([sys.executable, "-c", child])
        try:
            report = owned.stop(timeout=15)
            self.assertTrue(report.terminate_delivered)
            self.assertEqual(report.active_count, 0)
            self.assertTrue(report.all_processes_observed_stopped)
            self.assertFalse(report.uncertain)
        finally:
            _cleanup_native_owned_process(owned)

    # Deliberately no native assignment-failure test: creating an incompatible
    # nested Job Object is host-policy dependent and cannot be made deterministic
    # without changing the implementation or pretending that a skip is coverage.


def _call_close(process, errors):
    try:
        process.close()
    except Exception as exc:
        errors.append(exc)


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_ulong), ("dwHighDateTime", ctypes.c_ulong)]


def _kernel32():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.GetProcessId.argtypes = [ctypes.c_void_p]
    kernel32.GetProcessId.restype = ctypes.c_ulong
    kernel32.GetProcessTimes.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_FILETIME), ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME), ctypes.POINTER(_FILETIME),
    ]
    kernel32.GetProcessTimes.restype = ctypes.c_int
    kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    kernel32.WaitForSingleObject.restype = ctypes.c_ulong
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    return kernel32


def _process_creation_time(handle) -> int:
    creation, exit_time, kernel_time, user_time = (_FILETIME(), _FILETIME(), _FILETIME(), _FILETIME())
    if not _kernel32().GetProcessTimes(
        handle, ctypes.byref(creation), ctypes.byref(exit_time),
        ctypes.byref(kernel_time), ctypes.byref(user_time),
    ):
        raise AssertionError(f"GetProcessTimes failed for native handle {handle!r}")
    return (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)


def _process_identity(handle):
    return _process_id(handle), _process_creation_time(handle)


def _wait_for_process_from_marker(marker: pathlib.Path, *, timeout: float):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            pid_text, creation_text = marker.read_text(encoding="ascii").split(",", 1)
            identity = (int(pid_text), int(creation_text))
        except (FileNotFoundError, ValueError):
            time.sleep(0.02)
            continue
        if identity[0] > 0 and identity[1] > 0:
            handle = _open_process_handle(identity[0])
            if handle is not None:
                if _process_identity(handle) == identity:
                    return handle, identity
                _close_native_handle(handle)
        time.sleep(0.02)
    raise AssertionError(f"grandchild process handle was not acquired within {timeout}s")


def _start_foreign_sentinel():
    sentinel = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    _assert_process_running_by_handle(sentinel)
    return sentinel


def _assert_process_running_by_handle(process):
    handle = process._handle
    if handle is None:
        raise AssertionError("foreign sentinel has no native process handle")
    identity = _process_identity(handle)
    if identity[0] != process.pid:
        raise AssertionError("native handle identity does not match sentinel PID")
    if _native_wait_signaled(handle, 0):
        raise AssertionError("foreign sentinel exited before the ownership test")
    return handle, identity


def _open_process_handle(pid: int):
    # PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE; no termination rights.
    handle = _kernel32().OpenProcess(0x00001000 | 0x00100000, False, pid)
    return handle or None


def _process_id(handle) -> int:
    value = _kernel32().GetProcessId(handle)
    if not value:
        raise AssertionError(f"GetProcessId failed for native handle {handle!r}")
    return int(value)


def _native_wait_signaled(handle, timeout_ms: int) -> bool:
    result = _kernel32().WaitForSingleObject(handle, timeout_ms)
    if result == 0:
        return True
    if result == 0x102:
        return False
    raise AssertionError(f"WaitForSingleObject returned 0x{result:08x}")


def _wait_until_handle_signaled(handle, *, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _native_wait_signaled(handle, 0):
            return True
        time.sleep(0.02)
    return _native_wait_signaled(handle, 0)


def _close_native_handle(handle) -> None:
    if handle:
        if not _kernel32().CloseHandle(handle):
            raise AssertionError(f"CloseHandle failed for native handle {handle!r}")


def _cleanup_foreign_sentinel(sentinel) -> None:
    if sentinel.poll() is None:
        sentinel.terminate()
    try:
        sentinel.wait(timeout=15)
    except subprocess.TimeoutExpired as exc:
        sentinel.kill()
        sentinel.wait(timeout=15)
        raise AssertionError("foreign sentinel cleanup exceeded bounded timeout") from exc


def _cleanup_native_test_resources(owned, grandchild_handle, sentinel) -> None:
    errors = []
    for cleanup in (
        lambda: _cleanup_native_owned_process(owned),
        lambda: _close_native_handle(grandchild_handle),
        lambda: _cleanup_foreign_sentinel(sentinel),
    ):
        try:
            cleanup()
        except Exception as exc:
            errors.append(exc)
    if errors:
        raise AssertionError(f"native test cleanup failed ({len(errors)} error(s))") from errors[0]


def _cleanup_native_owned_process(owned: WindowsJobProcess) -> None:
    cleanup_error = None
    try:
        report = owned.stop(timeout=15)
        if report.uncertain or not owned._closed:
            cleanup_error = AssertionError(
                f"native fixture cleanup was not proven: report={report!r}, closed={owned._closed}"
            )
    except Exception as exc:
        cleanup_error = exc
    if cleanup_error is not None:
        try:
            owned.close()
        except Exception as close_error:
            raise AssertionError("native fixture cleanup failed") from close_error
        raise AssertionError("native fixture cleanup was not proven") from cleanup_error


if __name__ == "__main__":
    unittest.main()
