"""Small cooperative job manager; this release ships no network scanner."""
from __future__ import annotations

import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Callable

from .database import Database
from .scope import ScopeEnforcer

Worker = Callable[[threading.Event], str | None]


class JobManager:
    def __init__(self, database: Database, *, max_workers: int = 2):
        if max_workers < 1 or max_workers > 8:
            raise ValueError("عدد العمال يجب أن يكون بين 1 و8")
        self.database = database
        self.scope = ScopeEnforcer(database)
        self._max_workers = max_workers
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="nubl-job")
        self._lock = threading.RLock()
        self._starting_condition = threading.Condition(self._lock)
        self._stop_all = threading.Event()
        self._closed = False
        self._tokens: dict[str, threading.Event] = {}
        self._futures: dict[str, Future] = {}
        self._starting: dict[str, int] = {}
        # This is the authoritative worker lifecycle.  ThreadPoolExecutor's
        # private _threads set is updated after a thread starts and is therefore
        # not a safe way to decide whether close() is being called by a worker.
        self._running: dict[str, int] = {}
        self._finish_errors: dict[str, BaseException] = {}
        self._emergency_total = 0
        self._emergency_finished = 0
        self._emergency_failed = 0
        # Runs captured by a particular emergency request.  This is separate
        # from _stop_all: a worker can persist its terminal state just before
        # the request, or between finish_run() and its return, and must not be
        # attributed to a request that did not capture it.
        self._emergency_runs: set[str] = set()
        self._emergency_accounted: set[str] = set()

    def _record_emergency_result_locked(self, run_id: str, *, success: bool) -> None:
        """Record one persisted terminal result for a captured run.

        Caller must hold _lock.  Keeping accounting keyed by run id makes the
        counters truthful even when stop races the final database write.
        """
        if run_id not in self._emergency_runs or run_id in self._emergency_accounted:
            return
        self._emergency_accounted.add(run_id)
        if success:
            self._emergency_finished += 1
        else:
            self._emergency_failed += 1

    @property
    def stopped(self) -> bool:
        return self._stop_all.is_set()

    def status_snapshot(self) -> dict[str, int | bool]:
        """Return a lock-consistent view of cooperative stop progress."""
        with self._lock:
            starting = set(self._starting)
            running = set(self._running)
            active = set(self._tokens)
            return {
                "emergency_stop_requested": self._stop_all.is_set(),
                "active_count": len(active),
                "starting_count": len(active & starting),
                "running_count": len(active & running),
                "queued_count": len(active - starting - running),
                "emergency_total": self._emergency_total,
                "emergency_finished": self._emergency_finished,
                "emergency_failed": self._emergency_failed,
            }

    def start_local(self, name: str, worker: Worker) -> str:
        return self._start(name, worker, None, None)

    def start_scoped(self, name: str, target: str, capability_id: str, action: str, worker: Worker) -> str:
        self.scope.require(capability_id, target, action)
        return self._start(name, worker, target, capability_id)

    def _start(self, name: str, worker: Worker, target: str | None, capability_id: str | None) -> str:
        with self._lock:
            if self._closed:
                raise RuntimeError("مدير المهام مغلق")
            if self._stop_all.is_set():
                raise RuntimeError("الإيقاف الطارئ مفعّل؛ أعد ضبطه يدوياً قبل بدء مهمة")
            # Tokens reserve a slot before the database call, which happens
            # outside _lock; counting only futures would admit excess starters.
            if len(self._tokens) >= self._max_workers:
                raise RuntimeError("تم بلوغ حد التزامن المحلي")
            run_id = str(uuid.uuid4())
            token = threading.Event()
            self._tokens[run_id] = token
            self._starting[run_id] = threading.get_ident()

        # Never hold _lock while entering Database.transaction(). A worker is
        # allowed to call stop() while it owns a database transaction.
        try:
            self.database.create_run(run_id, name, target, capability_id)
        except Exception as exc:
            with self._lock:
                self._tokens.pop(run_id, None)
                self._starting.pop(run_id, None)
                self._finish_errors[run_id] = exc
                self._record_emergency_result_locked(run_id, success=False)
                self._starting_condition.notify_all()
            raise

        # close() can be called re-entrantly by create_run().  Do not submit
        # after shutdown; finish the already-created audit row instead.
        with self._lock:
            stopped_during_create = self._closed or self._stop_all.is_set()
            if stopped_during_create:
                self._tokens.pop(run_id, None)
                self._starting.pop(run_id, None)
                self._starting_condition.notify_all()
        if stopped_during_create:
            # Count completion only after the terminal state is stored. A
            # persistence failure is retained and propagated to the starter.
            try:
                self.database.finish_run(run_id, "cancelled", "تم الإيقاف أثناء إنشاء المهمة")
            except Exception as exc:
                with self._lock:
                    self._finish_errors[run_id] = exc
                    self._record_emergency_result_locked(run_id, success=False)
                raise
            with self._lock:
                self._record_emergency_result_locked(run_id, success=True)
            return run_id

        def invoke() -> None:
            status, detail = "completed", ""
            with self._lock:
                self._running[run_id] = threading.get_ident()
            try:
                if token.is_set() or self._stop_all.is_set():
                    status = "cancelled"
                else:
                    result = worker(token)
                    detail = str(result) if result else ""
                    if token.is_set() or self._stop_all.is_set():
                        status = "cancelled"
            except Exception as exc:  # keep task failures in the audit trail
                status, detail = "failed", f"{type(exc).__name__}: {exc}"
            finally:
                try:
                    self.database.finish_run(run_id, status, detail)
                except Exception as exc:
                    # Let the Future carry the exception instead of presenting
                    # a successful completion, while always releasing state.
                    with self._lock:
                        self._finish_errors[run_id] = exc
                        self._record_emergency_result_locked(run_id, success=False)
                    raise
                else:
                    with self._lock:
                        # Ending the worker is not an emergency completion
                        # unless its terminal database state was stored.
                        self._record_emergency_result_locked(run_id, success=True)
                finally:
                    with self._lock:
                        self._running.pop(run_id, None)
                        self._tokens.pop(run_id, None)
                        self._futures.pop(run_id, None)
                        self._starting_condition.notify_all()

        try:
            future = self._executor.submit(invoke)
        except Exception as submit_exc:
            with self._lock:
                self._tokens.pop(run_id, None)
                self._futures.pop(run_id, None)
                self._starting.pop(run_id, None)
                self._starting_condition.notify_all()
            try:
                self.database.finish_run(run_id, "failed", "تعذر جدولة المهمة")
            except Exception as finish_exc:
                with self._lock:
                    self._finish_errors[run_id] = finish_exc
                    self._record_emergency_result_locked(run_id, success=False)
                raise finish_exc from submit_exc
            with self._lock:
                self._record_emergency_result_locked(run_id, success=True)
            raise submit_exc

        # The worker may finish before submit() returns. Install the future
        # only while the token still exists; otherwise invoke already released it.
        with self._lock:
            if run_id in self._tokens:
                self._futures[run_id] = future
                if future.done():
                    self._futures.pop(run_id, None)
            self._starting.pop(run_id, None)
            self._starting_condition.notify_all()
            should_shutdown = self._closed and not self._starting and not self._running
        if should_shutdown:
            self._executor.shutdown(wait=True, cancel_futures=True)
        return run_id

    def stop(self, run_id: str) -> bool:
        with self._lock:
            token = self._tokens.get(run_id)
            if not token:
                return False
            token.set()
            return True

    def emergency_stop(self) -> int:
        with self._lock:
            if not self._stop_all.is_set():
                self._emergency_runs = set(self._tokens)
                self._emergency_accounted.clear()
                self._emergency_total = len(self._emergency_runs)
                self._emergency_finished = 0
                self._emergency_failed = 0
            self._stop_all.set()
            for token in self._tokens.values():
                token.set()
            return len(self._tokens)

    def reset_emergency_stop(self) -> None:
        with self._lock:
            if self._closed:
                raise RuntimeError("لا يمكن إعادة الضبط بعد إغلاق مدير المهام")
            if self._tokens or any(not future.done() for future in self._futures.values()):
                raise RuntimeError("لا يمكن إعادة الضبط بينما توجد مهام نشطة")
            if self._emergency_failed:
                raise RuntimeError("لا يمكن إعادة الضبط؛ فشل حفظ الحالة النهائية لمهمة الإيقاف")
            self._stop_all.clear()
            self._emergency_runs.clear()
            self._emergency_accounted.clear()

    def close(self) -> None:
        """Cancel cooperatively, reject new starts, and drain lifecycle state."""
        current_ident = threading.get_ident()
        with self._lock:
            self._closed = True
            self._stop_all.set()
            for token in self._tokens.values():
                token.set()
            # A worker can close its manager.  It must not wait for the starter
            # that is still returning from submit(), or that starter deadlocks.
            if current_ident in self._running.values():
                return
            while any(owner != current_ident for owner in self._starting.values()):
                self._starting_condition.wait()

        self._executor.shutdown(wait=True, cancel_futures=True)
