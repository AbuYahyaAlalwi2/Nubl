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
        self._stop_all = threading.Event()
        self._tokens: dict[str, threading.Event] = {}
        self._futures: dict[str, Future] = {}

    @property
    def stopped(self) -> bool:
        return self._stop_all.is_set()

    def start_local(self, name: str, worker: Worker) -> str:
        return self._start(name, worker, None, None)

    def start_scoped(self, name: str, target: str, capability_id: str, action: str, worker: Worker) -> str:
        self.scope.require(capability_id, target, action)
        return self._start(name, worker, target, capability_id)

    def _start(self, name: str, worker: Worker, target: str | None, capability_id: str | None) -> str:
        with self._lock:
            if self._stop_all.is_set():
                raise RuntimeError("الإيقاف الطارئ مفعّل؛ أعد ضبطه يدوياً قبل بدء مهمة")
            if len(self._futures) >= self._max_workers:
                raise RuntimeError("تم بلوغ حد التزامن المحلي")
            run_id = str(uuid.uuid4())
            token = threading.Event()
            self._tokens[run_id] = token
            self.database.create_run(run_id, name, target, capability_id)

            def invoke() -> None:
                status, detail = "completed", ""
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
                    self.database.finish_run(run_id, status, detail)
                    with self._lock:
                        self._tokens.pop(run_id, None)
                        self._futures.pop(run_id, None)

            future = self._executor.submit(invoke)
            self._futures[run_id] = future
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
            self._stop_all.set()
            for token in self._tokens.values():
                token.set()
            return len(self._tokens)

    def reset_emergency_stop(self) -> None:
        with self._lock:
            if any(not future.done() for future in self._futures.values()):
                raise RuntimeError("لا يمكن إعادة الضبط بينما توجد مهام نشطة")
            self._stop_all.clear()

    def close(self) -> None:
        self.emergency_stop()
        self._executor.shutdown(wait=True, cancel_futures=True)
