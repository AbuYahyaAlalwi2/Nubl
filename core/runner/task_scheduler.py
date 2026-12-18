"""Persistent, single-worker scheduler for approved local task plans.

The scheduler owns schedule lifecycle and retry policy. It does not decide which
plan steps are safe: the injected executor must restore the approved plan and
re-run the policy/scope gates before every attempt.
"""

import json
import threading
from datetime import datetime, timedelta, timezone


MAX_INTERVAL_SECONDS = 7 * 24 * 60 * 60
TERMINAL_SCHEDULE_STATES = frozenset({"cancelled"})


def _utc_now():
    return datetime.now(timezone.utc)


def _as_utc(value):
    if value is None:
        return _utc_now()
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not isinstance(value, datetime):
        raise ValueError("وقت الجدولة غير صالح.")
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _iso(value):
    return _as_utc(value).isoformat(timespec="seconds")


class TaskScheduler:
    """SQLite-backed recurring schedules with one bounded execution worker."""

    def __init__(
        self,
        db,
        executor,
        *,
        emergency_control=None,
        poll_interval=1.0,
        retry_base_seconds=30,
        retry_cap_seconds=3600,
        start=True,
    ):
        if not callable(executor):
            raise TypeError("منفذ الجدولة يجب أن يكون قابلاً للاستدعاء.")
        self.db = db
        self.executor = executor
        self.emergency_control = emergency_control
        self.poll_interval = max(0.1, float(poll_interval))
        self.retry_base_seconds = max(1, int(retry_base_seconds))
        self.retry_cap_seconds = max(self.retry_base_seconds, int(retry_cap_seconds))
        self._global_stop = (
            emergency_control.stop_event
            if emergency_control is not None
            else threading.Event()
        )
        self._shutdown = threading.Event()
        self._wake = threading.Event()
        self._execution_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._current_schedule_id = None
        self._current_cancel = None
        self._thread = None
        if self._control_stopped():
            self._global_stop.set()
        self._recover_interrupted()
        if start:
            self.start()

    def start(self):
        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._shutdown.clear()
            self._thread = threading.Thread(
                target=self._loop,
                name="NublTaskScheduler",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout=3):
        self._shutdown.set()
        self._wake.set()
        with self._state_lock:
            if self._current_cancel is not None:
                self._current_cancel.set()
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=max(0.0, float(timeout)))

    def status(self):
        return {
            "running": bool(self._thread is not None and self._thread.is_alive()),
            "emergency_stopped": self._control_stopped() or self._global_stop.is_set(),
            "worker_limit": 1,
            "network_enabled": False,
        }

    def list(self, program_id=None, limit=100):
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("حد قائمة الجداول غير صالح.")
        query = "SELECT * FROM task_schedules"
        values = []
        if program_id is not None:
            query += " WHERE program_id = ?"
            values.append(str(program_id))
        query += " ORDER BY id DESC LIMIT ?"
        values.append(limit)
        with self.db.connect() as connection:
            rows = connection.execute(query, tuple(values)).fetchall()
        return [dict(row) for row in rows]

    def get(self, schedule_id):
        with self.db.connect() as connection:
            row = connection.execute(
                "SELECT * FROM task_schedules WHERE id = ?", (schedule_id,)
            ).fetchone()
        return dict(row) if row else None

    def create(
        self,
        *,
        plan_id,
        plan_version,
        plan_fingerprint,
        program_id,
        interval_seconds,
        max_retries=3,
        start_at=None,
    ):
        if not isinstance(plan_id, str) or not plan_id.strip() or len(plan_id) > 128:
            raise ValueError("معرّف الخطة غير صالح.")
        if isinstance(plan_version, bool) or not isinstance(plan_version, int) or plan_version < 1:
            raise ValueError("إصدار الخطة غير صالح.")
        if not isinstance(plan_fingerprint, str) or len(plan_fingerprint) != 64:
            raise ValueError("بصمة الخطة غير صالحة.")
        if not str(program_id).strip() or len(str(program_id)) > 128:
            raise ValueError("معرّف البرنامج غير صالح.")
        if (
            isinstance(interval_seconds, bool)
            or not isinstance(interval_seconds, int)
            or not 1 <= interval_seconds <= MAX_INTERVAL_SECONDS
        ):
            raise ValueError("الفاصل الزمني يجب أن يكون بين ثانية وسبعة أيام.")
        if (
            isinstance(max_retries, bool)
            or not isinstance(max_retries, int)
            or not 0 <= max_retries <= 10
        ):
            raise ValueError("عدد إعادات المحاولة غير صالح.")
        now = _utc_now()
        next_run = _as_utc(start_at) if start_at is not None else now + timedelta(seconds=interval_seconds)
        with self.db.connect(write=True) as connection:
            if self._control_stopped(connection):
                raise RuntimeError("الإيقاف الطارئ مُفعّل؛ أعد التفعيل أولاً.")
            cursor = connection.execute(
                "INSERT INTO task_schedules(plan_id, plan_version, plan_fingerprint, "
                "program_id, interval_seconds, next_run_at, status, max_retries, "
                "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)",
                (
                    plan_id,
                    plan_version,
                    plan_fingerprint,
                    str(program_id),
                    interval_seconds,
                    _iso(next_run),
                    max_retries,
                    _iso(now),
                    _iso(now),
                ),
            )
            schedule_id = cursor.lastrowid
            self._event(connection, schedule_id, "created", {"plan_id": plan_id, "plan_version": plan_version})
            self._audit(connection, "task_schedule_created", schedule_id, {"plan_id": plan_id, "plan_version": plan_version, "interval_seconds": interval_seconds, "max_retries": max_retries})
        self._wake.set()
        return self.get(schedule_id)

    def pause(self, schedule_id, reason="paused_by_user"):
        return self._change_state(schedule_id, "paused", reason)

    def resume(self, schedule_id):
        if self._global_stop.is_set() or self._control_stopped():
            raise RuntimeError("الإيقاف الطارئ مُفعّل؛ أعد التفعيل أولاً.")
        schedule = self.get(schedule_id)
        if schedule is None:
            raise KeyError("schedule_not_found")
        if schedule["status"] == "cancelled":
            raise ValueError("لا يمكن استئناف جدول ملغى؛ أنشئ جدولاً جديداً.")
        now = _utc_now()
        with self.db.connect(write=True) as connection:
            row = connection.execute(
                "SELECT status FROM task_schedules WHERE id = ?", (schedule_id,)
            ).fetchone()
            if row is None:
                raise KeyError("schedule_not_found")
            if row["status"] == "running":
                raise ValueError("المهمة قيد التنفيذ بالفعل.")
            connection.execute(
                "UPDATE task_schedules SET status='active', next_run_at=?, "
                "last_error='', updated_at=? WHERE id=?",
                (_iso(now + timedelta(seconds=schedule["interval_seconds"])), _iso(now), schedule_id),
            )
            self._event(connection, schedule_id, "resumed", {})
            self._audit(connection, "task_schedule_resumed", schedule_id, {})
        self._wake.set()
        return self.get(schedule_id)

    def cancel(self, schedule_id):
        return self._change_state(schedule_id, "cancelled", "cancelled_by_user")

    def _change_state(self, schedule_id, new_state, reason):
        now = _iso(_utc_now())
        with self.db.connect(write=True) as connection:
            row = connection.execute(
                "SELECT status FROM task_schedules WHERE id = ?", (schedule_id,)
            ).fetchone()
            if row is None:
                raise KeyError("schedule_not_found")
            if row["status"] == "cancelled" and new_state != "cancelled":
                raise ValueError("لا يمكن تغيير جدول ملغى.")
            connection.execute(
                "UPDATE task_schedules SET status=?, updated_at=? WHERE id=?",
                (new_state, now, schedule_id),
            )
            self._event(connection, schedule_id, new_state, {"reason": reason})
            self._audit(connection, "task_schedule_" + new_state, schedule_id, {"reason": reason})
        with self._state_lock:
            if self._current_schedule_id == schedule_id and self._current_cancel is not None:
                self._current_cancel.set()
        self._wake.set()
        return self.get(schedule_id)

    def stop_all_for_emergency(self):
        now = _iso(_utc_now())
        if self.emergency_control is not None:
            self.emergency_control.trigger()
        else:
            self._global_stop.set()
        with self.db.connect(write=True) as connection:
            connection.execute(
                "UPDATE task_scheduler_control SET emergency_stopped=1, updated_at=? WHERE id=1",
                (now,),
            )
            rows = connection.execute(
                "SELECT id FROM task_schedules WHERE status IN ('active','running')"
            ).fetchall()
            connection.execute(
                "UPDATE task_schedules SET status='paused', updated_at=? "
                "WHERE status IN ('active','running')",
                (now,),
            )
            for row in rows:
                self._event(connection, row["id"], "paused", {"reason": "emergency_stop"})
            self._audit(connection, "task_scheduler_emergency_stop", 0, {"paused_schedules": len(rows)})
        with self._state_lock:
            if self._current_cancel is not None:
                self._current_cancel.set()
        self._wake.set()
        return self.status()

    def reset_emergency_stop(self):
        now = _iso(_utc_now())
        with self.db.connect(write=True) as connection:
            connection.execute(
                "UPDATE task_scheduler_control SET emergency_stopped=0, updated_at=? WHERE id=1",
                (now,),
            )
            self._audit(connection, "task_scheduler_emergency_reset", 0, {})
        if self.emergency_control is not None:
            self.emergency_control.reset()
        else:
            self._global_stop.clear()
        self._wake.set()
        return self.status()

    def run_due_once(self, now=None):
        """Run at most one due schedule; exposed for deterministic local tests."""
        if self._global_stop.is_set() or self._control_stopped():
            return None
        if not self._execution_lock.acquire(blocking=False):
            return None
        current_time = _as_utc(now)
        now_text = _iso(current_time)
        cancel_event = threading.Event()
        schedule = None
        try:
            with self.db.connect(write=True) as connection:
                if self._control_stopped(connection):
                    return None
                row = connection.execute(
                    "SELECT * FROM task_schedules WHERE status='active' "
                    "AND next_run_at <= ? ORDER BY next_run_at, id LIMIT 1",
                    (now_text,),
                ).fetchone()
                if row is None:
                    return None
                schedule = dict(row)
                cursor = connection.execute(
                    "UPDATE task_schedules SET status='running', updated_at=? "
                    "WHERE id=? AND status='active'",
                    (now_text, schedule["id"]),
                )
                if cursor.rowcount != 1:
                    return None
                self._event(connection, schedule["id"], "attempt_started", {"retry_count": schedule["retry_count"]})
                self._audit(connection, "task_schedule_attempt_started", schedule["id"], {"retry_count": schedule["retry_count"]})
            schedule["status"] = "running"
            with self._state_lock:
                self._current_schedule_id = schedule["id"]
                self._current_cancel = cancel_event
            if self._global_stop.is_set() or cancel_event.is_set():
                result = {"status": "cancelled", "error": "stopped_before_execution"}
            else:
                result = self.executor(schedule, cancel_event)
                if not isinstance(result, dict):
                    result = {"status": "completed", "result": result}
            self._finish(schedule, result, current_time)
            return {"schedule_id": schedule["id"], **result}
        except Exception as error:  # scheduler loop must survive one failed task
            if schedule is not None:
                failure = {"status": "failed", "error": str(error)}
                self._finish(schedule, failure, current_time)
                return {"schedule_id": schedule["id"], **failure}
            raise
        finally:
            with self._state_lock:
                self._current_schedule_id = None
                self._current_cancel = None
            self._execution_lock.release()

    def _finish(self, schedule, result, now):
        status = str(result.get("status", "failed"))
        error = str(result.get("error", "") or "")[:2000]
        run_id = result.get("run_id")
        next_retry = int(schedule.get("retry_count", 0))
        state = "active"
        next_run = _as_utc(now) + timedelta(seconds=schedule["interval_seconds"])
        if status == "completed":
            next_retry = 0
        elif status == "failed":
            if next_retry < int(schedule["max_retries"]):
                next_retry += 1
                delay = min(self.retry_base_seconds * (2 ** (next_retry - 1)), self.retry_cap_seconds)
                next_run = _as_utc(now) + timedelta(seconds=delay)
            else:
                state = "paused"
        elif status in {"awaiting_approval", "cancelled", "stopped"}:
            state = "paused"
        else:
            state = "paused"
            error = error or "unknown_execution_status"
        if self._global_stop.is_set():
            state = "paused"
        now_text = _iso(_utc_now())
        safe_error = self.db._redact_audit_details(error) if hasattr(self.db, "_redact_audit_details") else error
        details = {"execution_status": status, "retry_count": next_retry, "error": safe_error}
        with self.db.connect(write=True) as connection:
            current = connection.execute(
                "SELECT status FROM task_schedules WHERE id=?", (schedule["id"],)
            ).fetchone()
            if current is None:
                return
            # A user pause/cancel/emergency action made during execution wins.
            if current["status"] == "running":
                connection.execute(
                    "UPDATE task_schedules SET status=?, retry_count=?, next_run_at=?, "
                    "last_run_id=?, last_status=?, last_error=?, updated_at=? WHERE id=?",
                    (
                        state,
                        next_retry,
                        _iso(next_run),
                        run_id,
                        status,
                        safe_error,
                        now_text,
                        schedule["id"],
                    ),
                )
            self._event(connection, schedule["id"], "attempt_finished", details)
            self._audit(connection, "task_schedule_attempt_finished", schedule["id"], details)
        self._wake.set()

    def _loop(self):
        while not self._shutdown.is_set():
            if not self._global_stop.is_set() and not self._control_stopped():
                self.run_due_once()
            self._wake.wait(self.poll_interval)
            self._wake.clear()

    def _recover_interrupted(self):
        now = _iso(_utc_now())
        with self.db.connect(write=True) as connection:
            rows = connection.execute(
                "SELECT id FROM task_schedules WHERE status='running'"
            ).fetchall()
            for row in rows:
                if self._control_stopped(connection):
                    next_state = "paused"
                else:
                    next_state = "active"
                connection.execute(
                    "UPDATE task_schedules SET status=?, next_run_at=?, updated_at=? WHERE id=?",
                    (next_state, now, now, row["id"]),
                )
                self._event(connection, row["id"], "recovered_after_restart", {"status": next_state})
                self._audit(connection, "task_schedule_recovered", row["id"], {"status": next_state})

    def _control_stopped(self, connection=None):
        if connection is not None:
            row = connection.execute(
                "SELECT emergency_stopped FROM task_scheduler_control WHERE id=1"
            ).fetchone()
            return bool(row and row["emergency_stopped"])
        with self.db.connect() as owned_connection:
            row = owned_connection.execute(
                "SELECT emergency_stopped FROM task_scheduler_control WHERE id=1"
            ).fetchone()
        return bool(row and row["emergency_stopped"])

    def _event(self, connection, schedule_id, event, details):
        connection.execute(
            "INSERT INTO task_schedule_events(schedule_id, event, details_json, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                schedule_id,
                event,
                json.dumps(details, ensure_ascii=False, sort_keys=True),
                _iso(_utc_now()),
            ),
        )

    def _audit(self, connection, action, schedule_id, details):
        if hasattr(self.db, "_log"):
            self.db._log(
                connection,
                action,
                "task_schedule",
                int(schedule_id),
                json.dumps(details, ensure_ascii=False, sort_keys=True),
            )
