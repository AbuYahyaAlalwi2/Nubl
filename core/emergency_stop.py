"""الإيقاف الطارئ المركزي في نُبل.

يجمع كل الموارد القابلة للإلغاء (مهام المحادثة، قراءة الصفحات، الفحص النشط،
OpClaw/Hugging Face لاحقاً) في وحدة واحدة. عند التفعيل: يوقف ما يعمل فعلاً،
ويمنع بدء عمليات جديدة حتى إعادة التفعيل، ويحفظ حالة المهام الجارية، ويعيد
تقريراً بما توقف وما تعذّر إيقافه.
"""

import threading

ACTIVE_RUN_STATUSES = frozenset({"planned", "awaiting_approval", "running"})


class EmergencyStopActive(RuntimeError):
    """يُرفع عند محاولة بدء عملية جديدة والإيقاف الطارئ مُفعَّل."""

    def __init__(self, operation="عملية"):
        self.operation = operation
        super().__init__(
            "الإيقاف الطارئ مُفعَّل؛ لا يمكن بدء {} حتى إعادة التفعيل.".format(
                operation
            )
        )


class EmergencyStop:
    def __init__(self, db=None):
        self.db = db
        self._event = threading.Event()
        self._lock = threading.RLock()
        self._cancelables = {}
        self._report = {"stopped": [], "failed": [], "runs_cancelled": 0, "active": False}

    @property
    def stop_event(self):
        return self._event

    def is_stopped(self):
        return self._event.is_set()

    def register(self, name, cancel):
        """يسجّل مورداً قابلاً للإلغاء باسمه؛ يستبدل أي تسجيل سابق بالاسم نفسه."""
        if not callable(cancel):
            raise TypeError("إجراء الإلغاء يجب أن يكون قابلاً للاستدعاء.")
        with self._lock:
            self._cancelables[name] = cancel

    def unregister(self, name):
        with self._lock:
            self._cancelables.pop(name, None)

    def assert_ready(self, operation="عملية"):
        if self._event.is_set():
            raise EmergencyStopActive(operation)

    def trigger(self):
        """يوقف كل الموارد المسجّلة، يحفظ حالة المهام، ويعيد تقريراً."""
        with self._lock:
            self._event.set()
            stopped = []
            failed = []
            for name, cancel in list(self._cancelables.items()):
                try:
                    cancel()
                    stopped.append(name)
                except Exception as error:  # noqa: BLE001 - نطوّق أي فشل مورد
                    failed.append({"name": name, "error": str(error)})
            runs_cancelled = self._persist_runs()
            self._report = {
                "stopped": stopped,
                "failed": failed,
                "runs_cancelled": runs_cancelled,
                "active": True,
            }
            self._audit(stopped, failed, runs_cancelled)
            return dict(self._report)

    def reset(self):
        """يعيد التفعيل ويسمح ببدء عمليات جديدة."""
        with self._lock:
            self._event.clear()
            self._report = {
                "stopped": [],
                "failed": [],
                "runs_cancelled": 0,
                "active": False,
            }

    def report(self):
        return dict(self._report)

    def _persist_runs(self):
        if self.db is None:
            return 0
        count = 0
        try:
            for run in self.db.runs(limit=500):
                if run.get("status") in ACTIVE_RUN_STATUSES:
                    self.db.update_run(run["id"], "cancelled", "إيقاف طارئ.")
                    count += 1
        except Exception:  # noqa: BLE001 - الحفظ لا يجب أن يعطّل الإيقاف
            return count
        return count

    def _audit(self, stopped, failed, runs_cancelled):
        if self.db is None:
            return
        try:
            import json

            self.db.record_audit(
                "emergency_stop",
                "system",
                "0",
                json.dumps(
                    {
                        "stopped": stopped,
                        "failed": failed,
                        "runs_cancelled": runs_cancelled,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            )
        except Exception:  # noqa: BLE001
            pass
