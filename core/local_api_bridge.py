import json
import mimetypes
import secrets
import sqlite3
import threading
import time
import unicodedata
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from core.local_auth import LocalAuthStore

MAX_BODY_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REQUESTS_PER_MINUTE = 120
MAX_PENDING_APPROVALS = 25
APPROVAL_TTL_SECONDS = 300
OPEN_ASM_CONSOLE_ORIGIN = "http://127.0.0.1:3000"
_MUTATING_PHRASES = (
    "صف المكرر",
    "صفي المكرر",
    "احجر النتائج المستوردة المكررة",
    "رق النتيجة المحجورة",
    "رقي النتيجة المحجورة",
)
LOCAL_TASK_TOOLS = frozenset(
    {
        "analyze_saved_policy",
        "analyze_policy_contradictions",
        "draft_finding_chains",
        "draft_local_report",
    }
)


def _integration_asset_identifier(record):
    if isinstance(record, str):
        return record.strip()
    if isinstance(record, dict):
        for key in ("asset_identifier", "identifier", "asset", "url", "target"):
            value = record.get(key)
            if value:
                return str(value).strip()
    return ""


def _target_candidate_id(integration_id, external_program_id, identifier):
    return json.dumps(
        [integration_id, external_program_id, identifier],
        ensure_ascii=False,
        separators=(",", ":"),
    )


def _scope_asset_conflicts(content, identifier):
    from core.integrations.scope import scope_targets_overlap

    for category in (
        "out_of_scope_assets",
        "scope_exclusions",
        "unsupported_assets",
        "unknown_scope_assets",
        "unclassified_assets",
    ):
        records = content.get(category) or []
        if not isinstance(records, list):
            continue
        if any(
            record_identifier
            and scope_targets_overlap(record_identifier, identifier)
            for record_identifier in (
                _integration_asset_identifier(record) for record in records
            )
        ):
            return True
    return False


class _CombinedStopEvent:
    """Read-only event view that stops work for timeout, cancellation, or emergency."""

    def __init__(self, *events):
        self.events = tuple(event for event in events if event is not None)

    def is_set(self):
        return any(event.is_set() for event in self.events)

    def wait(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + max(0, timeout)
        while not self.is_set():
            if deadline is not None and time.monotonic() >= deadline:
                return False
            time.sleep(0.05 if deadline is None else min(0.05, max(0, deadline - time.monotonic())))
        return True


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 8
    allow_reuse_address = False


class LocalApiBridge:
    """Authenticated loopback-only API for local Nubl data and analysis."""

    def __init__(
        self,
        db: Any,
        open_asm_ui_root=None,
        nubl_ui_root=None,
        port: int = 0,
        emergency_control=None,
        task_executor=None,
    ):
        self.db = db
        self.auth = LocalAuthStore(db)
        self.open_asm_ui_root = (
            Path(open_asm_ui_root).resolve()
            if open_asm_ui_root is not None
            else None
        )
        self.nubl_ui_root = (
            Path(nubl_ui_root).resolve() if nubl_ui_root is not None else None
        )
        self._token = secrets.token_urlsafe(32)
        self._lock = threading.RLock()
        self._requests: deque[float] = deque()
        self._approvals: dict[str, dict[str, Any]] = {}
        self._integration_services: dict[str, Any] = {}
        if emergency_control is None:
            from core.emergency_stop import EmergencyStop

            emergency_control = EmergencyStop(db)
        self.emergency_control = emergency_control
        self._server = _BoundedThreadingHTTPServer(
            ("127.0.0.1", port),
            self._make_handler(),
        )
        self._server.bridge = self
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="NublLocalApi",
            daemon=True,
        )
        self._thread.start()
        self.url = f"http://127.0.0.1:{self._server.server_port}/"
        from core.runner.task_scheduler import TaskScheduler

        self.task_scheduler = TaskScheduler(
            db,
            task_executor or self._execute_scheduled_plan,
            emergency_control=self.emergency_control,
        )

    def register_integration_services(self, services: dict[str, Any]) -> None:
        with self._lock:
            self._integration_services = dict(services)

    @property
    def port(self) -> int:
        return int(self._server.server_port)

    @property
    def browser_token(self) -> str:
        return self._token

    @property
    def allowed_origins(self) -> frozenset[str]:
        return frozenset({self.url.rstrip("/"), OPEN_ASM_CONSOLE_ORIGIN})

    def stop(self) -> None:
        scheduler = getattr(self, "task_scheduler", None)
        if scheduler is not None:
            scheduler.stop()
        if self._thread.is_alive():
            self._server.shutdown()
            self._server.server_close()
            self._thread.join(timeout=3)

    def _local_task_tools(self):
        from tool_registry import ToolRegistry

        registry = ToolRegistry()
        labels = {
            "analyze_saved_policy": "مراجعة السياسة المحفوظة محلياً",
            "analyze_policy_contradictions": "تحليل تناقضات السياسة محلياً",
            "draft_finding_chains": "صياغة سلاسل النتائج محلياً",
            "draft_local_report": "إنشاء مسودة تقرير محلية",
        }
        return [
            {
                "tool": name,
                "label": labels[name],
                "description": registry.get(name).description,
                "permission_level": "passive",
                "network_enabled": False,
            }
            for name in sorted(LOCAL_TASK_TOOLS)
        ]

    def _local_plan_arguments(self, plan, registry):
        arguments_by_step = {}
        try:
            program_id = int(plan.program_id)
        except (TypeError, ValueError) as error:
            raise PermissionError("معرّف البرنامج في الخطة غير صالح.") from error
        if program_id < 1:
            raise PermissionError("معرّف البرنامج في الخطة غير صالح.")
        for step in plan.steps:
            definition = registry.get(step.tool)
            if (
                step.tool not in LOCAL_TASK_TOOLS
                or definition is None
                or definition.permission_level != "passive"
            ):
                raise PermissionError("لا يمكن تشغيل هذه الخطة آلياً عبر المسار المحلي.")
            if (
                step.impact.value != "read_only"
                or step.sends_data_externally
                or step.expected_requests != 0
            ):
                raise PermissionError("الجدولة متاحة لمراجعات SQLite المحلية فقط.")
            required = definition.input_schema.get("required", [])
            if any(key != "program_id" for key in required):
                raise PermissionError("تحتاج الأداة مدخلات لا يدعمها المسار المحلي المجدول.")
            arguments = {"program_id": program_id} if "program_id" in required else {}
            registry.validate_input(step.tool, arguments)
            arguments_by_step[step.id] = arguments
        return arguments_by_step

    def _assert_plan_scope_current(self, plan):
        try:
            program_id = int(plan.program_id)
        except (TypeError, ValueError) as error:
            raise PermissionError("معرّف البرنامج غير صالح.") from error
        current = {
            str(item["value"])
            for item in self.db.assets()
            if item["program_id"] == program_id and item["status"] == "in_scope"
        }
        planned = {str(item) for item in plan.scope_assets}
        if current != planned:
            raise PermissionError("تغيّر النطاق منذ اعتماد الخطة؛ أعد مراجعتها واعتمادها.")

    def _create_local_task_plan(self, payload):
        from core.runner.coordinator import TaskCoordinator
        from core.runner.plan_approval import (
            ImpactKind,
            PlanStep,
            RiskLevel,
            TaskPlan,
        )
        from tool_registry import ToolRegistry

        allowed = {"program_id", "tool", "description"}
        if set(payload) - allowed:
            raise ValueError("يحتوي طلب الخطة حقولاً غير مسموحة.")
        program_id = payload.get("program_id")
        if isinstance(program_id, bool) or not isinstance(program_id, int) or program_id < 1:
            raise ValueError("معرّف البرنامج مطلوب.")
        tool = payload.get("tool")
        if not isinstance(tool, str) or tool not in LOCAL_TASK_TOOLS:
            raise PermissionError("الأداة المطلوبة ليست ضمن مراجعات SQLite المحلية المسموحة.")
        description = payload.get("description", "")
        if not isinstance(description, str) or len(description) > 300:
            raise ValueError("وصف الخطة غير صالح.")
        programs = [item for item in self.db.programs() if item["id"] == program_id]
        if not programs:
            raise KeyError("program_not_found")
        registry = ToolRegistry()
        registry.bind_database(self.db)
        if registry.get(tool) is None or registry.get(tool).permission_level != "passive":
            raise PermissionError("الأداة ليست سلبية.")
        scope_assets = tuple(
            sorted(
                {
                    str(item["value"])
                    for item in self.db.assets()
                    if item["program_id"] == program_id and item["status"] == "in_scope"
                }
            )
        )
        labels = {item["tool"]: item["label"] for item in self._local_task_tools()}
        plan = TaskPlan(
            program_id=str(program_id),
            scope_reference="local SQLite program {}".format(program_id),
            description=description.strip() or labels[tool],
            steps=(
                PlanStep(
                    id="local-review-1",
                    title=labels[tool],
                    tool=tool,
                    technique_class="local_review",
                    risk=RiskLevel.LOW,
                    impact=ImpactKind.READ_ONLY,
                    expected_requests=0,
                    sends_data_externally=False,
                ),
            ),
            scope_assets=scope_assets,
        )
        view = TaskCoordinator(self.db).submit(plan)
        self.db.record_audit(
            "local_task_plan_submitted",
            "task_plan",
            view["plan_id"],
            json.dumps(
                {"program_id": program_id, "tool": tool, "fingerprint": view["fingerprint"]},
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
        view["network_enabled"] = False
        return view

    def _execute_scheduled_plan(self, schedule, cancel_event):
        try:
            return self._execute_task_plan(
                schedule["plan_id"],
                schedule=schedule,
                cancel_event=cancel_event,
            )
        except (KeyError, PermissionError, ValueError, RuntimeError) as error:
            return {"status": "awaiting_approval", "error": str(error)}

    def _execute_task_plan(self, plan_id, *, schedule=None, cancel_event=None):
        from core.policy_engine import PolicyEngine
        from core.runner.coordinator import TaskCoordinator
        from core.runner.plan_approval import ApprovalRefused
        from orchestrator import Orchestrator
        from tool_registry import ToolRegistry

        if self.emergency_control.is_stopped():
            raise RuntimeError("الإيقاف الطارئ مُفعّل.")
        coordinator = TaskCoordinator(self.db)
        version = schedule["plan_version"] if schedule is not None else None
        restored = coordinator.gate.restore(plan_id, version=version)
        if restored is None:
            raise KeyError("plan_not_found")
        plan = restored["plan"]
        latest = self.db.task_plan(plan_id)
        if latest is None or latest["version"] != plan.version:
            raise PermissionError("تغير إصدار الخطة؛ أنشئ جدولاً جديداً بعد اعتماد الإصدار الجديد.")
        if schedule is not None and (
            schedule["plan_fingerprint"] != plan.fingerprint()
            or str(schedule["program_id"]) != str(plan.program_id)
        ):
            raise PermissionError("تغيرت بصمة الخطة أو البرنامج المرتبط بالجدول.")
        if not coordinator.gate.is_approved(plan):
            raise PermissionError("يلزم اعتماد الخطة قبل التشغيل أو الجدولة.")
        self._assert_plan_scope_current(plan)
        registry = ToolRegistry()
        registry.bind_database(self.db)
        step_arguments = self._local_plan_arguments(plan, registry)
        policy = PolicyEngine(self.db)
        limits = policy.current()["limits"]
        if schedule is not None and schedule["max_retries"] > limits["max_retries"]:
            raise PermissionError("انخفض حد إعادة المحاولة في السياسة؛ راجع الجدول قبل تشغيله.")
        if any(policy.evaluate_step(step)["forbidden"] for step in plan.steps):
            raise PermissionError("حظرت السياسة الحالية أداة في الخطة؛ أعد مراجعتها.")
        if plan.expected_requests_total() > limits["max_requests_per_task"]:
            raise PermissionError("تجاوزت الخطة حد الطلبات في السياسة الحالية.")
        coordinator = TaskCoordinator(self.db, policy=policy)
        timeout_event = threading.Event()
        cancel_event = cancel_event or threading.Event()
        combined_stop = _CombinedStopEvent(
            self.emergency_control.stop_event,
            cancel_event,
            timeout_event,
        )
        orchestrator = Orchestrator(self.db, registry, stop_event=combined_stop)
        coordinator.orchestrator = orchestrator
        coordinator.registry = registry
        run_payload = {
            "plan_id": plan.plan_id,
            "plan_version": plan.version,
            "fingerprint": plan.fingerprint(),
            "description": plan.description,
            "steps": [step.as_dict() for step in plan.steps],
            "schedule_id": schedule["id"] if schedule is not None else None,
            "network_enabled": False,
        }
        run_id = self.db.create_run(None, "approved_local_task", run_payload)
        self.db.update_run(run_id, "running")
        timer = threading.Timer(limits["max_seconds_per_task"], timeout_event.set)
        timer.daemon = True
        timer.start()
        try:
            result = coordinator.execute(
                run_id,
                plan,
                step_arguments=step_arguments,
            )
            if timeout_event.is_set():
                result = {"status": "failed", "error": "انتهت مهلة المهمة المحددة في السياسة."}
            status = result.get("status", "failed")
            if status == "completed":
                self.db.update_run(run_id, "completed")
            elif status == "awaiting_approval":
                self.db.update_run(run_id, "awaiting_approval", result.get("reason", ""))
            elif status == "cancelled" or combined_stop.is_set():
                status = "cancelled"
                self.db.update_run(run_id, "cancelled", result.get("error", "إيقاف المهمة."))
            else:
                status = "failed"
                self.db.update_run(run_id, "failed", result.get("error", "تعذر تنفيذ الخطة."))
            self.db.record_audit(
                "local_task_execution_finished",
                "task_plan",
                plan.plan_id,
                json.dumps(
                    {"run_id": run_id, "plan_version": plan.version, "status": status},
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            )
            return {**result, "status": status, "run_id": run_id, "network_enabled": False}
        except ApprovalRefused as error:
            self.db.update_run(run_id, "awaiting_approval", str(error))
            return {"status": "awaiting_approval", "error": str(error), "run_id": run_id, "network_enabled": False}
        except Exception as error:
            status = "cancelled" if combined_stop.is_set() else "failed"
            self.db.update_run(run_id, status, str(error))
            self.db.record_audit(
                "local_task_execution_finished",
                "task_plan",
                plan.plan_id,
                json.dumps({"run_id": run_id, "status": status, "error": str(error)}, ensure_ascii=False, sort_keys=True),
            )
            return {"status": status, "error": str(error), "run_id": run_id, "network_enabled": False}
        finally:
            timer.cancel()

    def _make_handler(self):
        bridge = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "NublLocal/1"
            sys_version = ""

            def do_GET(self):
                if not self._valid_host():
                    self._send_json(400, {"error": "invalid_host"})
                    return
                path = unquote(urlsplit(self.path).path)
                if not path.startswith("/api/"):
                    if bridge.open_asm_ui_root is not None:
                        self._serve_open_asm_static(path.lstrip("/"))
                    else:
                        self._send_json(404, {"error": "not_found"})
                    return
                origin = self.headers.get("Origin")
                if origin is not None and origin not in bridge.allowed_origins:
                    self._send_json(403, {"error": "invalid_origin"})
                    return
                if path == "/api/i18n/languages" or path.startswith("/api/i18n/"):
                    if not self._consume_rate_limit():
                        self._send_json(429, {"error": "rate_limited"})
                        return
                    try:
                        self._handle_api_get(path, parse_qs(urlsplit(self.path).query))
                    except (KeyError, TypeError, ValueError) as error:
                        self._send_json(400, {"error": str(error)})
                    except (OSError, RuntimeError, sqlite3.Error) as error:
                        self._send_json(500, {"error": str(error)})
                    return
                if not self._authorized():
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if not self._consume_rate_limit():
                    self._send_json(429, {"error": "rate_limited"})
                    return
                try:
                    self._handle_api_get(path, parse_qs(urlsplit(self.path).query))
                except (KeyError, TypeError, ValueError) as error:
                    self._send_json(400, {"error": str(error)})
                except (OSError, RuntimeError, sqlite3.Error) as error:
                    self._send_json(500, {"error": str(error)})

            def do_POST(self):
                if not self._valid_host():
                    self._drain_small_body()
                    self._send_json(400, {"error": "invalid_host"})
                    return
                origin = self.headers.get("Origin")
                if origin not in bridge.allowed_origins:
                    self._drain_small_body()
                    self._send_json(403, {"error": "invalid_origin"})
                    return
                if not self._authorized():
                    self._drain_small_body()
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if not self._consume_rate_limit():
                    self._drain_small_body()
                    self._send_json(429, {"error": "rate_limited"})
                    return
                try:
                    payload = self._read_json()
                    self._handle_api_post(urlsplit(self.path).path, payload)
                except (KeyError, TypeError, ValueError) as error:
                    self._send_json(400, {"error": str(error)})
                except PermissionError as error:
                    self._send_json(403, {"error": str(error)})
                except (OSError, RuntimeError, sqlite3.Error) as error:
                    self._send_json(500, {"error": str(error)})

            def do_OPTIONS(self):
                origin = self.headers.get("Origin")
                requested_method = self.headers.get(
                    "Access-Control-Request-Method", ""
                ).upper()
                requested_headers = {
                    item.strip().lower()
                    for item in self.headers.get(
                        "Access-Control-Request-Headers", ""
                    ).split(",")
                    if item.strip()
                }
                if not self._valid_host():
                    self._send_json(400, {"error": "invalid_host"})
                    return
                if (
                    not urlsplit(self.path).path.startswith("/api/")
                    or origin not in bridge.allowed_origins
                    or requested_method not in {"GET", "POST"}
                    or not requested_headers.issubset(
                        {"authorization", "content-type"}
                    )
                ):
                    self._send_json(403, {"error": "invalid_preflight"})
                    return
                if not self._consume_rate_limit():
                    self._send_json(429, {"error": "rate_limited"})
                    return
                self._send_bytes(
                    204,
                    b"",
                    "text/plain; charset=utf-8",
                    extra_headers={
                        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                        "Access-Control-Allow-Headers": "Authorization, Content-Type",
                        "Access-Control-Max-Age": "300",
                    },
                )

            def do_PUT(self):
                self._send_json(405, {"error": "method_not_allowed"})

            def do_DELETE(self):
                self._send_json(405, {"error": "method_not_allowed"})

            def log_message(self, _format, *_args):
                return

            def _valid_host(self) -> bool:
                expected_host = f"127.0.0.1:{bridge.port}"
                return (
                    self.client_address[0] == "127.0.0.1"
                    and self.headers.get("Host", "").lower() == expected_host
                )

            def _authorized(self) -> bool:
                supplied = self.headers.get("Authorization", "")
                expected = "Bearer " + bridge._token
                return secrets.compare_digest(supplied, expected)

            def _consume_rate_limit(self) -> bool:
                now = time.monotonic()
                with bridge._lock:
                    while bridge._requests and bridge._requests[0] <= now - 60:
                        bridge._requests.popleft()
                    if len(bridge._requests) >= MAX_REQUESTS_PER_MINUTE:
                        return False
                    bridge._requests.append(now)
                    return True

            def _drain_small_body(self) -> None:
                raw_length = self.headers.get("Content-Length")
                if raw_length is None:
                    return
                try:
                    length = int(raw_length)
                except ValueError:
                    return
                if 0 < length <= MAX_BODY_BYTES:
                    try:
                        self.rfile.read(length)
                    except OSError:
                        pass

            def _read_json(self) -> dict[str, Any]:
                if self.headers.get_content_type() != "application/json":
                    raise ValueError("يجب إرسال application/json.")
                raw_length = self.headers.get("Content-Length")
                if raw_length is None:
                    raise ValueError("Content-Length مطلوب.")
                try:
                    length = int(raw_length)
                except ValueError as error:
                    raise ValueError("Content-Length غير صالح.") from error
                if not 0 <= length <= MAX_BODY_BYTES:
                    raise ValueError("حجم الطلب يتجاوز الحد المسموح.")
                try:
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as error:
                    raise ValueError("محتوى JSON غير صالح.") from error
                if not isinstance(payload, dict):
                    raise TypeError("يجب أن يكون جسم الطلب كائناً JSON.")
                return payload

            def _serve_index(self, frame_ancestors: str | None = None):
                index_path = bridge.ui_root / "index.html"
                try:
                    content = index_path.read_text(encoding="utf-8")
                except OSError:
                    self._send_json(500, {"error": "ui_unavailable"})
                    return
                token_meta = f'<meta name="nubl-api-token" content="{bridge._token}">'
                if "</head>" in content.lower():
                    split_at = content.lower().index("</head>")
                    content = content[:split_at] + token_meta + content[split_at:]
                else:
                    content = token_meta + content
                self._send_bytes(
                    200,
                    content.encode("utf-8"),
                    "text/html; charset=utf-8",
                    extra_headers={"Cache-Control": "no-store"},
                    frame_ancestors=frame_ancestors,
                )

            def _serve_static(self, relative_path: str):
                if not relative_path or "\\" in relative_path:
                    self._send_json(404, {"error": "not_found"})
                    return
                parts = Path(relative_path).parts
                if any(part in {"", ".", ".."} for part in parts):
                    self._send_json(404, {"error": "not_found"})
                    return
                target = (bridge.ui_root / Path(*parts)).resolve()
                if not target.is_relative_to(bridge.ui_root) or not target.is_file():
                    self._send_json(404, {"error": "not_found"})
                    return
                try:
                    payload = target.read_bytes()
                except OSError:
                    self._send_json(404, {"error": "not_found"})
                    return
                content_type = (
                    mimetypes.guess_type(target.name)[0] or "application/octet-stream"
                )
                if content_type.startswith("text/") or content_type in {
                    "application/javascript",
                    "application/json",
                }:
                    content_type += "; charset=utf-8"
                self._send_bytes(
                    200,
                    payload,
                    content_type,
                    extra_headers={"Cache-Control": "no-store"},
                )

            def _serve_open_asm_static(self, relative_path: str):
                root = bridge.open_asm_ui_root
                if relative_path == "nubl" or relative_path.startswith("nubl/"):
                    root = bridge.nubl_ui_root
                    relative_path = relative_path.removeprefix("nubl").lstrip("/")
                if root is None or "\\" in relative_path:
                    self._send_json(404, {"error": "not_found"})
                    return
                if relative_path:
                    parts = Path(relative_path).parts
                    if any(part in {"", ".", ".."} for part in parts):
                        self._send_json(404, {"error": "not_found"})
                        return
                    target = (root / Path(*parts)).resolve()
                    if not target.is_relative_to(root):
                        self._send_json(404, {"error": "not_found"})
                        return
                else:
                    target = (root / "index.html").resolve()
                    if not target.is_relative_to(root):
                        self._send_json(404, {"error": "not_found"})
                        return
                if not target.is_file():
                    if Path(relative_path).suffix:
                        self._send_json(404, {"error": "not_found"})
                        return
                    target = (root / "index.html").resolve()
                    if not target.is_relative_to(root):
                        self._send_json(404, {"error": "not_found"})
                        return
                try:
                    payload = target.read_bytes()
                except OSError:
                    self._send_json(404, {"error": "not_found"})
                    return
                if target == (root / "index.html").resolve():
                    content = payload.decode("utf-8")
                    token_meta = (
                        f'<meta name="nubl-api-token" content="{bridge._token}">'
                    )
                    desktop_config = (
                        "<script>if(!window.__NUBL_LOCAL_API__){"
                        "Object.defineProperty(window,'__NUBL_LOCAL_API__',"
                        "{value:Object.freeze({url:location.origin,token:"
                        + json.dumps(bridge._token)
                        + "}),configurable:false});}</script>"
                    )
                    integration_script = """
<script>
(() => {
  const badgeId = 'nubl-local-bridge-status';
  const render = (text, connected) => {
    let badge = document.getElementById(badgeId);
    if (!badge) {
      badge = document.createElement('div');
      badge.id = badgeId;
      badge.setAttribute('role', 'status');
      badge.setAttribute('aria-live', 'polite');
      badge.style.cssText = 'position:fixed;right:14px;bottom:14px;z-index:2147483647;padding:8px 12px;border:1px solid #475569;border-radius:999px;background:#0f172a;color:#e2e8f0;font:12px/1.3 sans-serif;box-shadow:0 4px 16px #0008;pointer-events:none';
      document.body.appendChild(badge);
    }
    badge.textContent = text;
    badge.style.borderColor = connected ? '#22c55e' : '#f87171';
  };
  const checkBridge = async () => {
    const token = document.querySelector('meta[name="nubl-api-token"]')?.content;
    if (!token) {
      render('Nubl local bridge: unavailable', false);
      return;
    }
    try {
      const response = await fetch('/api/status', {
        headers: { Authorization: `Bearer ${token}` },
        credentials: 'omit',
      });
      if (!response.ok) throw new Error('bridge request failed');
      const status = await response.json();
      if (status.ok !== true) throw new Error('bridge status invalid');
      render(
        `Nubl local bridge: connected · network ${status.network_enabled ? 'enabled' : 'disabled'}`,
        true,
      );
    } catch {
      render('Nubl local bridge: unavailable', false);
    }
  };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => void checkBridge(), { once: true });
  } else {
    void checkBridge();
  }
})();
</script>
"""
                    nubl_panel_script = """
<script>
(() => {
  const names = {
    hackerone: ['HackerOne', 'H1', 'برامج واسعة مع سياسات مفصلة'],
    bugcrowd: ['Bugcrowd', 'BC', 'برامج عالمية ونطاقات منظمة'],
    yeswehack: ['YesWeHack', 'YW', 'برامج أوروبية وعالمية'],
    intigriti: ['Intigriti', 'IN', 'برامج تتطلب قراءة دقيقة للسياسة'],
  };
  const state = { mounted: false, assets: {} };
  const token = () => document.querySelector('meta[name="nubl-api-token"]')?.content || '';
  const api = async (path, options = {}) => {
    const headers = { Authorization: `Bearer ${token()}`, ...(options.headers || {}) };
    if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
    const response = await fetch(path, { ...options, headers, credentials: 'omit' });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.message || body.error || `فشل الطلب (${response.status})`);
    return body;
  };
  const escape = (value) => String(value ?? '').replace(/[&<>'"]/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[c]));
  const notify = (message, error = false) => {
    let node = document.getElementById('nubl-openasm-notice');
    if (!node) { node = document.createElement('div'); node.id = 'nubl-openasm-notice'; document.body.appendChild(node); }
    node.textContent = message; node.dataset.error = error ? 'true' : 'false';
    clearTimeout(node._timer); node._timer = setTimeout(() => node.remove(), 6000);
  };
  const styles = () => {
    if (document.getElementById('nubl-openasm-card-style')) return;
    const style = document.createElement('style'); style.id = 'nubl-openasm-card-style';
    style.textContent = `
      #nubl-openasm-integrations { margin-top: 1.5rem; }
      #nubl-openasm-integrations .nubl-card-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(280px,1fr)); gap:1rem; }
      #nubl-openasm-integrations .nubl-card { background:var(--card, #fff); color:var(--card-foreground, inherit); border:1px solid var(--border,#e5e7eb); border-radius:var(--radius,.75rem); box-shadow:0 1px 2px #0000000d; padding:1rem; }
      #nubl-openasm-integrations .nubl-card-head { display:flex; align-items:flex-start; gap:.75rem; }
      #nubl-openasm-integrations .nubl-logo { display:grid; place-items:center; width:2.5rem; height:2.5rem; border-radius:.65rem; background:var(--muted,#f1f5f9); font-weight:700; }
      #nubl-openasm-integrations .nubl-card h3 { margin:0; font-size:1rem; }
      #nubl-openasm-integrations .nubl-card p { margin:.25rem 0 0; color:var(--muted-foreground,#64748b); font-size:.78rem; }
      #nubl-openasm-integrations .nubl-status { margin-left:auto; font-size:.72rem; white-space:nowrap; }
      #nubl-openasm-integrations .nubl-status[data-state=connected] { color:#16a34a; } #nubl-openasm-integrations .nubl-status[data-state=error] { color:#dc2626; }
      #nubl-openasm-integrations .nubl-metrics { display:grid; grid-template-columns:repeat(3,1fr); gap:.5rem; margin:1rem 0; }
      #nubl-openasm-integrations .nubl-metric { border:1px solid var(--border,#e5e7eb); border-radius:.5rem; padding:.5rem; text-align:center; font-size:.72rem; }
      #nubl-openasm-integrations .nubl-metric strong { display:block; font-size:1rem; }
      #nubl-openasm-integrations .nubl-actions { display:flex; flex-wrap:wrap; gap:.45rem; }
      #nubl-openasm-integrations button { border:1px solid var(--border,#e5e7eb); background:var(--background,#fff); color:inherit; border-radius:.45rem; padding:.42rem .65rem; cursor:pointer; font:inherit; font-size:.75rem; }
      #nubl-openasm-integrations button[data-primary=true] { background:var(--primary,#2563eb); color:var(--primary-foreground,#fff); border-color:var(--primary,#2563eb); }
      #nubl-openasm-integrations .nubl-details { margin-top:.75rem; border-top:1px solid var(--border,#e5e7eb); padding-top:.75rem; font-size:.78rem; }
      #nubl-openasm-notice { position:fixed; inset:auto 1rem 1rem auto; z-index:2147483647; max-width:26rem; padding:.7rem .9rem; border:1px solid var(--border,#e5e7eb); border-radius:.6rem; background:var(--card,#fff); color:var(--card-foreground,inherit); box-shadow:0 8px 30px #0002; }
      #nubl-openasm-notice[data-error=true] { border-color:#ef4444; }
    `; document.head.appendChild(style);
  };
  const mount = async () => {
    if (location.pathname !== '/integrations' && !location.pathname.startsWith('/integrations/')) return;
    if (state.mounted) return;
    const host = document.querySelector('main, [role="main"], [data-slot="sidebar-inset"]');
    if (!host) return;
    state.mounted = true; styles();
    const section = document.createElement('section'); section.id = 'nubl-openasm-integrations';
    section.setAttribute('aria-label', 'برامج المكافآت في OpenASM');
    section.innerHTML = '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:1rem"><div><h2 style="margin:0;font-size:1.25rem">برامج المكافآت</h2><p style="margin:.3rem 0;color:var(--muted-foreground,#64748b);font-size:.82rem">بطاقات نُبل داخل تكاملات OpenASM — مرتبطة بالحالة والنطاق والأهداف.</p></div><button data-refresh="true">تحديث</button></div><div class="nubl-card-grid" data-cards><div class="nubl-card">جارٍ تحميل حالة التكاملات…</div></div>';
    host.appendChild(section);
    section.querySelector('[data-refresh]').addEventListener('click', () => load());
    await load();
  };
  const renderAssets = (card, id, assets) => {
    const details = card.querySelector('[data-details]'); details.hidden = false;
    details.innerHTML = '<strong>الأصول داخل النطاق</strong>' + (assets.length ? '<ul style="margin:.45rem 0;padding-inline-start:1.2rem">' + assets.slice(0,30).map((a, i) => `<li><label><input type="checkbox" data-asset-index="${i}"> ${escape(a.asset_identifier || a.value || '')}</label></li>`).join('') + '</ul><button data-add-assets="true">إضافة الأصول المحددة إلى الأهداف</button>' : '<p>لم تُرجع المنصة أصولاً داخل النطاق.</p>');
    details.querySelector('[data-add-assets]')?.addEventListener('click', async () => {
      const selected = [...details.querySelectorAll('input[data-asset-index]:checked')].map((input) => assets[Number(input.dataset.assetIndex)]).filter(Boolean);
      if (!selected.length) return notify('حدد أصلاً واحداً على الأقل قبل الإضافة.', true);
      try { for (const asset of selected) { await api('/api/assets', { method:'POST', body:JSON.stringify({ program_id: asset.program_id || asset.local_program_id, kind: asset.asset_type || 'unknown', value: asset.asset_identifier, status:'in_scope', source_url: asset.source_url || '' }) }); } notify(`تمت إضافة ${selected.length} هدف/أصل إلى قاعدة البيانات.`); } catch (error) { notify(error.message, true); }
    });
  };
  const makeCard = (item) => {
    const id = item.integration_id; const meta = names[id] || [id, '??', 'مصدر برامج مكافآت']; const connected = item.status === 'connected';
    const card = document.createElement('article'); card.className = 'nubl-card'; card.dataset.integrationId = id;
    const stateName = connected ? 'connected' : (item.status === 'error' ? 'error' : 'disconnected');
    card.innerHTML = `<div class="nubl-card-head"><span class="nubl-logo">${meta[1]}</span><div><h3>${escape(meta[0])}</h3><p>${escape(meta[2])}</p></div><span class="nubl-status" data-state="${stateName}">${connected ? 'مرتبط' : item.status === 'error' ? 'خطأ' : 'غير مرتبط'}</span></div><div class="nubl-metrics"><div class="nubl-metric"><strong data-programs>—</strong>برامج</div><div class="nubl-metric"><strong data-scope>—</strong>نطاق</div><div class="nubl-metric"><strong data-targets>—</strong>أهداف</div></div><div class="nubl-actions"><button data-connect="true" data-primary="${!connected}">${connected ? 'اختبار الاتصال' : 'ربط الحساب'}</button><button data-discover="true" ${connected ? '' : 'disabled'}>استكشاف/تحديث</button><button data-scope-action="true" ${connected ? '' : 'disabled'}>عرض النطاقات</button></div><div class="nubl-details" data-details hidden></div>`;
    card.querySelector('[data-connect]').addEventListener('click', async () => { try { if (connected) { await api('/api/integrations/test',{method:'POST',body:JSON.stringify({integration_id:id})}); notify(`تم اختبار اتصال ${meta[0]} بنجاح.`); } else { const tokenValue = prompt(`أدخل رمز API الخاص بـ ${meta[0]} (لا يُعرض بعد الحفظ):`); if (!tokenValue) return; const extra = id === 'hackerone' ? {username:prompt('اسم مستخدم HackerOne') || ''} : id === 'bugcrowd' ? {region:prompt('منطقة Bugcrowd: us أو eu','us') || 'us'} : {}; await api('/api/integrations/connect',{method:'POST',body:JSON.stringify({integration_id:id,api_token:tokenValue,...extra})}); notify(`تم ربط ${meta[0]}.`); } await load(); } catch(error) { notify(error.message,true); } });
    card.querySelector('[data-discover]').addEventListener('click', async () => { try { const result = await api('/api/opportunities/discover',{method:'POST',body:JSON.stringify({integration_id:id,query:'',mode:'smart'})}); notify(`اكتمل الاستكشاف: ${result.matched_count || (result.results || []).length} نتيجة.`); await load(); } catch(error) { notify(error.message,true); } });
    card.querySelector('[data-scope-action]').addEventListener('click', async () => { try { const result = await api('/api/integrations/program-scope'); const assets = (result.assets || []).filter((asset) => asset.integration_id === id && asset.scope_category === 'in_scope'); state.assets[id] = assets; card.querySelector('[data-scope]').textContent = assets.length; renderAssets(card,id,assets); } catch(error) { notify(error.message,true); } });
    return card;
  };
  const load = async () => { const section = document.getElementById('nubl-openasm-integrations'); if (!section) return; const grid = section.querySelector('[data-cards]'); try { const data = await api('/api/integrations/status'); const overview = await api('/api/opportunities').catch(() => ({results:[]})); const counts = {}; for (const result of (overview.results || [])) { const id = result.candidate?.integration_id || result.integration_id; if (id) counts[id] = (counts[id] || 0) + 1; } grid.replaceChildren(...(data.integrations || []).map((item) => { const card = makeCard(item); card.querySelector('[data-programs]').textContent = counts[item.integration_id] || 0; return card; })); } catch(error) { grid.innerHTML = `<div class="nubl-card" style="border-color:#ef4444">تعذر تحميل بطاقات التكاملات: ${escape(error.message)}</div>`; } };
  const observer = new MutationObserver(() => { if (location.pathname === '/integrations') mount(); });
  observer.observe(document.documentElement, { childList:true, subtree:true });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount, {once:true}); else mount();
  window.addEventListener('popstate', () => { state.mounted = false; document.getElementById('nubl-openasm-integrations')?.remove(); mount(); });
})();
</script>
"""
                    closing_head = content.lower().find("</head>")
                    injected = token_meta + desktop_config
                    if closing_head >= 0:
                        content = (
                            content[:closing_head]
                            + injected
                            + content[closing_head:]
                        )
                    else:
                        content = injected + content
                    payload = content.encode("utf-8")
                    content_type = "text/html; charset=utf-8"
                else:
                    content_type = (
                        mimetypes.guess_type(target.name)[0]
                        or "application/octet-stream"
                    )
                    if content_type.startswith("text/") or content_type in {
                        "application/javascript",
                        "application/json",
                    }:
                        content_type += "; charset=utf-8"
                self._send_bytes(
                    200,
                    payload,
                    content_type,
                    extra_headers={"Cache-Control": "no-store"},
                )

            def _handle_api_get(self, path: str, query: dict[str, list[str]]):
                if path == "/api/auth/status":
                    self._send_json(
                        200,
                        {"setup_required": bridge.auth.setup_required()},
                    )
                    return
                if path == "/api/i18n/languages":
                    self._send_json(
                        200,
                        ["ar", "en", "es", "it", "ja", "ko", "ru", "vi", "zh"],
                    )
                    return
                if path.startswith("/api/i18n/"):
                    self._serve_local_dictionary(path.rsplit("/", 1)[-1])
                    return
                if path == "/api/integrations/status":
                    from core.integrations.models import BUG_BOUNTY_INTEGRATION_IDS
                    from core.integrations.repository import IntegrationRepository

                    self._send_json(
                        200,
                        {
                            "integrations": IntegrationRepository(
                                bridge.db
                            ).connection_summaries(BUG_BOUNTY_INTEGRATION_IDS)
                        },
                    )
                    return
                if path == "/api/integrations/program-scope":
                    with bridge._lock:
                        services = dict(bridge._integration_services)
                    from core.integrations.repository import IntegrationRepository
                    from core.opportunities.constitution import (
                        classify_asset_type,
                        scope_sync_is_fresh,
                    )

                    repository = IntegrationRepository(bridge.db)
                    scope_fields = (
                        "in_scope_assets",
                        "out_of_scope_assets",
                        "scope_exclusions",
                        "unsupported_assets",
                        "unknown_scope_assets",
                        "unclassified_assets",
                    )
                    assets = []
                    for integration_id, service in services.items():
                        for program in service.programs():
                            content = program.get("content") or {}
                            for category in scope_fields:
                                records = content.get(category) or []
                                if not isinstance(records, list):
                                    continue
                                for index, record in enumerate(records):
                                    identifier = _integration_asset_identifier(record)
                                    if not identifier:
                                        continue
                                    local_program_id = program.get("local_program_id")
                                    blocked = (
                                        (
                                            repository.scope_blocked(
                                                local_program_id, identifier
                                            )
                                            or _scope_asset_conflicts(
                                                content, identifier
                                            )
                                        )
                                        if category == "in_scope_assets"
                                        and local_program_id
                                        else False
                                    )
                                    policy = content.get("policy") or program.get("policy")
                                    policy_url = content.get("policy_url") or (
                                        policy.get("source_url", "")
                                        if isinstance(policy, dict)
                                        else ""
                                    )
                                    verified = (
                                        category == "in_scope_assets"
                                        and local_program_id is not None
                                        and program.get("access_status") == "available"
                                        and program.get("scope_status") == "available"
                                        and bool(policy or policy_url)
                                        and not blocked
                                    )
                                    last_synced_at = program.get("last_synced_at", "")
                                    fresh = scope_sync_is_fresh(last_synced_at)
                                    raw_asset_type = (
                                        record.get("asset_type", "")
                                        if isinstance(record, dict)
                                        else ""
                                    )
                                    if not isinstance(raw_asset_type, str):
                                        raw_asset_type = ""
                                    classified_asset_type, _type_source = (
                                        classify_asset_type(raw_asset_type, identifier)
                                    )
                                    assets.append(
                                        {
                                            "id": (
                                                f"{integration_id}:"
                                                f"{program.get('external_program_id')}:"
                                                f"{category}:{index}"
                                            ),
                                            "asset_identifier": identifier,
                                            "asset_type": raw_asset_type,
                                            "classified_asset_type": classified_asset_type,
                                            "scope_category": category,
                                            "integration_id": integration_id,
                                            "program_name": program.get("name", ""),
                                            "external_program_id": program.get(
                                                "external_program_id", ""
                                            ),
                                            "program_url": program.get(
                                                "program_url", ""
                                            ),
                                            "access_status": program.get(
                                                "access_status", "unknown"
                                            ),
                                            "scope_status": program.get(
                                                "scope_status", "unknown"
                                            ),
                                            "last_synced_at": last_synced_at,
                                            "scope_freshness_status": (
                                                "fresh" if fresh else "stale"
                                            ),
                                            "data_provenance": content.get(
                                                "data_provenance", {}
                                            ),
                                            "local_program_id": local_program_id,
                                            "candidate_id": (
                                                _target_candidate_id(
                                                    integration_id,
                                                    program.get(
                                                        "external_program_id", ""
                                                    ),
                                                    identifier,
                                                )
                                                if category == "in_scope_assets"
                                                else ""
                                            ),
                                            "policy_url": policy_url,
                                            "policy_version": content.get(
                                                "version", program.get("latest_version", "")
                                            ),
                                            "scope_verification_status": (
                                                "blocked"
                                                if blocked
                                                else "verified"
                                                if verified and fresh
                                                else "stale"
                                                if verified
                                                else "unverified"
                                            ),
                                            "scan_authorization_status": "not_granted",
                                        }
                                    )
                    self._send_json(200, {"assets": assets})
                    return
                if path == "/api/targets":
                    scope = self._target_scope()
                    self._send_json(200, scope)
                    return
                if path == "/api/opportunities":
                    integration_id = (query.get("integration_id") or [None])[0]
                    profile_id = (query.get("profile_id") or [None])[0]
                    if profile_id is not None and len(profile_id) > 64:
                        self._send_json(400, {"error": "invalid_profile_id"})
                        return
                    self._send_json(
                        200,
                        self._opportunity_service().overview(
                            integration_id,
                            profile_id,
                        ),
                    )
                    return
                if path == "/api/opportunity-profiles":
                    self._send_json(200, self._opportunity_service().profiles())
                    return
                if path == "/api/opportunity-profiles/versions":
                    from core.opportunities.repository import OpportunityRepository

                    profile_id = (query.get("profile_id") or [""])[0]
                    if not profile_id or len(profile_id) > 64:
                        self._send_json(400, {"error": "invalid_profile_id"})
                        return
                    versions = OpportunityRepository(bridge.db).profile_versions(
                        profile_id
                    )
                    self._send_json(200, {"versions": versions})
                    return
                if path == "/api/status":
                    self._send_json(
                        200,
                        {"ok": True, "network_enabled": False, "version": "1"},
                    )
                    return
                if path == "/api/programs":
                    programs = [
                        {
                            "id": item["id"],
                            "name": item["name"],
                            "platform": item["platform"],
                            "policy_url": item.get("policy_url", ""),
                            "notes": item.get("notes", ""),
                        }
                        for item in bridge.db.programs()
                    ]
                    self._send_json(200, programs)
                    return
                if path == "/api/audit":
                    self._send_json(200, bridge.db.audit_entries(limit=100))
                    return
                if path == "/api/evidence":
                    program_id = self._query_program_id(query)
                    self._program(program_id)
                    self._send_json(
                        200,
                        [
                            item
                            for item in bridge.db.evidence()
                            if item["program_id"] == program_id
                        ],
                    )
                    return
                if path == "/api/conversations":
                    rows = bridge.db.conversations()
                    self._send_json(
                        200,
                        [
                            {
                                "id": item["id"],
                                "title": item["title"],
                                "updated_at": item["updated_at"],
                            }
                            for item in rows
                        ],
                    )
                    return
                if path == "/api/policy":
                    from core.policy_engine import (
                        AUTOMATION_MODES,
                        PolicyEngine,
                        RISK_LEVELS,
                    )

                    engine = PolicyEngine(bridge.db)
                    self._send_json(
                        200,
                        {
                            "policy": engine.current(),
                            "modes": list(AUTOMATION_MODES),
                            "risk_levels": list(RISK_LEVELS),
                            "history": [
                                {
                                    "action": row.get("action"),
                                    "created_at": row.get("created_at"),
                                    "details": row.get("details", ""),
                                }
                                for row in engine.history(limit=20)
                            ],
                            "network_enabled": False,
                        },
                    )
                    return
                if path.startswith("/api/conversations/") and path.endswith(
                    "/messages"
                ):
                    conversation_id = self._path_integer(
                        path.split("/")[3],
                        "معرّف المحادثة",
                    )
                    conversation = self._conversation(conversation_id)
                    if conversation is None:
                        self._send_json(404, {"error": "conversation_not_found"})
                        return
                    self._send_json(
                        200,
                        bridge.db.conversation_messages(conversation_id),
                    )
                    return
                if path in {
                    "/api/scope",
                    "/api/pending",
                    "/api/findings",
                    "/api/imports",
                    "/api/contradictions",
                    "/api/chains",
                    "/api/plan",
                    "/api/report",
                    "/api/tasks",
                    "/api/approvals",
                    "/api/task-plans",
                    "/api/schedules",
                    "/api/task-tools",
                    "/api/scheduler/status",
                }:
                    if path == "/api/tasks":
                        rows = []
                        for item in bridge.db.runs(limit=50):
                            description = item["task_type"]
                            try:
                                plan_data = json.loads(item.get("plan_json") or "{}")
                                if isinstance(plan_data, dict) and plan_data.get("description"):
                                    description = str(plan_data["description"])[:200]
                            except json.JSONDecodeError:
                                pass
                            rows.append({
                                "id": item["id"],
                                "type": item["task_type"],
                                "description": description,
                                "status": item["status"],
                                "provider": item.get("provider", ""),
                                "model": item.get("model", ""),
                                "created_at": item["created_at"],
                            })
                        self._send_json(200, rows)
                        return
                    if path == "/api/task-tools":
                        self._send_json(200, bridge._local_task_tools())
                        return
                    if path == "/api/scheduler/status":
                        self._send_json(200, bridge.task_scheduler.status())
                        return
                    program_id = self._query_program_id(query)
                    self._program(program_id)
                    if path == "/api/approvals":
                        with bridge._lock:
                            self._expire_approvals()
                            pending_list = [
                                {
                                    "id": approval_id,
                                    "type": item["action"],
                                    "action": item["action_text"],
                                    "pending_id": item["pending_id"],
                                    "reason": "عملية محلية تتطلب موافقة بشرية صريحة قبل التعديل.",
                                }
                                for approval_id, item in bridge._approvals.items()
                                if item["program_id"] == program_id
                            ]
                        self._send_json(200, pending_list)
                        return
                    if path == "/api/task-plans":
                        from core.runner.coordinator import TaskCoordinator

                        coordinator = TaskCoordinator(bridge.db)
                        seen = set()
                        plans = []
                        for row in bridge.db.task_plans(
                            program_id=program_id,
                            limit=100,
                        ):
                            if row["plan_id"] in seen:
                                continue
                            seen.add(row["plan_id"])
                            view = coordinator.status(row["plan_id"])
                            if view is not None:
                                plans.append(view)
                        self._send_json(200, plans)
                        return
                    if path == "/api/schedules":
                        self._send_json(
                            200,
                            bridge.task_scheduler.list(program_id=program_id),
                        )
                        return
                    if path == "/api/scope":
                        result = [
                            {
                                "id": item["id"],
                                "kind": item["kind"],
                                "value": item["value"],
                                "status": item["status"],
                                "source_url": item["source_url"],
                            }
                            for item in bridge.db.assets()
                            if item["program_id"] == program_id
                        ]
                    elif path == "/api/pending":
                        result = bridge.db.pending_findings(
                            program_id=program_id,
                            limit=500,
                        )
                    elif path == "/api/findings":
                        result = [
                            {
                                "id": item["id"],
                                "title": item["title"],
                                "status": item["status"],
                                "confidence": item["confidence"],
                                "severity": item.get("severity", "unknown"),
                                "scope_reference": item.get("scope_reference", ""),
                                "created_at": item["created_at"],
                            }
                            for item in bridge.db.findings()
                            if item["program_id"] == program_id
                        ]
                    elif path == "/api/imports":
                        result = {
                            "scan_imports": bridge.db.scan_imports(
                                program_id=program_id,
                                limit=100,
                            ),
                            "analysis_artifacts": [
                                {
                                    "id": item["id"],
                                    "kind": item["kind"],
                                    "source_name": item["source_name"],
                                    "source_sha256": item["source_sha256"],
                                    "created_at": item["created_at"],
                                }
                                for item in bridge.db.analysis_artifacts(
                                    program_id,
                                    limit=100,
                                )
                            ],
                        }
                    elif path == "/api/contradictions":
                        from core.agents.contradiction_agent import (
                            PolicyContradictionAgent,
                        )

                        result = PolicyContradictionAgent().analyze_program(
                            bridge.db,
                            program_id,
                            ai_enrichment=False,
                        )
                    elif path == "/api/chains":
                        from core.agents.chain_report_agent import (
                            FindingChainReportAgent,
                        )

                        result = FindingChainReportAgent().draft_program_chains(
                            bridge.db,
                            program_id,
                            ai_enrichment=False,
                        )
                    elif path == "/api/plan":
                        from core.runner.plan_composer import LocalPlanComposer

                        result = LocalPlanComposer().compose(bridge.db, program_id)
                    else:
                        from core.agents.report_synthesizer import (
                            LocalReportSynthesizer,
                        )

                        result = LocalReportSynthesizer().draft_program_report(
                            bridge.db,
                            program_id,
                        )
                    self._send_json(200, result)
                    return
                self._send_json(404, {"error": "not_found"})

            def _serve_local_dictionary(self, language: str) -> None:
                if language not in {"ar", "en", "es", "it", "ja", "ko", "ru", "vi", "zh"}:
                    self._send_json(404, {"error": "unsupported_language"})
                    return
                root = bridge.open_asm_ui_root
                locale_root = (root / "i18n") if root is not None else None
                if locale_root is None or not locale_root.is_dir():
                    self._send_json(503, {"error": "dictionary_unavailable"})
                    return
                dictionaries: dict[str, dict[str, str]] = {}
                for locale in ("en", language):
                    locale_path = (locale_root / locale).resolve()
                    if not locale_path.is_relative_to(locale_root.resolve()):
                        continue
                    for dictionary_path in locale_path.glob("*.json"):
                        try:
                            namespace = dictionary_path.stem
                            values = json.loads(dictionary_path.read_text(encoding="utf-8"))
                        except (OSError, json.JSONDecodeError):
                            continue
                        if isinstance(values, dict):
                            dictionaries.setdefault(namespace, {}).update(
                                {key: value for key, value in values.items() if isinstance(key, str) and isinstance(value, str)}
                            )
                shell = dictionaries.setdefault("shell", {})
                auth_strings = {
                    "en": {
                        "auth.tagline": "LOCAL SECURITY WORKSPACE",
                        "auth.headline": "Your security work",
                        "auth.headlineHighlight": "stays on your device",
                        "auth.intro": "Manage approved programs, scope, evidence, and findings in one local workspace.",
                        "auth.feature.discover.title": "Discover",
                        "auth.feature.discover.description": "Organize your registered assets and program scope.",
                        "auth.feature.scan.title": "Review safely",
                        "auth.feature.scan.description": "Keep checks tied to explicit scope and approvals.",
                        "auth.feature.identify.title": "Track findings",
                        "auth.feature.identify.description": "Review evidence and candidate findings locally.",
                        "auth.feature.performance.title": "Stay focused",
                        "auth.feature.performance.description": "Keep your security workflow in one place.",
                        "auth.feature.automated.title": "Local workflow",
                        "auth.feature.automated.description": "Your records remain in Nubl's local data.",
                        "auth.feature.aiAgent.title": "Optional AI",
                        "auth.feature.aiAgent.description": "Use providers only when you configure and approve them.",
                        "auth.feature.riskTrends.title": "Clear review",
                        "auth.feature.riskTrends.description": "Inspect audit history and review status.",
                    },
                    "ar": {
                        "auth.tagline": "مساحة أمنية محلية",
                        "auth.headline": "أعمالك الأمنية",
                        "auth.headlineHighlight": "تبقى على جهازك",
                        "auth.intro": "أدر البرامج والنطاق والأدلة والنتائج المصرح بها ضمن مساحة محلية واحدة.",
                        "auth.feature.discover.title": "اكتشاف الأصول",
                        "auth.feature.discover.description": "نظّم الأصول المسجلة ونطاق البرامج.",
                        "auth.feature.scan.title": "مراجعة آمنة",
                        "auth.feature.scan.description": "اربط الفحوص بالنطاق والموافقات الصريحة.",
                        "auth.feature.identify.title": "متابعة النتائج",
                        "auth.feature.identify.description": "راجع الأدلة والنتائج المرشحة محلياً.",
                        "auth.feature.performance.title": "مساحة موحدة",
                        "auth.feature.performance.description": "اجمع خطوات عملك الأمني في واجهة واحدة.",
                        "auth.feature.automated.title": "سير عمل محلي",
                        "auth.feature.automated.description": "تبقى بياناتك في ملفات Nubl المحلية.",
                        "auth.feature.aiAgent.title": "ذكاء اصطناعي اختياري",
                        "auth.feature.aiAgent.description": "استخدم المزود بعد إعداده والموافقة عليه.",
                        "auth.feature.riskTrends.title": "مراجعة واضحة",
                        "auth.feature.riskTrends.description": "راجع سجل التدقيق وحالة المراجعة.",
                    },
                }
                shell.update(auth_strings["en"])
                if language == "ar":
                    shell.update(auth_strings["ar"])
                self._send_json(200, {"lang": language, "dictionaries": dictionaries})

            def _handle_api_post(self, path: str, payload: dict[str, Any]):
                if path == "/api/auth/setup":
                    result = bridge.auth.create_owner(
                        payload.get("name"),
                        payload.get("email"),
                        payload.get("password"),
                    )
                    self._send_json(201, result)
                    return
                if path == "/api/auth/login":
                    result = bridge.auth.login(
                        payload.get("email"),
                        payload.get("password"),
                    )
                    self._send_json(200, result)
                    return
                if path == "/api/auth/session":
                    user = bridge.auth.restore(payload.get("token"))
                    self._send_json(200, {"user": user})
                    return
                if path == "/api/auth/logout":
                    revoked = bridge.auth.logout(payload.get("token"))
                    self._send_json(200, {"revoked": revoked})
                    return
                if path == "/api/programs":
                    self._post_program(payload)
                    return
                if path == "/api/scope":
                    self._post_asset(payload)
                    return
                if path == "/api/targets/select":
                    self._post_target_selection(payload)
                    return
                if path == "/api/findings":
                    self._post_finding(payload)
                    return
                if path == "/api/chat":
                    self._post_chat(payload)
                    return
                if path == "/api/task-plans":
                    self._post_task_plan(payload)
                    return
                if path == "/api/task-plans/decision":
                    self._post_plan_decision(payload)
                    return
                if path == "/api/task-plans/step-decision":
                    self._post_plan_step_decision(payload)
                    return
                if path == "/api/task-plans/execute":
                    self._post_plan_execute(payload)
                    return
                if path == "/api/task-plans/schedule":
                    self._post_plan_schedule(payload)
                    return
                if path == "/api/scheduler/emergency-stop":
                    self._send_json(200, bridge.task_scheduler.stop_all_for_emergency())
                    return
                if path == "/api/scheduler/reset-emergency-stop":
                    self._send_json(200, bridge.task_scheduler.reset_emergency_stop())
                    return
                if path.startswith("/api/schedules/"):
                    self._post_schedule_action(path, payload)
                    return
                if path == "/api/policy":
                    self._post_policy(payload)
                    return
                if path == "/api/integrations/test":
                    self._post_integration_action(payload, "test")
                    return
                if path == "/api/integrations/connect":
                    self._post_integration_connect(payload)
                    return
                if path == "/api/integrations/disconnect":
                    self._post_integration_action(payload, "disconnect")
                    return
                if path == "/api/opportunities/discover":
                    self._post_opportunity_discovery(payload)
                    return
                if path == "/api/opportunities/import":
                    self._post_opportunity_import(payload)
                    return
                if path == "/api/opportunity-profiles":
                    self._post_opportunity_profile(payload)
                    return
                if path == "/api/opportunity-profiles/activate":
                    profile_id = payload.get("profile_id")
                    if not isinstance(profile_id, str) or len(profile_id) > 64:
                        raise ValueError("ملف الدستور غير صالح.")
                    self._send_json(
                        200,
                        self._opportunity_service().activate_profile(profile_id),
                    )
                    return
                if path == "/api/opportunity-profiles/restore":
                    self._post_opportunity_profile_restore(payload)
                    return
                if path.startswith("/api/approvals/"):
                    approval_id = path.rsplit("/", 1)[-1]
                    self._post_approval(approval_id, payload)
                    return
                self._send_json(404, {"error": "not_found"})

            def _opportunity_service(self):
                from core.opportunities.service import OpportunityService

                with bridge._lock:
                    services = dict(bridge._integration_services)
                return OpportunityService(bridge.db, services)

            def _post_integration_action(self, payload, action):
                from core.integrations.models import BUG_BOUNTY_INTEGRATION_IDS
                from core.integrations.service import IntegrationOperationError

                integration_id = payload.get("integration_id")
                if (
                    not isinstance(integration_id, str)
                    or integration_id not in BUG_BOUNTY_INTEGRATION_IDS
                ):
                    raise ValueError("معرّف التكامل غير صالح.")
                with bridge._lock:
                    service = bridge._integration_services.get(integration_id)
                if service is None:
                    self._send_json(
                        503,
                        {
                            "error": "integration_unavailable",
                            "message": "موصل المنصة غير متاح في Nubl.",
                        },
                    )
                    return
                try:
                    if action == "test":
                        result = service.test_connection()
                        self._send_json(200, result)
                    else:
                        service.disconnect()
                        self._send_json(200, {"disconnected": True})
                except IntegrationOperationError as error:
                    messages = {
                        "authentication_failed": "رفضت المنصة بيانات الاعتماد؛ أعد الربط.",
                        "permission_denied": "الحساب لا يملك الصلاحية المطلوبة.",
                        "credential_missing": "بيانات الاعتماد غير موجودة؛ أعد الربط.",
                        "credential_store_error": "تعذر الوصول إلى Windows Credential Manager.",
                        "rate_limited": "بلغت المنصة حد الطلبات؛ انتظر قبل المحاولة.",
                        "timeout": "انتهت مهلة الاتصال بالمنصة.",
                        "network_unavailable": "تعذر الاتصال بالمنصة.",
                    }
                    self._send_json(
                        502,
                        {
                            "error": error.code,
                            "message": messages.get(
                                error.code,
                                "تعذر تنفيذ طلب التكامل؛ راجع إعداداته في Nubl.",
                            ),
                        },
                    )

            def _post_integration_connect(self, payload):
                from core.integrations.models import BUG_BOUNTY_INTEGRATION_IDS
                from core.integrations.service import IntegrationOperationError

                integration_id = payload.get("integration_id")
                token = payload.get("api_token")
                if isinstance(token, str):
                    token = token.strip()
                if (
                    not isinstance(integration_id, str)
                    or integration_id not in BUG_BOUNTY_INTEGRATION_IDS
                    or not isinstance(token, str)
                    or not token
                    or len(token) > 8192
                ):
                    raise ValueError("بيانات ربط التكامل غير صالحة.")
                if integration_id == "hackerone":
                    username = payload.get("username")
                    if username is None:
                        username = payload.get("api_token_identifier")
                    if not isinstance(username, str) or not username.strip():
                        raise ValueError("اسم مستخدم HackerOne مطلوب.")
                    username = username.strip()
                elif integration_id == "bugcrowd":
                    username = payload.get("region")
                    if username not in {"us", "eu"}:
                        raise ValueError("اختر منطقة Bugcrowd الصحيحة.")
                else:
                    username = "personal-access-token"

                with bridge._lock:
                    service = bridge._integration_services.get(integration_id)
                if service is None:
                    self._send_json(
                        503,
                        {
                            "error": "integration_unavailable",
                            "message": "موصل المنصة غير متاح في Nubl.",
                        },
                    )
                    return
                try:
                    status = service.connect(username, token)
                    self._send_json(
                        200,
                        {
                            "connected": status.get("status") == "connected",
                            "status": status,
                        },
                    )
                except IntegrationOperationError as error:
                    messages = {
                        "authentication_failed": (
                            "رفضت HackerOne بيانات الاعتماد؛ تحقق من اسم مستخدم HackerOne "
                            "(وليس البريد الإلكتروني) ورمز API الشخصي الحالي."
                        ),
                        "permission_denied": "الحساب لا يملك الصلاحية المطلوبة.",
                        "credential_store_error": "تعذر حفظ بيانات الاعتماد في Windows Credential Manager.",
                        "rate_limited": "بلغت المنصة حد الطلبات؛ انتظر قبل المحاولة.",
                        "timeout": "انتهت مهلة الاتصال بالمنصة.",
                        "network_unavailable": "تعذر الاتصال بالمنصة.",
                    }
                    self._send_json(
                        502,
                        {
                            "error": error.code,
                            "message": messages.get(
                                error.code,
                                "تعذر ربط الحساب؛ راجع بيانات الاعتماد والصلاحيات.",
                            ),
                        },
                    )

            def _send_opportunity_error(self, error):
                messages = {
                    "authentication_failed": "رفضت المنصة بيانات الاعتماد؛ أعد الربط واختبر الاتصال.",
                    "permission_denied": "الحساب لا يملك صلاحية قراءة هذا المورد.",
                    "resource_unavailable": "البرنامج غير متاح لهذا الحساب.",
                    "rate_limited": "بلغت المنصة حد الطلبات؛ انتظر قبل المحاولة.",
                    "timeout": "انتهت مهلة الاتصال بالمنصة.",
                    "network_unavailable": "تعذر الاتصال بالمنصة.",
                    "connection_not_verified": "اختبر الاتصال الحقيقي قبل جلب البرامج.",
                    "integration_unavailable": "مصدر البرامج غير متاح في Nubl.",
                    "program_selection_required": "اختر برنامجاً واحداً من القائمة.",
                }
                self._send_json(
                    502,
                    {
                        "error": error.code,
                        "message": messages.get(
                            error.code,
                            "تعذر إكمال طلب البرامج؛ راجع حالة التكامل في Nubl.",
                        ),
                    },
                )

            def _post_opportunity_discovery(self, payload):
                from core.integrations.service import IntegrationOperationError

                integration_id = payload.get("integration_id")
                query = payload.get("query", "")
                mode = payload.get("mode", "manual")
                if (
                    not isinstance(integration_id, str)
                    or len(integration_id) > 80
                    or not isinstance(query, str)
                    or len(query) > 1000
                    or not isinstance(mode, str)
                ):
                    raise ValueError("طلب اكتشاف البرامج غير صالح.")
                try:
                    result = self._opportunity_service().discover(
                        integration_id,
                        query,
                        mode,
                    )
                except IntegrationOperationError as error:
                    self._send_opportunity_error(error)
                    return
                self._send_json(200, result)

            def _post_opportunity_import(self, payload):
                from core.integrations.service import IntegrationOperationError

                integration_id = payload.get("integration_id")
                external_program_id = payload.get("external_program_id")
                if (
                    not isinstance(integration_id, str)
                    or len(integration_id) > 80
                    or not isinstance(external_program_id, str)
                    or len(external_program_id) > 200
                ):
                    raise ValueError("طلب استيراد البرنامج غير صالح.")
                try:
                    result = self._opportunity_service().import_selected(
                        integration_id,
                        external_program_id,
                    )
                except IntegrationOperationError as error:
                    self._send_opportunity_error(error)
                    return
                self._send_json(200, result)

            def _post_opportunity_profile(self, payload):
                from core.opportunities.constitution import DEFAULT_PROFILE_ID

                profile_id = payload.get("profile_id", DEFAULT_PROFILE_ID)
                config = payload.get("config")
                if (
                    not isinstance(profile_id, str)
                    or len(profile_id) > 64
                    or not isinstance(config, dict)
                ):
                    raise ValueError("ملف الدستور غير صالح.")
                self._send_json(
                    200,
                    self._opportunity_service().save_profile(profile_id, config),
                )

            def _post_opportunity_profile_restore(self, payload):
                profile_id = payload.get("profile_id")
                version = payload.get("version")
                if (
                    not isinstance(profile_id, str)
                    or len(profile_id) > 64
                    or isinstance(version, bool)
                    or not isinstance(version, int)
                    or version < 1
                ):
                    raise ValueError("إصدار ملف الدستور غير صالح.")
                self._send_json(
                    200,
                    self._opportunity_service().restore_profile(
                        profile_id,
                        version,
                    ),
                )

            def _post_program(self, payload: dict[str, Any]):
                name = payload.get("name")
                platform = payload.get("platform", "")
                policy_url = payload.get("policy_url", "")
                notes = payload.get("notes", "")
                if not isinstance(name, str) or not name.strip() or len(name) > 200:
                    raise ValueError("اسم البرنامج مطلوب وألا يتجاوز 200 محرف.")
                for value, label, limit in (
                    (platform, "المنصة", 100),
                    (policy_url, "رابط السياسة", 2048),
                    (notes, "ملاحظات", 4000),
                ):
                    if not isinstance(value, str) or len(value) > limit:
                        raise ValueError(f"{label} غير صالح.")
                program_id = bridge.db.add_program(
                    name.strip(),
                    platform=platform.strip(),
                    policy_url=policy_url.strip(),
                    notes=notes.strip(),
                )
                self._send_json(201, {"id": program_id})

            def _post_asset(self, payload: dict[str, Any]):
                program_id = payload.get("program_id")
                if isinstance(program_id, bool) or not isinstance(program_id, int):
                    raise TypeError("معرّف البرنامج مطلوب.")
                self._program(program_id)
                kind = payload.get("kind")
                value = payload.get("value")
                status = payload.get("status", "review")
                source_url = payload.get("source_url", "")
                notes = payload.get("notes", "")
                if not isinstance(kind, str) or not kind.strip() or len(kind) > 40:
                    raise ValueError("نوع الأصل مطلوب.")
                if not isinstance(value, str) or not value.strip() or len(value) > 2048:
                    raise ValueError("قيمة الأصل مطلوبة.")
                if not isinstance(status, str) or status not in {
                    "in_scope",
                    "out_of_scope",
                    "review",
                }:
                    raise ValueError("حالة النطاق غير صالحة.")
                if not isinstance(source_url, str) or len(source_url) > 2048:
                    raise ValueError("مصدر الأصل غير صالح.")
                if not isinstance(notes, str) or len(notes) > 4000:
                    raise ValueError("ملاحظات الأصل غير صالحة.")
                asset_id = bridge.db.add_asset(
                    program_id,
                    kind.strip(),
                    value.strip(),
                    status,
                    source_url=source_url.strip(),
                    notes=notes.strip(),
                )
                self._send_json(201, {"id": asset_id})

            def _target_scope(self):
                """Return the latest synchronized scope snapshot and local targets."""
                from core.integrations.repository import IntegrationRepository
                from core.opportunities.constitution import (
                    assess_asset_review,
                    classify_asset_type,
                    scope_sync_is_fresh,
                )
                from core.opportunities.repository import OpportunityRepository

                with bridge.db.connect() as connection:
                    programs = connection.execute(
                        "SELECT p.integration_id, p.external_program_id, p.name, "
                        "p.program_url, p.policy, p.local_program_id, p.latest_version, "
                        "p.access_status, p.scope_status, p.last_synced_at, "
                        "p.source_provenance_json, v.content_json "
                        "FROM integration_programs p "
                        "JOIN integration_program_versions v "
                        "ON v.integration_program_id=p.id AND v.version=p.latest_version "
                        "ORDER BY p.name COLLATE NOCASE"
                    ).fetchall()
                repository = IntegrationRepository(bridge.db)
                profile = OpportunityRepository(bridge.db).active_profile()["config"]
                candidates = []
                saved_keys = {
                    (item["program_id"], item["value"])
                    for item in bridge.db.assets()
                }
                for program in programs:
                    content = json.loads(program["content_json"] or "{}")
                    policy = content.get("policy") or program["policy"]
                    policy_url = content.get("policy_url") or (
                        policy.get("source_url", "")
                        if isinstance(policy, dict)
                        else ""
                    )
                    scope_items = content.get("in_scope_assets") or []
                    if not isinstance(scope_items, list):
                        continue
                    for item in scope_items:
                        identifier = _integration_asset_identifier(item)
                        if not identifier:
                            continue
                        blocked = (
                            repository.scope_blocked(
                                program["local_program_id"], identifier
                            )
                            or _scope_asset_conflicts(content, identifier)
                        )
                        verified = (
                            program["local_program_id"] is not None
                            and program["access_status"] == "available"
                            and program["scope_status"] == "available"
                            and bool(policy or policy_url)
                            and not blocked
                        )
                        last_synced_at = program["last_synced_at"]
                        fresh = scope_sync_is_fresh(last_synced_at)
                        verification_status = (
                            "blocked"
                            if blocked
                            else "verified"
                            if verified and fresh
                            else "stale"
                            if verified
                            else "unverified"
                        )
                        raw_asset_type = (
                            item.get("asset_type", "")
                            if isinstance(item, dict)
                            else ""
                        )
                        if not isinstance(raw_asset_type, str):
                            raw_asset_type = ""
                        classified_asset_type, _type_source = classify_asset_type(
                            raw_asset_type, identifier
                        )
                        review_recommendation = assess_asset_review(
                            {
                                "asset_identifier": identifier,
                                "asset_type": raw_asset_type,
                                "last_synced_at": last_synced_at,
                                "scope_verification_status": verification_status,
                            },
                            profile,
                        )
                        already_saved = (
                            program["local_program_id"],
                            identifier,
                        ) in saved_keys
                        candidates.append(
                            {
                                "id": _target_candidate_id(
                                    program["integration_id"],
                                    program["external_program_id"],
                                    identifier,
                                ),
                                "asset_identifier": identifier,
                                "asset_type": raw_asset_type or "unknown",
                                "classified_asset_type": classified_asset_type,
                                "integration_id": program["integration_id"],
                                "program_name": program["name"],
                                "external_program_id": program["external_program_id"],
                                "program_id": program["local_program_id"],
                                "policy_url": policy_url or program["program_url"],
                                "policy_version": content.get(
                                    "policy_version",
                                    content.get("version", ""),
                                ),
                                "scope_snapshot_version": program["latest_version"],
                                "last_synced_at": last_synced_at,
                                "scope_freshness_status": (
                                    "fresh" if fresh else "stale"
                                ),
                                "source_record_id": content.get(
                                    "source_record_id", ""
                                ),
                                "data_provenance": content.get(
                                    "data_provenance",
                                    json.loads(
                                        program["source_provenance_json"] or "{}"
                                    ),
                                ),
                                "scope_status": "in_scope",
                                "scope_verification_status": verification_status,
                                "scan_authorization_status": "not_granted",
                                "review_recommendation": review_recommendation,
                                "selectable": (
                                    verified and fresh and not already_saved
                                ),
                                "saved": already_saved,
                                "source_url": program["program_url"],
                            }
                        )
                saved = []
                for item in bridge.db.assets():
                    saved.append({
                        "id": item["id"], "program_id": item["program_id"],
                        "asset_identifier": item["value"], "asset_type": item["kind"],
                        "scope_status": item["status"], "source_url": item["source_url"],
                        "saved": True,
                    })
                return {"candidates": candidates, "saved": saved}

            def _post_target_selection(self, payload: dict[str, Any]):
                selected_ids = payload.get("target_ids")
                if (
                    not isinstance(selected_ids, list)
                    or not selected_ids
                    or len(selected_ids) > 200
                    or any(
                        not isinstance(candidate_id, str)
                        or not candidate_id
                        or len(candidate_id) > 2048
                        for candidate_id in selected_ids
                    )
                ):
                    raise ValueError("اختر هدفًا واحدًا على الأقل وبحد أقصى 200 هدف.")
                if len(set(selected_ids)) != len(selected_ids):
                    raise ValueError("لا تكرر الأصل نفسه في طلب الحفظ.")
                candidates = {
                    item["id"]: item
                    for item in self._target_scope()["candidates"]
                }
                selected = []
                for candidate_id in selected_ids:
                    candidate = candidates.get(candidate_id)
                    if not candidate or not candidate["selectable"]:
                        raise ValueError(
                            "تغير النطاق أو تعذر التحقق منه؛ حدّث الأهداف قبل الحفظ."
                        )
                    selected.append(candidate)

                saved = []
                existing_count = 0
                for target in selected:
                    program_id = target["program_id"]
                    value = target["asset_identifier"]
                    self._program(program_id)
                    notes = json.dumps(
                        {
                            "source": "integration_sync",
                            "integration_id": target["integration_id"],
                            "external_program_id": target["external_program_id"],
                            "source_record_id": target["source_record_id"],
                            "policy_url": target["policy_url"],
                            "policy_version": target["policy_version"],
                            "scope_snapshot_version": target[
                                "scope_snapshot_version"
                            ],
                            "last_synced_at": target["last_synced_at"],
                            "data_provenance": target["data_provenance"],
                            "scope_verification_status": "verified",
                            "scan_authorization_status": "not_granted",
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    )
                    with bridge.db.connect() as connection:
                        exists = connection.execute(
                            "SELECT id FROM assets WHERE program_id=? AND value=?",
                            (program_id, value),
                        ).fetchone()
                    if exists:
                        existing_count += 1
                        asset_id = exists["id"]
                    else:
                        asset_id = bridge.db.add_asset(
                            program_id,
                            target["asset_type"] or "unknown",
                            value,
                            "in_scope",
                            source_url=target["source_url"][:2048],
                            notes=notes,
                        )
                    saved.append(
                        {"id": asset_id, "value": value, "program_id": program_id}
                    )
                self._send_json(
                    200,
                    {
                        "saved": saved,
                        "count": len(saved),
                        "added_count": len(saved) - existing_count,
                        "existing_count": existing_count,
                        "scan_authorization_status": "not_granted",
                    },
                )

            def _post_finding(self, payload: dict[str, Any]):
                program_id = payload.get("program_id")
                if isinstance(program_id, bool) or not isinstance(program_id, int):
                    raise TypeError("معرّف البرنامج مطلوب.")
                self._program(program_id)
                title = payload.get("title")
                description = payload.get("description", "")
                confidence = payload.get("confidence", "low")
                severity = payload.get("severity", "unknown")
                scope_reference = payload.get("scope_reference", "")
                if not isinstance(title, str) or not title.strip() or len(title) > 500:
                    raise ValueError("عنوان النتيجة مطلوب.")
                if not isinstance(description, str) or len(description) > 20_000:
                    raise ValueError("وصف النتيجة غير صالح.")
                if not isinstance(confidence, str) or confidence not in {
                    "low",
                    "medium",
                    "high",
                }:
                    raise ValueError("مستوى الثقة غير صالح.")
                if not isinstance(severity, str) or severity not in {
                    "info",
                    "low",
                    "medium",
                    "high",
                    "critical",
                    "unknown",
                }:
                    raise ValueError("مستوى الخطورة غير صالح.")
                if not isinstance(scope_reference, str) or len(scope_reference) > 4096:
                    raise ValueError("مرجع النطاق غير صالح.")
                finding_id = bridge.db.add_finding(
                    program_id,
                    title.strip(),
                    description,
                    "candidate",
                    confidence,
                    severity=severity,
                    scope_reference=scope_reference,
                )
                self._send_json(
                    201,
                    {"id": finding_id, "status": "candidate"},
                )

            def _post_plan_decision(self, payload: dict[str, Any]):
                from core.runner.coordinator import TaskCoordinator

                plan_id = payload.get("plan_id")
                decision = payload.get("decision")
                reason = payload.get("reason", "")
                if (
                    not isinstance(plan_id, str)
                    or not plan_id.strip()
                    or len(plan_id) > 128
                ):
                    raise ValueError("معرّف الخطة مطلوب.")
                if decision not in {"approved", "rejected", "edit_requested"}:
                    raise ValueError("قرار الموافقة غير صالح.")
                if not isinstance(reason, str) or len(reason) > 1000:
                    raise ValueError("سبب القرار غير صالح.")
                coordinator = TaskCoordinator(bridge.db)
                restored = coordinator.gate.restore(plan_id)
                if restored is None:
                    self._send_json(404, {"error": "plan_not_found"})
                    return
                plan = restored["plan"]
                view = coordinator.decide(plan, decision, reason=reason)
                bridge.db.record_audit(
                    "web_plan_decision",
                    "task_plan",
                    plan_id,
                    json.dumps(
                        {
                            "decision": decision,
                            "version": plan.version,
                            "fingerprint": plan.fingerprint(),
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                )
                view["network_enabled"] = False
                self._send_json(200, view)

            def _post_plan_step_decision(self, payload: dict[str, Any]):
                from core.runner.coordinator import TaskCoordinator

                plan_id = payload.get("plan_id")
                step_id = payload.get("step_id")
                decision = payload.get("decision")
                reason = payload.get("reason", "")
                if (
                    not isinstance(plan_id, str)
                    or not plan_id.strip()
                    or len(plan_id) > 128
                ):
                    raise ValueError("معرّف الخطة مطلوب.")
                if not isinstance(step_id, str) or not step_id.strip() or len(step_id) > 128:
                    raise ValueError("معرّف العملية مطلوب.")
                if decision not in {"approved", "rejected"}:
                    raise ValueError("قرار العملية غير صالح.")
                if not isinstance(reason, str) or len(reason) > 1000:
                    raise ValueError("سبب القرار غير صالح.")
                coordinator = TaskCoordinator(bridge.db)
                restored = coordinator.gate.restore(plan_id)
                if restored is None:
                    self._send_json(404, {"error": "plan_not_found"})
                    return
                view = coordinator.decide_step(
                    restored["plan"], step_id, decision, reason=reason
                )
                view["network_enabled"] = False
                self._send_json(200, view)

            def _post_task_plan(self, payload: dict[str, Any]):
                self._send_json(201, bridge._create_local_task_plan(payload))

            def _post_plan_execute(self, payload: dict[str, Any]):
                plan_id = payload.get("plan_id")
                if not isinstance(plan_id, str) or not plan_id.strip() or len(plan_id) > 128:
                    raise ValueError("معرّف الخطة مطلوب.")
                try:
                    result = bridge._execute_task_plan(plan_id)
                except KeyError:
                    self._send_json(404, {"error": "plan_not_found"})
                    return
                self._send_json(200, result)

            def _post_plan_schedule(self, payload: dict[str, Any]):
                from core.policy_engine import PolicyEngine
                from core.runner.coordinator import TaskCoordinator
                from tool_registry import ToolRegistry

                plan_id = payload.get("plan_id")
                interval_seconds = payload.get("interval_seconds")
                if not isinstance(plan_id, str) or not plan_id.strip() or len(plan_id) > 128:
                    raise ValueError("معرّف الخطة مطلوب.")
                if (
                    isinstance(interval_seconds, bool)
                    or not isinstance(interval_seconds, int)
                    or not 60 <= interval_seconds <= 604800
                ):
                    raise ValueError("الفاصل الزمني يجب أن يكون بين دقيقة وسبعة أيام.")
                coordinator = TaskCoordinator(bridge.db)
                restored = coordinator.gate.restore(plan_id)
                if restored is None:
                    self._send_json(404, {"error": "plan_not_found"})
                    return
                plan = restored["plan"]
                if not coordinator.gate.is_approved(plan):
                    raise PermissionError("يلزم اعتماد الخطة قبل جدولتها.")
                policy = PolicyEngine(bridge.db).current()
                if policy["automation_mode"] == "manual":
                    raise PermissionError(
                        "وضع الإذن لكل عملية لا يسمح بالجدولة المتكررة؛ "
                        "شغّل الخطة بعد الموافقة على كل عملية."
                    )
                step_states = coordinator.gate.step_states(plan)
                if any(
                    (step_states.get(step.id) or {}).get("state") != "approved"
                    for step in plan.steps
                    if coordinator._needs_independent_approval(step)
                ):
                    raise PermissionError(
                        "يجب اعتماد كل خطوة مطلوبة بشرياً قبل جدولة الخطة."
                    )
                bridge._assert_plan_scope_current(plan)
                registry = ToolRegistry()
                registry.bind_database(bridge.db)
                bridge._local_plan_arguments(plan, registry)
                limits = policy["limits"]
                max_retries = payload.get("max_retries", limits["max_retries"])
                if (
                    isinstance(max_retries, bool)
                    or not isinstance(max_retries, int)
                    or not 0 <= max_retries <= limits["max_retries"]
                ):
                    raise ValueError("إعادات المحاولة يجب ألا تتجاوز حد السياسة الحالي.")
                try:
                    schedule = bridge.task_scheduler.create(
                        plan_id=plan.plan_id,
                        plan_version=plan.version,
                        plan_fingerprint=plan.fingerprint(),
                        program_id=plan.program_id,
                        interval_seconds=interval_seconds,
                        max_retries=max_retries,
                    )
                except RuntimeError as error:
                    self._send_json(409, {"error": str(error)})
                    return
                self._send_json(201, {**schedule, "network_enabled": False})

            def _post_schedule_action(self, path: str, payload: dict[str, Any]):
                parts = path.strip("/").split("/")
                if len(parts) != 4 or parts[1] != "schedules":
                    self._send_json(404, {"error": "not_found"})
                    return
                try:
                    schedule_id = int(parts[2])
                except ValueError as error:
                    raise ValueError("معرّف الجدول غير صالح.") from error
                action = parts[3]
                try:
                    if action == "pause":
                        result = bridge.task_scheduler.pause(schedule_id)
                    elif action == "resume":
                        result = bridge.task_scheduler.resume(schedule_id)
                    elif action == "cancel":
                        result = bridge.task_scheduler.cancel(schedule_id)
                    else:
                        self._send_json(404, {"error": "not_found"})
                        return
                except KeyError:
                    self._send_json(404, {"error": "schedule_not_found"})
                    return
                except RuntimeError as error:
                    self._send_json(409, {"error": str(error)})
                    return
                self._send_json(200, result)

            def _post_policy(self, payload: dict[str, Any]):
                from core.policy_engine import PolicyEngine, PolicyError

                patch = payload.get("patch", payload)
                reason = payload.get("reason", "")
                if not isinstance(patch, dict):
                    raise ValueError("تعديل السياسة غير صالح.")
                if not isinstance(reason, str) or len(reason) > 1000:
                    raise ValueError("سبب التعديل غير صالح.")
                engine = PolicyEngine(bridge.db)
                try:
                    policy = engine.update(patch, actor="web_ui", reason=reason)
                except PolicyError as error:
                    self._send_json(400, {"error": str(error)})
                    return
                self._send_json(
                    200,
                    {"policy": policy, "network_enabled": False},
                )

            def _post_chat(self, payload: dict[str, Any]):
                message = payload.get("message")
                if (
                    not isinstance(message, str)
                    or not message.strip()
                    or len(message) > 2_000
                ):
                    raise ValueError("الرسالة مطلوبة ويجب ألا تتجاوز 2000 محرف.")
                program_id = payload.get("program_id")
                if isinstance(program_id, bool) or not isinstance(program_id, int):
                    raise TypeError("معرّف البرنامج مطلوب.")
                program = self._program(program_id)
                conversation_id = payload.get("conversation_id")
                if conversation_id is None:
                    conversation_id = bridge.db.create_conversation(
                        "محادثة الويب — " + program["name"]
                    )
                elif (
                    isinstance(conversation_id, bool)
                    or not isinstance(conversation_id, int)
                    or self._conversation(conversation_id) is None
                ):
                    raise ValueError("معرّف المحادثة غير صالح.")

                normalized = _normalize_command(message)
                action = self._classify_chat_action(normalized)
                if action is None:
                    raise ValueError(
                        "يدعم الجسر أوامر محلية محددة فقط؛ لم يُرسل الأمر إلى نموذج."
                    )
                if action in {"quarantine", "promote"}:
                    pending_id = (
                        self._parse_pending_id(message) if action == "promote" else None
                    )
                    if pending_id is not None and not any(
                        item["id"] == pending_id
                        and item["program_id"] == program_id
                        and item["status"] == "pending"
                        for item in bridge.db.pending_findings(
                            program_id=program_id,
                            limit=5_000,
                        )
                    ):
                        raise ValueError("النتيجة المحجورة غير موجودة لهذا البرنامج.")
                    bridge.db.add_message(
                        conversation_id,
                        "user",
                        message.strip(),
                    )
                    approval_id = secrets.token_urlsafe(18)
                    with bridge._lock:
                        self._expire_approvals()
                        if len(bridge._approvals) >= MAX_PENDING_APPROVALS:
                            raise RuntimeError(
                                "توجد موافقات معلقة كثيرة؛ أعد المحاولة لاحقاً."
                            )
                        bridge._approvals[approval_id] = {
                            "action": action,
                            "program_id": program_id,
                            "pending_id": pending_id,
                            "conversation_id": conversation_id,
                            "action_text": message.strip(),
                            "created_at": time.monotonic(),
                        }
                    self._send_json(
                        202,
                        {
                            "status": "approval_required",
                            "approval_id": approval_id,
                            "conversation_id": conversation_id,
                            "action": message.strip(),
                            "network_enabled": False,
                        },
                    )
                    return
                bridge.db.add_message(
                    conversation_id,
                    "user",
                    message.strip(),
                )
                result = self._execute_local_action(
                    action,
                    program_id,
                    conversation_id,
                )
                if not isinstance(result, str):
                    result = json.dumps(result, ensure_ascii=False, indent=2)
                bridge.db.add_message(conversation_id, "assistant", result)
                self._send_json(
                    200,
                    {
                        "status": "completed",
                        "conversation_id": conversation_id,
                        "answer": result,
                        "network_enabled": False,
                    },
                )

            def _post_approval(self, approval_id: str, payload: dict[str, Any]):
                approved = payload.get("approved")
                if not isinstance(approved, bool):
                    raise TypeError("قيمة الموافقة يجب أن تكون true أو false.")
                with bridge._lock:
                    self._expire_approvals()
                    pending = bridge._approvals.pop(approval_id, None)
                if pending is None:
                    self._send_json(404, {"error": "approval_not_found_or_expired"})
                    return
                if not approved:
                    bridge.db.record_audit(
                        "human_local_action_approval",
                        "web_bridge_action",
                        pending["program_id"],
                        json.dumps(
                            {
                                "approved": False,
                                "action": pending["action"],
                                "action_sha256": self._sha256_text(
                                    pending["action_text"]
                                ),
                            },
                            sort_keys=True,
                        ),
                    )
                    result = "ألغى المستخدم الإجراء؛ لم تُنفذ أي تغييرات."
                else:
                    bridge.db.record_audit(
                        "human_local_action_approval",
                        "web_bridge_action",
                        pending["program_id"],
                        json.dumps(
                            {
                                "approved": True,
                                "action": pending["action"],
                                "action_sha256": self._sha256_text(
                                    pending["action_text"]
                                ),
                            },
                            sort_keys=True,
                        ),
                    )
                    result = self._execute_approved_action(pending)
                    result = json.dumps(result, ensure_ascii=False, indent=2)
                bridge.db.add_message(
                    pending["conversation_id"],
                    "assistant",
                    result,
                )
                self._send_json(
                    200,
                    {
                        "status": "completed" if approved else "cancelled",
                        "conversation_id": pending["conversation_id"],
                        "answer": result,
                        "network_enabled": False,
                    },
                )

            def _expire_approvals(self):
                cutoff = time.monotonic() - APPROVAL_TTL_SECONDS
                for approval_id, item in list(bridge._approvals.items()):
                    if item["created_at"] <= cutoff:
                        bridge._approvals.pop(approval_id, None)

            @staticmethod
            def _classify_chat_action(normalized: str) -> str | None:
                if any(phrase in normalized for phrase in _MUTATING_PHRASES):
                    if (
                        "رق النتيجة المحجورة" in normalized
                        or "رقي النتيجة المحجورة" in normalized
                    ):
                        return "promote"
                    return "quarantine"
                if (
                    "خطة المراجعة المحلية" in normalized
                    or "جهز خطة محلية" in normalized
                ):
                    return "local_plan"
                if "افحص التناقض" in normalized or "حلل التناقضات" in normalized:
                    return "contradictions"
                if (
                    "اربط سلاسل النتائج" in normalized
                    or "صغ سلاسل النتائج" in normalized
                ):
                    return "chains"
                if (
                    "راجع النتائج المحجورة" in normalized
                    or "اعرض النتائج المحجورة" in normalized
                ):
                    return "pending"
                if "حلل السياسة" in normalized or "راجع السياسة" in normalized:
                    return "policy"
                if (
                    "اعرض النطاق" in normalized
                    or "الأصول" in normalized
                    or "الاصول" in normalized
                ):
                    return "scope"
                if "صغ تقرير" in normalized or "مسودة تقرير" in normalized:
                    return "report"
                if (
                    "اعرض البرامج" in normalized
                    or "قائمة البرامج" in normalized
                    or "برامجي" in normalized
                ):
                    return "programs"
                return None

            def _execute_local_action(
                self,
                action: str,
                program_id: int,
                conversation_id: int,
            ) -> Any:
                if action == "programs":
                    return self._execute_tool(
                        "list_saved_programs",
                        {},
                        conversation_id,
                    )
                if action == "scope":
                    return [
                        {
                            "kind": item["kind"],
                            "value": item["value"],
                            "status": item["status"],
                        }
                        for item in self._execute_tool(
                            "list_saved_assets",
                            {},
                            conversation_id,
                        )
                        if item["program_id"] == program_id
                    ]
                if action == "pending":
                    return self._execute_tool(
                        "list_pending_findings",
                        {"program_id": program_id},
                        conversation_id,
                    )
                if action == "local_plan":
                    from core.runner.plan_composer import LocalPlanComposer

                    return LocalPlanComposer().compose(bridge.db, program_id)
                if action == "policy":
                    return self._execute_tool(
                        "analyze_saved_policy",
                        {"program_id": program_id},
                        conversation_id,
                    )
                if action == "contradictions":
                    return self._execute_tool(
                        "analyze_policy_contradictions",
                        {
                            "program_id": program_id,
                            "ai_enrichment": False,
                        },
                        conversation_id,
                    )
                if action == "chains":
                    return self._execute_tool(
                        "draft_finding_chains",
                        {
                            "program_id": program_id,
                            "ai_enrichment": False,
                        },
                        conversation_id,
                    )
                if action == "report":
                    return self._execute_tool(
                        "draft_local_report",
                        {"program_id": program_id},
                        conversation_id,
                    )
                raise ValueError("الأمر المحلي غير مدعوم.")

            def _execute_approved_action(self, pending: dict[str, Any]) -> Any:
                if pending["action"] == "quarantine":
                    return self._execute_tool(
                        "quarantine_imported_findings",
                        {"program_id": pending["program_id"]},
                        pending["conversation_id"],
                        approved=True,
                    )
                if pending["action"] == "promote":
                    return self._execute_tool(
                        "promote_pending_finding",
                        {"pending_id": pending["pending_id"]},
                        pending["conversation_id"],
                        approved=True,
                    )
                raise PermissionError("الإجراء لا يملك مسار موافقة مسجلاً.")

            def _execute_tool(
                self,
                tool_name: str,
                arguments: dict[str, Any],
                conversation_id: int,
                approved: bool = False,
            ) -> Any:
                from core.nlp_orchestrator import NLPOrchestrator
                from orchestrator import Orchestrator
                from tool_registry import ToolRegistry

                registry = ToolRegistry()
                registry.bind_database(bridge.db)
                nlp = NLPOrchestrator()
                prepared, rejected = nlp.prepare_tool_calls(
                    [{"name": tool_name, "arguments": arguments}],
                    registry,
                )
                if rejected or len(prepared) != 1:
                    raise PermissionError("استدعاء الأداة المحلية غير مسموح.")
                orchestrator = Orchestrator(bridge.db, registry)
                run_id = orchestrator.plan(
                    conversation_id,
                    "passive",
                    "Local web bridge: " + tool_name,
                )
                bridge.db.update_run(run_id, "running")
                try:
                    results = nlp.execute_approved(
                        run_id,
                        prepared,
                        orchestrator,
                        approved=approved
                        or registry.get(tool_name).permission_level == "passive",
                    )
                    if not results or "error" in results[0]:
                        message = results[0].get(
                            "error",
                            "تعذر تنفيذ الأداة المحلية.",
                        )
                        raise RuntimeError(message)
                except (
                    OSError,
                    PermissionError,
                    RuntimeError,
                    ValueError,
                    sqlite3.Error,
                ) as error:
                    bridge.db.update_run(run_id, "failed", str(error))
                    raise
                bridge.db.update_run(run_id, "completed")
                return results[0]["result"]

            @staticmethod
            def _parse_pending_id(command: str) -> int:
                import re

                match = re.search(r"(?:رقم|#)\s*([0-9٠-٩۰-۹]+)", command)
                if match is None:
                    raise ValueError("اذكر رقم النتيجة المحجورة.")
                digits = match.group(1).translate(
                    str.maketrans(
                        "٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹",
                        "01234567890123456789",
                    )
                )
                pending_id = int(digits)
                if pending_id < 1:
                    raise ValueError("رقم النتيجة المحجورة غير صالح.")
                return pending_id

            def _program(self, program_id: int):
                for item in bridge.db.programs():
                    if item["id"] == program_id:
                        return item
                raise ValueError("البرنامج غير موجود.")

            def _conversation(self, conversation_id: int):
                return next(
                    (
                        item
                        for item in bridge.db.conversations()
                        if item["id"] == conversation_id
                    ),
                    None,
                )

            def _query_program_id(self, query: dict[str, list[str]]) -> int:
                values = query.get("program_id", [])
                if len(values) != 1:
                    raise ValueError("program_id مطلوب.")
                return self._path_integer(values[0], "معرّف البرنامج")

            @staticmethod
            def _path_integer(value: str, label: str) -> int:
                try:
                    parsed = int(value)
                except (TypeError, ValueError) as error:
                    raise ValueError(f"{label} غير صالح.") from error
                if parsed < 1:
                    raise ValueError(f"{label} غير صالح.")
                return parsed

            @staticmethod
            def _sha256_text(value: str) -> str:
                import hashlib

                return hashlib.sha256(value.encode("utf-8")).hexdigest()

            def _send_json(self, status: int, payload: Any):
                encoded = json.dumps(
                    payload,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    default=str,
                ).encode("utf-8")
                if len(encoded) > MAX_RESPONSE_BYTES:
                    status = 413
                    encoded = b'{"error":"response_too_large"}'
                self._send_bytes(
                    status,
                    encoded,
                    "application/json; charset=utf-8",
                    extra_headers={"Cache-Control": "no-store"},
                )

            def _send_bytes(
                self,
                status: int,
                payload: bytes,
                content_type: str,
                extra_headers: dict[str, str] | None = None,
                frame_ancestors: str | None = None,
            ):
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                frame_policy = frame_ancestors or "'none'"
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; style-src 'self'; "
                    "connect-src 'self'; img-src 'self' data:; object-src 'none'; "
                    "base-uri 'none'; frame-ancestors {}; form-action 'self'".format(
                        frame_policy
                    ),
                )
                if frame_ancestors is None:
                    self.send_header("X-Frame-Options", "DENY")
                origin = self.headers.get("Origin")
                if (
                    origin in bridge.allowed_origins
                    and urlsplit(self.path).path.startswith("/api/")
                ):
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Vary", "Origin")
                self.send_header("Connection", "close")
                for key, value in (extra_headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(payload)

        return Handler


def _normalize_command(command: str) -> str:
    normalized = unicodedata.normalize("NFKC", command).casefold()
    normalized = "".join(
        character for character in normalized if unicodedata.category(character) != "Mn"
    )
    return normalized.translate(
        str.maketrans(
            "أإآى٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹",
            "اااي01234567890123456789",
        )
    )
