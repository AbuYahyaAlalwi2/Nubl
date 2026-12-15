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


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 8
    allow_reuse_address = False


class LocalApiBridge:
    """Authenticated loopback-only API for local Nubl data and analysis."""

    def __init__(self, db: Any, open_asm_ui_root=None, port: int = 0):
        self.db = db
        self.auth = LocalAuthStore(db)
        self.open_asm_ui_root = (
            Path(open_asm_ui_root).resolve()
            if open_asm_ui_root is not None
            else None
        )
        self._token = secrets.token_urlsafe(32)
        self._lock = threading.RLock()
        self._requests: deque[float] = deque()
        self._approvals: dict[str, dict[str, Any]] = {}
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
        if self._thread.is_alive():
            self._server.shutdown()
            self._server.server_close()
            self._thread.join(timeout=3)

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
                    closing_head = content.lower().find("</head>")
                    injected = token_meta + desktop_config + integration_script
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
                if path == "/api/auth/local-session":
                    result = bridge.auth.create_local_session()
                    self._send_json(200, result)
                    return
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
                if path == "/api/findings":
                    self._post_finding(payload)
                    return
                if path == "/api/chat":
                    self._post_chat(payload)
                    return
                if path == "/api/task-plans/decision":
                    self._post_plan_decision(payload)
                    return
                if path == "/api/policy":
                    self._post_policy(payload)
                    return
                if path.startswith("/api/approvals/"):
                    approval_id = path.rsplit("/", 1)[-1]
                    self._post_approval(approval_id, payload)
                    return
                self._send_json(404, {"error": "not_found"})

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
