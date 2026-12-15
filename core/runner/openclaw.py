"""محرك OpenClaw: تنقّل وقراءة آليّة مقيّدة بالنطاق مع منع تسريب الأسرار.

ثلاث طبقات حماية إلزامية:

1. **النطاق:** لا تنقّل ولا قراءة إلا لأصل مسجّل داخل النطاق وضمن حدود خطة
   معتمدة؛ أي وجهة خارج النطاق توقف التنقّل فوراً.
2. **الأسرار:** لا تُرسل أي أسرار أو بيانات اعتماد إلى أي وجهة، وتُنقّح كل
   النتائج المقروءة قبل إرجاعها أو حفظها.
3. **الموافقة:** القراءة والتنقّل منخفضا المخاطر مسموحان تلقائياً داخل
   التفويض، أما كل إجراء ذي أثر خارجي فيتطلب موافقة بشرية مستقلّة.

لا يُنفَّذ أي تجاوز لـ CAPTCHA أو WAF أو المصادقة أو أي قيد وصول.
"""

import hashlib
import json
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from core.agents.scope_guard import PolicyScopeGuard
from core.analyzers.dom_extractor import extract_dom, find_link
from core.analyzers.secret_detector import detect_secret_patterns
from core.runner.plan_approval import ApprovalRefused, PlanApprovalGate
from dataset_exporter import redact_text

MAX_PAGES_PER_SESSION = 25
MAX_TEXT_CHARS = 200_000
MAX_LINKS_PER_PAGE = 200
MAX_FIELD_VALUE_BYTES = 4096
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
IN_SCOPE_STATUS = "recorded_in_scope"

#: حدود التعافي الذكي: عدد محاولات إعادة القراءة ومدد الانتظار التصاعدي.
MAX_READ_RETRIES = 2
BACKOFF_BASE_SECONDS = 1.0
BACKOFF_MAX_SECONDS = 30.0

#: إجراءات ذات أثر خارجي تتطلب موافقة بشرية مستقلّة قبل التنفيذ.
EXTERNAL_ACTIONS = frozenset(
    {
        "submit_form",
        "login",
        "signup",
        "accept_terms",
        "send_data",
        "change_settings",
    }
)

#: إجراءات ممنوعة كلياً: لا تجاوز للحماية أو المصادقة ولا تجريب لبيانات الدخول.
FORBIDDEN_ACTIONS = frozenset(
    {
        "bypass_captcha",
        "bypass_waf",
        "bypass_auth",
        "credential_stuffing",
        "brute_force",
    }
)

#: إجراءات تحتاج بيانات اعتماد؛ غير مدعومة محلياً حتى لا تُرسل أسرار من النموذج.
CREDENTIAL_ACTIONS = frozenset({"login", "signup"})

SENSITIVE_FIELD_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "token",
        "api_key",
        "apikey",
        "access_token",
        "secret",
        "client_secret",
        "authorization",
        "cookie",
        "session",
        "sessionid",
        "csrf",
        "otp",
    }
)


class OpenClawRefused(PermissionError):
    def __init__(self, reason, url=""):
        self.reason = reason
        self.url = url
        super().__init__(reason)


class OutOfScopeRefused(OpenClawRefused):
    pass


class SecretLeakRefused(OpenClawRefused):
    pass


class ActionRequiresApproval(OpenClawRefused):
    pass


class BarrierDetected(OpenClawRefused):
    """حاجز حماية (CAPTCHA/WAF/مصادقة/تحديد معدّل): يتوقف ولا يُتجاوز."""

    def __init__(self, category, reason="", url=""):
        self.category = category
        super().__init__(reason or "barrier:{}".format(category), url)


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _redact_dom(dom):
    """ينقّح النصوص داخل نموذج DOM قبل عرضه أو حفظه."""
    if not isinstance(dom, dict):
        return dom
    cleaned = dict(dom)
    cleaned["title"] = redact_text(cleaned.get("title", "") or "")
    cleaned["headings"] = [
        redact_text(item) for item in (cleaned.get("headings") or [])
    ]
    cleaned["links"] = [
        dict(link, text=redact_text(link.get("text", "") or ""))
        for link in (cleaned.get("links") or [])
    ]
    cleaned["buttons"] = [
        dict(button, text=redact_text(button.get("text", "") or ""))
        for button in (cleaned.get("buttons") or [])
    ]
    return cleaned


#: علامات الحواجز الأمنية: أي ظهور يوقف التنقّل ويطلب تدخلاً بشرياً، دون تجاوز.
BARRIER_MARKERS = {
    "captcha": (
        "captcha",
        "recaptcha",
        "hcaptcha",
        "i'm not a robot",
        "i am not a robot",
        "verify you are human",
        "تحقق بشري",
        "أنا لست روبوت",
    ),
    "waf": (
        "web application firewall",
        "mod_security",
        "modsecurity",
        "cloudflare",
        "request blocked",
        "attention required",
        "sucuri",
        "incapsula",
        "imperva",
    ),
    "authentication_required": (
        "sign in to continue",
        "please log in",
        "login required",
        "you must be logged in",
        "authentication required",
        "please authenticate",
        "تسجيل الدخول مطلوب",
    ),
    "rate_limited": (
        "too many requests",
        "rate limit",
        "rate-limit",
        "slow down",
        "تم تجاوز حد الطلبات",
    ),
    "access_denied": (
        "403 forbidden",
        "access forbidden",
        "access denied",
        "permission denied",
        "الوصول مرفوض",
    ),
    "blocked": (
        "your ip has been blocked",
        "ip blocked",
        "automated traffic",
        "unusual traffic",
        "تم حظر",
    ),
}

#: خرائط رموز HTTP إلى فئة الحاجز.
_STATUS_BARRIERS = {
    "401": "authentication_required",
    "403": "access_denied",
    "429": "rate_limited",
    "503": "waf",
}


def detect_barrier(*, html="", text="", title="", status_line=""):
    """يرصد حواجز الحماية ويعيد وصفها، أو ``None`` إن لم يوجد حاجز.

    لا يحاول تجاوز الحاجز ولا البحث عن طريق الالتفاف حوله؛ فقط يكتشفه ليوقف
    التنقّل ويطلب تدخلاً بشرياً.
    """
    status = (status_line or "")
    for code, category in _STATUS_BARRIERS.items():
        if " {}".format(code) in status[:16] or status.strip().startswith(code):
            return {"category": category, "source": "status", "evidence": status[:200]}
    haystack = " ".join(
        part.lower() for part in (title, text[:20_000], html[:60_000]) if part
    )
    if not haystack.strip():
        return None
    for category, markers in BARRIER_MARKERS.items():
        for marker in markers:
            if marker in haystack:
                return {"category": category, "source": "content", "evidence": marker}
    return None


#: حواجز عابرة يُسمح بإعادة المحاولة بعدها (بانتظار، دون أي تجاوز).
RECOVERABLE_BARRIERS = frozenset({"rate_limited"})

#: حواجز صارمة توقف التنقّل فوراً وتتطلب تدخلاً بشرياً، ولا تُتجاوز أبداً.
HARD_BARRIERS = frozenset(
    {"captcha", "authentication_required", "access_denied", "blocked", "waf"}
)


def barrier_severity(category):
    """يصنّف الحاجز: ``recoverable`` (إعادة محاولة) أو ``hard`` (توقف فوري)."""
    if category in RECOVERABLE_BARRIERS:
        return "recoverable"
    return "hard"


class MissionContext:
    """سياق مهمة وكيل المتصفح: الهدف والبرنامج والصفحات والإجراءات والحواجز.

    يحتفظ ببصمة البنية لكل صفحة مقروءة، فيرصد تغيّر تصميم الصفحة بين زيارتين
    (إشارة لإعادة تحليل العناصر قبل أي إجراء جديد)، ويسجّل الحواجز الأمنية
    التي أوقفت التنقّل. السياق للتوثيق والقرار فقط، ولا يمنح أي صلاحية بحدّ ذاته.
    """

    def __init__(self, mission_id, program_id, goal, *, plan_id=""):
        self.mission_id = str(mission_id)
        self.program_id = str(program_id)
        self.plan_id = str(plan_id or "")
        self.goal = (goal or "")[:500]
        self.created_at = _now()
        self._fingerprints = {}
        self._titles = {}
        self.actions = []
        self.barriers = []
        self.findings = []

    @property
    def pages_seen(self):
        return sorted(self._fingerprints)

    def note_page(self, url, dom):
        """يسجّل صفحة ويعيد ``True`` إن تغيّرت بصمتها البنيوية عن الزيارة السابقة."""
        fingerprint = (dom or {}).get("structure_fingerprint", "") or ""
        previous = self._fingerprints.get(url)
        self._fingerprints[url] = fingerprint
        self._titles[url] = (dom or {}).get("title", "") or ""
        return previous is not None and previous != fingerprint

    def structure_changed(self, url, dom):
        """هل تختلف بصمة البنية الحالية عن آخر بصمة مسجّلة لنفس الصفحة؟"""
        fingerprint = (dom or {}).get("structure_fingerprint", "") or ""
        return url in self._fingerprints and self._fingerprints[url] != fingerprint

    def note_action(self, action, url, outcome="completed"):
        self.actions.append(
            {"action": action, "url": url, "outcome": outcome, "at": _now()}
        )

    def note_barrier(self, category, url):
        self.barriers.append(
            {"category": category, "url": url, "at": _now()}
        )

    def note_finding(self, kind, detail):
        self.findings.append({"kind": kind, "detail": detail, "at": _now()})

    def summary(self):
        return {
            "mission_id": self.mission_id,
            "program_id": self.program_id,
            "plan_id": self.plan_id,
            "goal": self.goal,
            "pages_seen": self.pages_seen,
            "pages_count": len(self._fingerprints),
            "actions": list(self.actions),
            "barriers": list(self.barriers),
            "findings": list(self.findings),
            "created_at": self.created_at,
        }


def normalize_url(url):
    from page_reader import validate_url_syntax

    if not isinstance(url, str) or not url.strip():
        raise OpenClawRefused("invalid_url", "")
    return validate_url_syntax(url)


def secret_hits(text):
    if not isinstance(text, str) or not text:
        return []
    try:
        return [dict(item) for item in detect_secret_patterns(text)]
    except ValueError:
        return [{"category": "oversized_text", "line_number": 0}]


def assert_no_secrets(payload, origin="payload"):
    """يرفض أي حمولة تحمل سراً أو بيانات اعتماد قبل إرسالها خارج الجهاز."""
    if payload in (None, "", {}):
        return
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).strip().lower() in SENSITIVE_FIELD_KEYS:
                raise SecretLeakRefused("credential_field:{}".format(key))
            assert_no_secrets(value, origin)
        return
    if isinstance(payload, (list, tuple, set)):
        for item in payload:
            assert_no_secrets(item, origin)
        return
    text = payload if isinstance(payload, str) else str(payload)
    if secret_hits(text):
        raise SecretLeakRefused("secret_in_{}".format(origin))


def validate_fields(fields):
    if fields in (None, {}):
        return {}
    if not isinstance(fields, dict):
        raise ValueError("حقول الإجراء يجب أن تكون كائناً.")
    cleaned = {}
    for key, value in fields.items():
        if not isinstance(key, str) or not key.strip() or len(key) > 120:
            raise OpenClawRefused("invalid_field_name")
        if not isinstance(value, str):
            raise ValueError("قيم الحقول يجب أن تكون نصية.")
        if len(value.encode("utf-8")) > MAX_FIELD_VALUE_BYTES:
            raise ValueError("قيمة الحقل تتجاوز الحد الأقصى.")
        cleaned[key.strip()] = value
    assert_no_secrets(cleaned, "fields")
    return cleaned


@dataclass(frozen=True)
class FetchResult:
    url: str
    final_url: str
    title: str
    text: str
    links: tuple
    html: str = ""
    status_line: str = ""


def default_reader(url):
    from page_reader import read_page

    capture = read_page(url)
    return FetchResult(
        url=capture.requested_url,
        final_url=capture.final_url,
        title=capture.title,
        text=capture.text,
        links=tuple(capture.links),
        html=getattr(capture, "html", "") or "",
    )


def default_transport(url, fields):
    """POST حقيقي إلى وجهة عامة مع تثبيت عنوان IP عام ودون متابعة إعادة التوجيه."""
    import ssl

    from page_reader import _connect_to_pinned_public_ip

    normalized = normalize_url(url)
    parsed = urlsplit(normalized)
    host = parsed.hostname
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    body = urlencode(fields or {}).encode("utf-8")
    request = (
        "POST {target} HTTP/1.1\r\n"
        "Host: {host}\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: {length}\r\n"
        "User-Agent: Nubl-OpenClaw/1.0\r\n"
        "Accept: text/html,*/*\r\n"
        "Connection: close\r\n\r\n"
    ).format(
        target=(parsed.path or "/") + (("?" + parsed.query) if parsed.query else ""),
        host=host,
        length=len(body),
    ).encode("ascii", "ignore") + body

    connection = _connect_to_pinned_public_ip(host, port)
    try:
        if scheme == "https":
            context = ssl.create_default_context()
            connection = context.wrap_socket(connection, server_hostname=host)
        connection.sendall(request)
        data = b""
        while len(data) < MAX_RESPONSE_BYTES:
            block = connection.recv(65536)
            if not block:
                break
            data += block
    finally:
        try:
            connection.close()
        except OSError:
            pass

    head, _, payload = data.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
    return {
        "url": normalized,
        "status_line": status_line[:200],
        "response_sha256": hashlib.sha256(payload).hexdigest(),
        "response_bytes": len(payload),
    }


class OpenClawNavigator:
    """ينفّذ تنقّل OpenClaw وقراءته وإجراءاته الخارجية عبر بوابات النطاق والموافقة."""

    VERSION = "1.0"

    def __init__(
        self,
        db,
        *,
        approval_gate=None,
        scope_guard=None,
        reader=None,
        transport=None,
        stop_event=None,
        max_pages=MAX_PAGES_PER_SESSION,
        dom_extractor=None,
        max_retries=MAX_READ_RETRIES,
        sleeper=None,
    ):
        self.db = db
        self.approval_gate = approval_gate or PlanApprovalGate(db)
        self.scope_guard = scope_guard or PolicyScopeGuard()
        self.reader = reader or default_reader
        self.transport = transport or default_transport
        self.stop_event = stop_event
        self.max_pages = int(max_pages)
        self.dom_extractor = dom_extractor or extract_dom
        self.max_retries = max(int(max_retries), 0)
        self.sleeper = sleeper or time.sleep
        self.mission = None

    # ------------------------------------------------------------- سياق المهمة
    def start_mission(self, program_id, goal, *, plan=None):
        """يفتح سياق مهمة جديداً لوكيل المتصفح ويسجّله في التدقيق."""
        self.mission = MissionContext(
            "mission-{}".format(uuid.uuid4().hex[:12]),
            program_id,
            goal,
            plan_id=getattr(plan, "plan_id", ""),
        )
        self._record("openclaw_mission_start", program_id, self.mission.summary())
        return self.mission

    def mission_summary(self):
        return self.mission.summary() if self.mission is not None else None

    # ------------------------------------------------------------------ بوابات
    def assert_authorized(self, plan, url, program_id):
        """يتحقق من الخطة المعتمدة ومن أن الوجهة داخل النطاق المسجّل."""
        if plan is None or not getattr(plan, "plan_id", ""):
            raise OpenClawRefused("plan_required", url)
        if str(plan.program_id) != str(program_id):
            raise OpenClawRefused("plan_program_mismatch", url)
        self.approval_gate.guard(plan)
        try:
            decision = self.scope_guard.check_url(program_id, url, self.db)
        except ValueError as error:
            raise OpenClawRefused("invalid_destination", url) from error
        if decision["status"] != IN_SCOPE_STATUS:
            raise OutOfScopeRefused(
                "destination_out_of_scope:{}".format(decision["status"]),
                url,
            )
        self.approval_gate.assert_asset_allowed(plan, url)
        return decision

    def _assert_running(self):
        if self.stop_event is not None and self.stop_event.is_set():
            raise OpenClawRefused("stopped")

    def _record(self, action, program_id, payload):
        self.db.record_audit(
            action,
            "program",
            program_id,
            json.dumps(payload, ensure_ascii=False, sort_keys=True),
        )

    # ----------------------------------------------------- التعافي الذكي
    def _backoff(self, attempt, reason, url=""):
        """ينتظر انتظاراً تصاعدياً محدوداً قبل إعادة المحاولة ويسجّله.

        يفحص إشارة الإيقاف الطارئ قبل الانتظار فلا تُستأنف إعادة المحاولة بعد
        تفعيله.
        """
        self._assert_running()
        delay = min(BACKOFF_BASE_SECONDS * (2 ** (attempt - 1)), BACKOFF_MAX_SECONDS)
        if self.mission is not None:
            self.mission.note_action(
                "backoff", url, outcome="{}:{}s".format(reason, round(delay, 2))
            )
        self.sleeper(delay)

    def _fetch(self, plan, step_id, url, program_id):
        """يقرأ صفحة مع تعافٍ ذكي: إعادة محاولة للأخطاء والحواجز العابرة فقط.

        أي حاجز صارم (CAPTCHA/WAF/المصادقة/حظر) يوقف فوراً بلا أي محاولة تجاوز.
        """
        attempt = 0
        while True:
            self._assert_running()
            attempt += 1
            try:
                fetched = self.reader(url)
            except (OSError, TimeoutError) as error:
                if attempt > self.max_retries:
                    self.approval_gate.set_step_state(
                        plan, step_id, "failed", str(error)
                    )
                    raise
                self._backoff(attempt, "transient_error", url)
                continue
            except Exception as error:
                self.approval_gate.set_step_state(plan, step_id, "failed", str(error))
                raise
            barrier = detect_barrier(
                html=getattr(fetched, "html", "") or "",
                text=getattr(fetched, "text", "") or "",
                title=getattr(fetched, "title", "") or "",
                status_line=getattr(fetched, "status_line", "") or "",
            )
            if barrier is None:
                return fetched
            if (
                barrier_severity(barrier["category"]) == "hard"
                or attempt > self.max_retries
            ):
                raise self._handle_barrier(plan, step_id, url, program_id, barrier)
            self._backoff(attempt, barrier["category"], url)

    # --------------------------------------------------------------- القراءة
    def read(self, plan, step_id, url, *, program_id, save_evidence=False):
        """قراءة صفحة واحدة داخل النطاق؛ تُسمح تلقائياً لأنها منخفضة المخاطر."""
        if not isinstance(step_id, str) or not step_id.strip():
            raise ValueError("معرّف الخطوة مطلوب.")
        normalized = normalize_url(url)
        self._assert_running()
        decision = self.assert_authorized(plan, normalized, program_id)
        self.approval_gate.set_step_state(plan, step_id, "running")
        fetched = self._fetch(plan, step_id, normalized, program_id)
        result = self._sanitize(fetched, normalized, program_id, plan)
        dom = self._analyze_dom(fetched, normalized)
        result["dom"] = _redact_dom(dom)
        if self.mission is not None:
            changed = self.mission.note_page(normalized, dom)
            result["structure_changed"] = changed
            result["mission_id"] = self.mission.mission_id
            if changed:
                self.mission.note_finding("structure_changed", normalized)
        if save_evidence:
            result["evidence_id"] = self.save_page_evidence(program_id, result)
        self.approval_gate.set_step_state(plan, step_id, "completed")
        self._record(
            "openclaw_read",
            program_id,
            {
                "plan_id": plan.plan_id,
                "step_id": step_id,
                "url": normalized,
                "scope_status": decision["status"],
                "links_allowed": len(result["allowed_links"]),
                "links_blocked": len(result["blocked_links"]),
                "secret_findings": len(result["secret_findings"]),
                "requests_made": 1,
            },
        )
        result["plan_id"] = plan.plan_id
        result["step_id"] = step_id
        return result

    def _handle_barrier(self, plan, step_id, url, program_id, barrier):
        """يوقف الخطوة عند حاجز أمني ويسجّله ويعيد الاستثناء المناسب."""
        self.approval_gate.set_step_state(
            plan,
            step_id,
            "stopped",
            "توقف عند حاجز أمني ({}): يتطلب تدخلاً بشرياً.".format(
                barrier["category"]
            ),
        )
        if self.mission is not None:
            self.mission.note_barrier(barrier["category"], url)
        self._record(
            "openclaw_barrier",
            program_id,
            {
                "plan_id": plan.plan_id,
                "step_id": step_id,
                "url": url,
                "category": barrier["category"],
                "source": barrier["source"],
            },
        )
        return BarrierDetected(barrier["category"], url=url)

    # ------------------------------------------------------------------ النقر
    def click(
        self,
        plan,
        step_id,
        from_url,
        target,
        *,
        program_id,
        by="text",
        save_evidence=False,
    ):
        """ينقّر رابطاً في صفحة بعد استخراجه من DOM ثم يتنقّل إليه قراءةً.

        النقر هنا تنقّل قراءة فقط داخل النطاق (بلا أي إدخال أو إرسال)؛ أي عنصر
        ذو أثر خارجي يبقى على مسار ``act`` بموافقة بشرية مستقلة.
        """
        if not isinstance(target, str) or not target.strip():
            raise ValueError("هدف النقر مطلوب.")
        if by not in ("text", "href"):
            raise ValueError("طريقة تحديد الهدف غير مدعومة.")
        normalized = normalize_url(from_url)
        self._assert_running()
        self.assert_authorized(plan, normalized, program_id)
        self.approval_gate.set_step_state(plan, step_id, "running")
        fetched = self._fetch(plan, step_id, normalized, program_id)
        dom = self._analyze_dom(fetched, normalized)
        link = find_link(dom, **{by: target})
        if link is None:
            self.approval_gate.set_step_state(
                plan,
                step_id,
                "failed",
                "هدف النقر غير موجود في الصفحة.",
            )
            raise OpenClawRefused("target_not_found", normalized)
        destination = (link.get("href") or "").strip()
        if not destination:
            raise OpenClawRefused("target_not_navigable", normalized)
        try:
            page = self.read(
                plan,
                step_id,
                destination,
                program_id=program_id,
                save_evidence=save_evidence,
            )
        except OutOfScopeRefused as error:
            self.approval_gate.set_step_state(plan, step_id, "stopped", error.reason)
            raise
        page["clicked_target"] = {
            "text": link.get("text", ""),
            "href": destination,
            "by": by,
        }
        self._record(
            "openclaw_click",
            program_id,
            {
                "plan_id": plan.plan_id,
                "step_id": step_id,
                "from_url": normalized,
                "by": by,
                "target": target,
                "destination": destination,
            },
        )
        if self.mission is not None:
            self.mission.note_action("click", destination)
        return page

    def _analyze_dom(self, fetched, requested_url):
        """يبني نموذج عناصر الصفحة من HTML الخام (بلا شبكة)."""
        html = getattr(fetched, "html", "") or ""
        base = getattr(fetched, "final_url", "") or requested_url
        return self.dom_extractor(html, base)

    def _sanitize(self, fetched, requested_url, program_id, plan):
        text = getattr(fetched, "text", "") or ""
        title = getattr(fetched, "title", "") or ""
        raw_links = tuple(getattr(fetched, "links", ()) or ())
        findings = secret_hits(text) + secret_hits(title)
        allowed, blocked = self._partition_links(raw_links, program_id, plan)
        return {
            "url": requested_url,
            "final_url": getattr(fetched, "final_url", requested_url),
            "title": redact_text(title),
            "text": redact_text(text)[:MAX_TEXT_CHARS],
            "allowed_links": allowed,
            "blocked_links": blocked,
            "secret_findings": findings,
            "technique_class": "openclaw-read",
            "impact": "read_only",
            "requests_made": 1,
            "created_at": _now(),
        }

    def _partition_links(self, links, program_id, plan):
        allowed = []
        blocked = []
        for link in links[:MAX_LINKS_PER_PAGE]:
            try:
                normalized = normalize_url(link)
                self.assert_authorized(plan, normalized, program_id)
            except (OpenClawRefused, ApprovalRefused):
                blocked.append(str(link))
                continue
            allowed.append(normalized)
        return allowed, blocked

    def save_page_evidence(self, program_id, page):
        """يحفظ نسخة منقّحة من نص الصفحة كدليل محلي ببصمة SHA-256."""
        handle = tempfile.NamedTemporaryFile(
            "w",
            suffix=".txt",
            delete=False,
            encoding="utf-8",
            newline="\n",
        )
        try:
            with handle:
                handle.write(
                    "{}\n{}\n\n{}".format(
                        page.get("title", ""),
                        page.get("final_url", page.get("url", "")),
                        page.get("text", ""),
                    )
                )
            return self.db.add_evidence(
                program_id,
                "openclaw_page",
                Path(handle.name),
                "OpenClaw read-only page capture",
            )
        finally:
            try:
                Path(handle.name).unlink(missing_ok=True)
            except OSError:
                pass

    # ------------------------------------------------------------- الاستكشاف
    def crawl(self, plan, step_id, start_url, *, program_id, max_pages=None):
        """يتابع مسارات الاستكشاف داخل النطاق ويتوقف فور خروج الوجهة عن النطاق."""
        limit = min(int(max_pages or self.max_pages), MAX_PAGES_PER_SESSION)
        if limit < 1:
            raise ValueError("عدد الصفحات يجب أن يكون موجباً.")
        pending = [normalize_url(start_url)]
        queued = set(pending)
        visited = set()
        pages = []
        halted = None
        while pending and len(visited) < limit:
            self._assert_running()
            url = pending.pop(0)
            if url in visited:
                continue
            try:
                page = self.read(plan, step_id, url, program_id=program_id)
            except OutOfScopeRefused as error:
                halted = {"url": url, "reason": error.reason}
                break
            visited.add(url)
            pages.append(
                {
                    "url": page["url"],
                    "title": page["title"],
                    "text_excerpt": page["text"][:2000],
                    "links_allowed": len(page["allowed_links"]),
                    "links_blocked": len(page["blocked_links"]),
                    "secret_findings": len(page["secret_findings"]),
                }
            )
            for link in page["allowed_links"]:
                if link not in visited and link not in queued:
                    queued.add(link)
                    pending.append(link)
        return {
            "program_id": program_id,
            "plan_id": getattr(plan, "plan_id", ""),
            "step_id": step_id,
            "pages": pages,
            "pages_visited": len(pages),
            "pages_queued": len(queued),
            "halted": halted,
            "technique_class": "openclaw-read",
            "impact": "read_only",
            "requests_made": len(pages),
            "created_at": _now(),
        }

    # ----------------------------------------------------- الإجراءات الخارجية
    def act(
        self,
        plan,
        step_id,
        action,
        url,
        *,
        program_id,
        fields=None,
        human_approved=False,
    ):
        """إجراء ذو أثر خارجي؛ يتطلب موافقة بشرية مستقلّة وإعلاناً صريحاً في الخطة."""
        if action in FORBIDDEN_ACTIONS:
            raise OpenClawRefused("action_forbidden:{}".format(action))
        if action not in EXTERNAL_ACTIONS:
            raise OpenClawRefused("action_not_registered:{}".format(action))
        if action in CREDENTIAL_ACTIONS:
            raise OpenClawRefused("credentials_forbidden:{}".format(action))
        normalized = normalize_url(url)
        self._assert_running()
        decision = self.assert_authorized(plan, normalized, program_id)
        step = next((item for item in plan.steps if item.id == step_id), None)
        if step is None:
            raise ValueError("الخطوة غير موجودة في الخطة.")
        if step.impact.value != "state_changing" or not step.sends_data_externally:
            raise OpenClawRefused("plan_must_declare_external_impact", normalized)
        cleaned = validate_fields(fields)
        if human_approved is not True:
            self.approval_gate.set_step_state(
                plan,
                step_id,
                "awaiting_approval",
                "يلزم موافقة بشرية مستقلّة قبل الإجراء الخارجي",
            )
            raise ActionRequiresApproval(
                "external_action_requires_independent_approval",
                normalized,
            )
        self.approval_gate.set_step_state(plan, step_id, "running")
        try:
            outcome = self.transport(normalized, cleaned)
        except Exception as error:
            self.approval_gate.set_step_state(plan, step_id, "failed", str(error))
            raise
        self.approval_gate.set_step_state(plan, step_id, "completed")
        result = {
            "action": action,
            "url": normalized,
            "program_id": program_id,
            "plan_id": plan.plan_id,
            "step_id": step_id,
            "fields_sent": sorted(cleaned),
            "human_approved": True,
            "impact": "state_changing",
            "technique_class": "openclaw-external",
            "scope_status": decision["status"],
            "outcome": outcome,
            "created_at": _now(),
        }
        self._record(
            "openclaw_external_action",
            program_id,
            {
                "plan_id": plan.plan_id,
                "step_id": step_id,
                "action": action,
                "url": normalized,
                "fields_sent": sorted(cleaned),
                "scope_status": decision["status"],
                "requests_made": 1,
            },
        )
        if self.mission is not None:
            self.mission.note_action(action, normalized)
        return result
