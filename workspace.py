import html
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

from keyring.errors import KeyringError
from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, QTimer, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.ai_gateway import AIGateway, ModelRouter
from core.nlp_orchestrator import NLPOrchestrator
from core.nubl_motion_indicator import NublMotionIndicator
from core.policy_engine import (
    AUTOMATION_MODES,
    PolicyEngine,
    PolicyError,
)
from dataset_exporter import redact_text
from orchestrator import Orchestrator
from page_reader import capture_policy_page
from tool_registry import ToolRegistry


def display_error(parent, error):
    QMessageBox.critical(parent, "تعذر إكمال العملية", str(error))


def _normalize_command(command):
    normalized = " ".join(command.casefold().split())
    return re.sub(r"[\u064B-\u065F\u0670]", "", normalized)


def create_table(headers):
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    table.setAlternatingRowColors(True)
    table.horizontalHeader().setStretchLastSection(True)
    table.setSortingEnabled(True)
    return table


def fill_table(table, rows, columns):
    table.setSortingEnabled(False)
    table.setRowCount(len(rows))
    for row_index, row in enumerate(rows):
        for column_index, field in enumerate(columns):
            value = row.get(field, "")
            item = QTableWidgetItem("" if value is None else str(value))
            if field == "id":
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            table.setItem(row_index, column_index, item)
    table.setSortingEnabled(True)


def fill_programs(combo, db, include_empty=False):
    combo.clear()
    if include_empty:
        combo.addItem("اختر برنامجاً", None)
    for program in db.programs():
        combo.addItem(program["name"], program["id"])


def form_dialog(parent, title):
    dialog = QDialog(parent)
    dialog.setWindowTitle(title)
    layout = QFormLayout(dialog)
    buttons = QDialogButtonBox(
        QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
    )
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    layout.addRow(buttons)
    return dialog, layout


class DashboardPage(QWidget):
    def __init__(self, db):
        super().__init__()
        self.db = db
        layout = QVBoxLayout(self)
        title = QLabel("مختبر نبل")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        self.summary = QLabel()
        self.summary.setObjectName("infoCard")
        layout.addWidget(self.summary)
        layout.addWidget(QLabel(
            "تُحفظ البيانات والأدلة محلياً. لا ينفذ التطبيق فحصاً نشطاً أو "
            "تصفحاً آلياً. قرارات النطاق والنتائج تبقى للمراجعة البشرية."
        ))
        layout.addStretch()
        self.refresh()

    def refresh(self):
        counts = self.db.counts()
        self.summary.setText(
            "قاعدة البيانات: {}\n"
            "البرامج: {} | السياسات المحفوظة: {}\n"
            "الأصول المسجلة: {} | الأدلة: {} | النتائج النهائية: {}\n"
            "نتائج أولية محجورة: {} | تحليلات محلية محفوظة: {}\n"
            "المهام الخلفية: لا توجد".format(
                self.db.path,
                counts["programs"],
                counts["policies"],
                counts["assets"],
                counts["evidence"],
                counts["findings"],
                counts["pending_findings"],
                counts["analysis_artifacts"],
            )
        )


class PageReadSignals(QObject):
    completed = Signal(object, str)


class PageReadWorker(QRunnable):
    def __init__(self, url):
        super().__init__()
        self.url = url
        self.stop_event = threading.Event()
        self.signals = PageReadSignals()

    def run(self):
        try:
            capture = capture_policy_page(self.url)
        except (RuntimeError, ValueError, OSError) as error:
            self.signals.completed.emit(None, str(error))
            return
        if self.stop_event.is_set():
            self.signals.completed.emit(None, "أُوقفت قراءة الصفحة.")
            return
        self.signals.completed.emit(capture, "")


class IntegritySignals(QObject):
    completed = Signal(object)


class IntegrityCheckWorker(QRunnable):
    def __init__(self, db):
        super().__init__()
        self.db = db
        self.signals = IntegritySignals()

    def run(self):
        try:
            result = {
                "database": self.db.verify_database(),
                "audit": self.db.verify_audit_chain(),
                "evidence": self.db.verify_evidence(),
                "error": "",
            }
        except (OSError, sqlite3.Error, ValueError) as error:
            result = {"error": str(error)}
        self.signals.completed.emit(result)


def run_local_command(db, command, stop_event, approved=False):
    normalized = _normalize_command(command)
    if stop_event.is_set():
        return "أُوقفت المهمة قبل التنفيذ."
    program_listing = any(
        phrase in normalized
        for phrase in ("اعرض البرامج", "قائمة البرامج", "برامجي")
    )
    if not db.programs() and not program_listing:
        if is_local_command(command):
            return (
                "لا يوجد برنامج مكافآت مرتبط حالياً. "
                "افتح «البرامج والسياسات» وأضف اسم البرنامج ورابط السياسة، "
                "ثم احفظ سياسة الاختبار والنطاقات المسموحة والمستثناة. "
                "لن تُنفذ أي فحص قبل حفظ التفويض والموافقة."
            )
    if "خطة المراجعة المحلية" in normalized or "جهز خطة محلية" in normalized:
        from core.runner.plan_composer import LocalPlanComposer

        program_id = _select_program_for_command(db, command)
        plan = LocalPlanComposer().compose(db, program_id)
        return json.dumps(plan, ensure_ascii=False, indent=2)
    if "افحص التناقض" in normalized or "حلل التناقضات" in normalized:
        program_id = _select_program_for_command(db, command)
        from core.agents.contradiction_agent import PolicyContradictionAgent

        result = PolicyContradictionAgent().analyze_program(db, program_id)
        return json.dumps(result, ensure_ascii=False, indent=2)
    requests_quarantine = any(phrase in normalized for phrase in (
        "صف المكرر",
        "صفي المكرر",
        "احجر النتائج المستوردة المكررة",
    ))
    if not requests_quarantine and any(phrase in normalized for phrase in (
        "راجع النتائج المحجورة",
        "اعرض النتائج المحجورة",
    )):
        program_id = _select_program_for_command(db, command)
        rows = db.pending_findings(program_id=program_id, limit=500)
        if not rows:
            return "لا توجد نتائج محجورة لهذا البرنامج."
        return "النتائج المحجورة (لا تعني نتائج مؤكدة):\n" + "\n".join(
            "- #{} {} — {} — ثقة {:.2f} — {}".format(
                item["id"],
                item["title"],
                item["status"],
                item["confidence_score"],
                item["location"] or "بلا موقع",
            )
            for item in rows
        )
    if any(phrase in normalized for phrase in (
        "صف المكرر",
        "صفي المكرر",
        "احجر النتائج المستوردة المكررة",
    )):
        if not approved:
            raise PermissionError("يتطلب فرز النتائج المحجورة موافقة بشرية.")
        program_id = _select_program_for_command(db, command)
        db.record_audit(
            "human_local_action_approval",
            "pending_findings",
            program_id,
            json.dumps({
                "approved": True,
                "action": "quarantine_imported_findings",
            }, sort_keys=True),
        )
        from core.agents.dedup_verifier import PendingFindingVerifier

        result = PendingFindingVerifier().quarantine_program_imports(
            db,
            program_id,
        )
        return json.dumps(result, ensure_ascii=False, indent=2)
    if "اربط سلاسل النتائج" in normalized or "صغ سلاسل النتائج" in normalized:
        program_id = _select_program_for_command(db, command)
        from core.agents.chain_report_agent import FindingChainReportAgent

        result = FindingChainReportAgent().draft_program_chains(db, program_id)
        return result["markdown"]
    if "رق النتيجة المحجورة" in normalized or "رقي النتيجة المحجورة" in normalized:
        if not approved:
            raise PermissionError("تتطلب ترقية النتيجة المحجورة موافقة بشرية.")
        pending_id = _parse_pending_id(command)
        db.record_audit(
            "human_local_action_approval",
            "pending_finding",
            pending_id,
            json.dumps({
                "approved": True,
                "action": "promote_to_candidate",
            }, sort_keys=True),
        )
        result = db.promote_pending_finding(
            pending_id,
            human_approved=True,
        )
        return json.dumps(result, ensure_ascii=False, indent=2)
    if "حلل السياسة" in normalized or "راجع السياسة" in normalized:
        from core.agents.planner import PolicyPlanner

        planner = PolicyPlanner(db)
        program_id = planner.select_program_for_command(command)
        return planner.format_plan(planner.create_review_plan(program_id))
    if "راجع النطاق" in normalized or "تحقق من النطاق" in normalized:
        match = re.search(r"https?://[^\s<>\"']+", command, re.IGNORECASE)
        if match is None:
            return "أضف رابط HTTP/HTTPS محفوظاً لمراجعته دون اتصال."
        url = match.group(0).rstrip(".,;:!?)]}")
        program_id = _select_program_for_command(db, command)
        from core.agents.scope_guard import PolicyScopeGuard

        result = PolicyScopeGuard().check_url(program_id, url, db)
        return json.dumps(result, ensure_ascii=False, indent=2)
    if "صغ تقرير" in normalized or "مسودة تقرير" in normalized:
        program_id = _select_program_for_command(db, command)
        from core.agents.report_synthesizer import LocalReportSynthesizer

        return LocalReportSynthesizer().draft_program_report(
            db, program_id
        )["markdown"]
    if "اعرض الاستيرادات" in normalized or "الملفات المستوردة" in normalized:
        rows = db.scan_imports()
        if not rows:
            return "لا توجد ملفات تحليل مستوردة."
        return "الاستيرادات المحلية:\n" + "\n".join(
            "- #{} {} — {} — {} سجلاً — SHA-256 {}".format(
                item["id"],
                item["source_filename"],
                item["program_name"],
                item["records_count"],
                item["source_sha256"],
            )
            for item in rows[:50]
        )
    if "اعرض سجلات الاستيراد" in normalized:
        rows = db.scan_import_records()
        if not rows:
            return "لا توجد سجلات استيراد محفوظة."
        return "سجلات مستوردة غير مؤكدة:\n" + "\n".join(
            "- #{} {} — {} — {} — ثقة {} — نطاق {}".format(
                item["record_id"],
                item.get("title", "نتيجة مستوردة"),
                item.get("location") or "لا يوجد موقع",
                "مكرر" if item["duplicate"] else "غير مكرر",
                item.get("confidence", "low"),
                (item.get("scope_assessment") or {}).get(
                    "status", "not_assessed"
                ),
            )
            for item in rows[:100]
        )
    if any(phrase in normalized for phrase in ("اعرض البرامج", "قائمة البرامج", "برامجي")):
        rows = db.programs()
        if not rows:
            return "لا توجد برامج محفوظة بعد."
        return "البرامج المحفوظة:\n" + "\n".join(
            "- {}{}".format(
                item["name"],
                " — {}".format(item["platform"]) if item["platform"] else "",
            )
            for item in rows[:100]
        )
    if any(phrase in normalized for phrase in ("اعرض النطاق", "الأصول", "الاصول")):
        rows = db.assets()
        if not rows:
            return "لا توجد أصول مسجلة."
        return "الأصول المسجلة (حالة توثيقية وليست تصريحاً):\n" + "\n".join(
            "- {} — {} — {}".format(item["value"], item["status"], item["program_name"])
            for item in rows[:100]
        )
    if any(phrase in normalized for phrase in ("اعرض الأدلة", "الأدلة المحفوظة")):
        rows = db.evidence()
        if not rows:
            return "لا توجد أدلة محفوظة."
        return "الأدلة المحفوظة:\n" + "\n".join(
            "- {} — SHA-256 {} — {}".format(
                item["file_name"], item["sha256"], item["program_name"]
            )
            for item in rows[:100]
        )
    if any(phrase in normalized for phrase in ("اعرض النتائج", "النتائج المحفوظة")):
        rows = db.findings()
        if not rows:
            return "لا توجد نتائج محفوظة."
        return "النتائج المسجلة يدوياً:\n" + "\n".join(
            "- {} — {} — {} — {}".format(
                item["title"], item["status"], item["confidence"], item["program_name"]
            )
            for item in rows[:100]
        )
    if stop_event.is_set():
        return "أُوقفت المهمة قبل عرض النتائج."
    return (
        "لا أستطيع تنفيذ هذا الأمر تلقائياً بعد. أستطيع حالياً البحث في "
        "البرامج أو الأصول أو الأدلة أو النتائج والاستيرادات المحفوظة. استخدم الاختصارات "
        "للوظائف المتقدمة؛ لا تُنفّذ أوامر Shell أو Python."
    )


def _select_program_for_command(db, command):
    programs = db.programs()
    matches = [
        item["id"] for item in programs
        if item["name"].casefold() in command.casefold()
    ]
    if len(matches) == 1:
        return matches[0]
    if len(programs) == 1:
        return programs[0]["id"]
    if not programs:
        raise ValueError("لا توجد برامج محفوظة.")
    raise ValueError("اذكر اسم البرنامج المحفوظ لتحديده.")


def _parse_pending_id(command):
    match = re.search(
        r"(?:رقم|#)\s*([0-9٠-٩۰-۹]+)",
        command,
    )
    if match is None:
        raise ValueError("اذكر رقم النتيجة المحجورة المطلوب مراجعتها.")
    digits = match.group(1).translate(str.maketrans(
        "٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹",
        "01234567890123456789",
    ))
    pending_id = int(digits)
    if pending_id < 1:
        raise ValueError("رقم النتيجة المحجورة غير صالح.")
    return pending_id


def is_local_command(command):
    normalized = _normalize_command(command)
    supported_phrases = (
        "خطة المراجعة المحلية",
        "جهز خطة محلية",
        "حلل السياسة",
        "راجع السياسة",
        "اعرض البرامج",
        "قائمة البرامج",
        "برامجي",
        "اعرض النطاق",
        "الأصول",
        "الاصول",
        "اعرض الأدلة",
        "الأدلة المحفوظة",
        "اعرض النتائج",
        "النتائج المحفوظة",
        "راجع النطاق",
        "تحقق من النطاق",
        "صغ تقرير",
        "مسودة تقرير",
        "اعرض الاستيرادات",
        "الملفات المستوردة",
        "اعرض سجلات الاستيراد",
        "افحص التناقض",
        "حلل التناقضات",
        "راجع النتائج المحجورة",
        "اعرض النتائج المحجورة",
        "صف المكرر",
        "صفي المكرر",
        "احجر النتائج المستوردة المكررة",
        "اربط سلاسل النتائج",
        "صغ سلاسل النتائج",
        "رق النتيجة المحجورة",
        "رقي النتيجة المحجورة",
    )
    return any(phrase in normalized for phrase in supported_phrases)


class ConversationSignals(QObject):
    completed = Signal(int, object, str)
    progress = Signal(str)
    activity = Signal(str)
    tool_approval_requested = Signal(object)


class ConversationWorker(QRunnable):
    def __init__(
        self,
        db,
        conversation_id,
        command,
        stop_event,
        local_approved=False,
    ):
        super().__init__()
        self.db = db
        self.conversation_id = conversation_id
        self.command = command
        self.stop_event = stop_event
        self.local_approved = local_approved
        self.run_id = None
        self.signals = ConversationSignals()

    def _set_activity(self, state):
        self.signals.activity.emit(state)

    def run(self):
        try:
            self.signals.progress.emit("يفهم الطلب ويحدد المهمة المناسبة...")
            answer = self._run_command()
        except Exception as error:
            if self.run_id is not None:
                try:
                    self.db.update_run(self.run_id, "failed", str(error))
                except (OSError, sqlite3.Error, ValueError) as persist_error:
                    error = RuntimeError(
                        "{} تعذر حفظ حالة الفشل: {}".format(error, persist_error)
                    )
            self._set_activity("error")
            self.signals.completed.emit(self.conversation_id, None, str(error))
            return
        self.signals.completed.emit(self.conversation_id, answer, "")

    def _run_command(self):
        if self.stop_event.is_set():
            self._set_activity("idle")
            return "أُوقفت المهمة قبل التنفيذ."
        if is_local_command(self.command):
            self._set_activity("analyzing")
            try:
                answer = run_local_command(
                    self.db,
                    self.command,
                    self.stop_event,
                    approved=self.local_approved,
                )
            except Exception:
                self._set_activity("error")
                raise
            self._set_activity(
                "idle" if self.stop_event.is_set() else "success"
            )
            return answer

        from PySide6.QtCore import QSettings

        settings = QSettings("Nubl", "Nubl")
        route = ModelRouter().resolve(
            self.command,
            settings,
            self._get_provider_api_key,
        )
        if route is None:
            self._set_activity("idle")
            return (
                "لم يُرسل الأمر إلى أي مزود. فعّل مزوداً، واختر نموذجاً، "
                "واسمح له بنوع المهمة من إعدادات AI Providers."
            )
        provider = route.provider
        model = route.model
        from core.cost_guard import (
            DailyCostLimitExceeded,
            enforce_daily_limit,
            estimate_cost,
        )

        daily_limit = settings.value(
            "providers/{}/daily_limit".format(provider.lower()),
            0.0,
            type=float,
        )
        try:
            enforce_daily_limit(self.db, provider, daily_limit)
        except DailyCostLimitExceeded as error:
            self._set_activity("idle")
            return str(error)

        registry = ToolRegistry()
        registry.bind_database(self.db)
        from core.agents.model_enrichment import AgentModelEnricher

        model_enricher = AgentModelEnricher(
            settings,
            self._get_provider_api_key,
        )
        registry.configure_model_enrichment(
            model_enricher.enrich
        )
        from core.runner.active_checks import ActiveSafeRunner
        from core.runner.capability_store import CapabilityStore
        from core.runner.plan_approval import PlanApprovalGate
        from core.runner.state_change import StateChangeRunner

        capability_store = CapabilityStore(self.db)
        state_change_gate = PlanApprovalGate(self.db)
        approval_state = {"active_safe_approved": False}
        orchestrator = Orchestrator(
            self.db,
            registry,
            self.stop_event,
            human_approval=(
                lambda action, scope, reason: approval_state[
                    "active_safe_approved"
                ]
            ),
            active_runner=ActiveSafeRunner(self.db, capability_store),
            state_change_runner=StateChangeRunner(
                self.db,
                capability_store,
                state_change_gate,
            ),
        )
        run_id = orchestrator.plan(
            self.conversation_id,
            route.task_type,
            self.command,
            provider,
            model,
        )
        self.run_id = run_id
        self.db.update_run(run_id, "running")
        gateway = AIGateway(provider, model, route.api_key)
        history = [
            {"role": item["role"], "content": item["content"]}
            for item in self.db.conversation_messages(self.conversation_id)
            if item.get("role") in {"user", "assistant"} and item.get("content")
        ][-20:]
        if (
            not history
            or history[-1]["role"] != "user"
            or history[-1]["content"] != self.command
        ):
            history.append({"role": "user", "content": self.command})
        messages = [
            {
                "role": "system",
                "content": (
                    "أنت مساعد محلي لبيانات Bug Bounty. لا تنفذ Python أو Shell. "
                    "لا تستنتج أن أصل داخله النطاق أو أن النتيجة مؤكدة. "
                    "استخدم Tool Registry فقط للأدوات المتاحة. أجب بالعربية "
                    "وقم بتقسيم الخطوات المعتمدة بوضوح. استخدم وكلاء النطاق "
                    "والتناقض والحجر والتقارير على بيانات SQLite المحلية فقط؛ "
                    "لا تصف أي مرشح بأنه ثغرة مؤكدة ولا تتجاوز موافقة المستخدم. "
                    "لأمر فحص التناقض استخدم analyze_policy_contradictions؛ "
                    "لمراجعة المحجور أو التكرار استخدم list_pending_findings "
                    "وquarantine_imported_findings عند طلب الفرز؛ لصياغة سلسلة "
                    "استخدم draft_finding_chains. لا تستخدم "
                    "promote_pending_finding إلا إذا ذكر المستخدم رقم النتيجة "
                    "المحجورة صراحة؛ الترقية تبقى candidate غير مؤكدة وتتطلب "
                    "بطاقة موافقة بشرية. لا تطلب ai_enrichment نيابة عن المستخدم؛ "
                    "اختيار مربع الموافقة المنفصل وحده يسمح بإثراء النموذج. "
                    "للفحص النشط الآمن غير التدخّلي على أصل داخل النطاق استخدم "
                    "check_security_headers أو check_tls_config أو "
                    "check_dns_records فقط عند طلب المستخدم الصريح؛ وهي تتطلب "
                    "تصريحاً موقّعاً صادراً مسبقاً من صفحة «فحص نشط آمن» "
                    "وموافقة بشرية، ولا تكرر الفحص ولا تستخدم أصولاً أخرى."
                ),
            },
            *history,
        ]
        try:
            self._set_activity("thinking")
            response = gateway.chat(messages, registry.definitions())
        except Exception as error:
            self.db.update_run(run_id, "failed", str(error))
            self._set_activity("error")
            raise

        self._set_activity("analyzing")
        nlp = NLPOrchestrator()
        prepared_calls, tool_results = nlp.prepare_tool_calls(
            response.tool_calls,
            registry,
        )
        approval_approved = None
        if prepared_calls:
            enrichment_routes = {}
            for call in prepared_calls:
                task_type = {
                    "analyze_policy_contradictions": "hypothesis_suggestions",
                    "draft_finding_chains": "report_drafts",
                }.get(call["name"])
                if task_type is None:
                    continue
                try:
                    enrichment_routes[call["name"]] = (
                        model_enricher.preview_route(task_type)
                    )
                except (KeyringError, OSError, RuntimeError, ValueError):
                    enrichment_routes[call["name"]] = None
            pending = {
                "calls": prepared_calls,
                "approved": False,
                "event": threading.Event(),
                "ai_enrichment_routes": enrichment_routes,
                "user_command": self.command,
            }
            self._set_activity("waiting_approval")
            self.signals.tool_approval_requested.emit(pending)
            deadline = time.monotonic() + 120
            while not pending["event"].wait(0.1):
                if self.stop_event.is_set() or time.monotonic() >= deadline:
                    break
            approved = (
                pending["event"].is_set()
                and pending["approved"]
                and not self.stop_event.is_set()
            )
            approval_state["active_safe_approved"] = approved
            approval_approved = approved
            self.db.record_audit(
                "human_tool_approval",
                "run",
                run_id,
                json.dumps(
                    {
                        "approved": approved,
                        "ai_enrichment_approved": bool(
                            pending.get("ai_enrichment_approved", False)
                        ),
                        "ai_enrichment_routes": pending.get(
                            "ai_enrichment_routes",
                            {},
                        ),
                        "tools": [call["name"] for call in prepared_calls],
                        "network_requests_made": 0,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            )
            if approved:
                self.signals.progress.emit("ينفذ الأدوات المحلية الموافق عليها...")
                self._set_activity("executing")
                try:
                    tool_results.extend(
                        nlp.execute_approved(
                            run_id,
                            prepared_calls,
                            orchestrator,
                            approved=True,
                        )
                    )
                except Exception as error:
                    self.db.update_run(run_id, "failed", str(error))
                    self._set_activity("error")
                    raise
            else:
                reason = (
                    "أُلغيت المهمة."
                    if self.stop_event.is_set()
                    else "انتهت مهلة الموافقة أو رُفض الطلب؛ لم تُنفذ الأدوات."
                )
                tool_results.extend(
                    {"tool": call["name"], "error": reason}
                    for call in prepared_calls
                )

        self.db.record_model_interaction(
            run_id,
            provider,
            model,
            {"messages": messages},
            {"text": response.text, "tool_results": tool_results},
            response.tool_calls,
            cost_estimate=estimate_cost(provider, getattr(response, "usage", {})),
        )
        execution_errors = [
            item
            for item in tool_results
            if isinstance(item, dict) and item.get("error")
        ]
        if self.stop_event.is_set():
            self.db.update_run(run_id, "cancelled", "إيقاف المستخدم.")
            self._set_activity("idle")
        elif approval_approved is False:
            self.db.update_run(run_id, "cancelled", "رُفضت موافقة المستخدم.")
            self._set_activity("idle")
        elif execution_errors:
            error_text = "; ".join(
                str(item.get("error", "")) for item in execution_errors
            )
            self.db.update_run(run_id, "failed", error_text)
            self._set_activity("error")
        else:
            self.db.update_run(run_id, "completed")
            self._set_activity("success")
        answer = response.text.strip()
        if tool_results:
            answer += "\n\nنتائج الأدوات:\n" + "\n".join(
                "- {}: {}".format(
                    item.get("tool", "استدعاء غير صالح"),
                    item.get("result") if "result" in item else item.get("error"),
                )
                for item in tool_results
            )
        return answer or "اكتملت المهمة دون نص إضافي من النموذج."

    @staticmethod
    def _get_provider_api_key(provider):
        if os.name != "nt":
            raise RuntimeError(
                "المزودات السحابية تتطلب Windows Credential Manager."
            )
        try:
            import keyring
            from keyring.backends.Windows import WinVaultKeyring

            keyring.set_keyring(WinVaultKeyring())
            return keyring.get_password("Nubl", provider) or ""
        except (ImportError, KeyringError, RuntimeError) as error:
            raise RuntimeError(
                "تعذر الوصول إلى مفتاح {} في Windows Credential Manager.".format(
                    provider
                )
            ) from error


class ConversationPage(QWidget):
    def __init__(self, db, open_advanced_page, emergency_stop=None):
        super().__init__()
        self.db = db
        self.open_advanced_page = open_advanced_page
        self.emergency_stop = emergency_stop
        self.active_event = None
        self.active_worker = None
        self.pending_approval = None
        self.current_conversation_id = None
        self._ensure_conversation()
        if self.emergency_stop is not None:
            self.emergency_stop.register("conversation", self.cancel_active_task)

        layout = QVBoxLayout(self)
        heading = QHBoxLayout()
        title = QLabel("محادثة نُبل")
        title.setObjectName("pageTitle")
        heading.addWidget(title)
        self.history = QComboBox()
        self.history.setMinimumWidth(210)
        self.history.currentIndexChanged.connect(self.load_selected_conversation)
        heading.addWidget(self.history)
        new_button = QPushButton("محادثة جديدة")
        new_button.clicked.connect(self.new_conversation)
        heading.addWidget(new_button)
        heading.addStretch()
        layout.addLayout(heading)

        self.status = QLabel(
            "جاهز — الأدوات المحلية تعمل على البيانات المحفوظة؛ مزود AI اختياري."
        )
        self.status.setObjectName("infoCard")
        layout.addWidget(self.status)
        activity_row = QHBoxLayout()
        self.activity_indicator = NublMotionIndicator(size=42, fps=18)
        activity_row.addWidget(self.activity_indicator)
        self.activity_state_label = QLabel("جاهز")
        self.activity_state_label.setObjectName("taskProgressLabel")
        activity_row.addWidget(self.activity_state_label)
        activity_row.addStretch()
        layout.addLayout(activity_row)
        self.task_progress_label = QLabel("حالة المهمة: جاهز")
        layout.addWidget(self.task_progress_label)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        layout.addWidget(self.progress)
        self.approval_card = QFrame()
        self.approval_card.setObjectName("toolApprovalCard")
        approval_layout = QVBoxLayout(self.approval_card)
        self.approval_text = QLabel()
        self.approval_text.setWordWrap(True)
        self.approval_text.setTextFormat(Qt.TextFormat.PlainText)
        approval_layout.addWidget(self.approval_text)
        self.ai_enrichment_consent = QCheckBox(
            "أوافق على إرسال ملخصات مصنفة ومنقحة فقط إلى مزود AI المفعّل "
            "لإثراء التناقضات أو مسودة السلاسل."
        )
        self.ai_enrichment_consent.setVisible(False)
        approval_layout.addWidget(self.ai_enrichment_consent)
        approval_buttons = QHBoxLayout()
        self.approve_tools_button = QPushButton("موافقة وتنفيذ")
        self.approve_tools_button.clicked.connect(self._approve_tool_calls)
        self.cancel_tools_button = QPushButton("إلغاء")
        self.cancel_tools_button.clicked.connect(self._cancel_tool_calls)
        self.modify_tools_button = QPushButton("تعديل الخطة")
        self.modify_tools_button.clicked.connect(self._modify_tool_plan)
        approval_buttons.addWidget(self.approve_tools_button)
        approval_buttons.addWidget(self.cancel_tools_button)
        approval_buttons.addWidget(self.modify_tools_button)
        approval_buttons.addStretch()
        approval_layout.addLayout(approval_buttons)
        self.approval_card.setVisible(False)
        layout.addWidget(self.approval_card)
        self.transcript = QTextBrowser()
        self.transcript.setOpenExternalLinks(False)
        self.transcript.setPlaceholderText("ستظهر رسائلك والنتائج هنا.")
        layout.addWidget(self.transcript, 1)

        quick_actions = QHBoxLayout()
        quick_actions.addWidget(QLabel("أوامر سريعة:"))
        prompt_actions = (
            ("البرامج", "اعرض البرامج"),
            ("النطاق", "اعرض النطاق"),
            ("النتائج المحجورة", "راجع النتائج المحجورة"),
            ("التناقضات", "حلل التناقضات بين السياسة والمسارات"),
            ("خطة مراجعة محلية", "جهز خطة المراجعة المحلية"),
        )
        for label, command in prompt_actions:
            button = QPushButton(label)
            button.setObjectName("quickActionButton")
            button.clicked.connect(
                lambda _checked=False, prompt=command: self._submit_quick_command(
                    prompt
                )
            )
            quick_actions.addWidget(button)
        import_button = QPushButton("استيراد HAR/JS")
        import_button.setObjectName("quickActionButton")
        import_button.clicked.connect(
            lambda: self.open_advanced_page(14)
        )
        quick_actions.addWidget(import_button)
        active_check_button = QPushButton("فحص آمن")
        active_check_button.setObjectName("quickActionButton")
        active_check_button.clicked.connect(
            lambda: self.open_advanced_page(16)
        )
        quick_actions.addWidget(active_check_button)
        add_program_button = QPushButton("إضافة برنامج")
        add_program_button.setObjectName("quickActionButton")
        add_program_button.clicked.connect(
            lambda: self.open_advanced_page(2)
        )
        quick_actions.addWidget(add_program_button)
        quick_actions.addStretch()
        layout.addLayout(quick_actions)
        layout.addWidget(QLabel(
            "الأوامر السريعة تعمل على السجلات والملفات المحلية؛ لا تبدأ فحصاً على الأهداف."
        ))

        composer = QHBoxLayout()
        self.input = QTextEdit()
        self.input.setPlaceholderText(
            "اكتب أمراً بالعربية، مثل: افحص التناقض مع السياسة أو راجع "
            "النتائج المحجورة أو اربط سلاسل النتائج"
        )
        self.input.setMinimumHeight(78)
        self.input.setMaximumHeight(130)
        self.input.setAcceptRichText(False)
        composer.addWidget(self.input, 1)
        controls = QVBoxLayout()
        self.send_button = QPushButton("إرسال")
        self.send_button.clicked.connect(self.send_message)
        self.stop_button = QPushButton("إيقاف")
        self.stop_button.setObjectName("stopButton")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop_task)
        controls.addWidget(self.send_button)
        controls.addWidget(self.stop_button)
        controls.addStretch()
        composer.addLayout(controls)
        layout.addLayout(composer)
        QShortcut(QKeySequence("Ctrl+Return"), self, activated=self.send_message)
        self.refresh()

    def _ensure_conversation(self):
        conversations = self.db.conversations()
        if conversations:
            self.current_conversation_id = conversations[0]["id"]
        else:
            self.current_conversation_id = self.db.create_conversation()

    def refresh(self):
        self._ensure_conversation()
        if not self.db.programs():
            self.status.setText(
                "لا يوجد برنامج مكافآت مرتبط. أضف برنامجاً وسياسة ونطاقاً "
                "من زر «إضافة برنامج» قبل طلب أي فحص."
            )
        selected_id = self.current_conversation_id
        self.history.blockSignals(True)
        self.history.clear()
        for conversation in self.db.conversations():
            label = conversation["title"]
            self.history.addItem(label, conversation["id"])
        selected = self.history.findData(selected_id)
        if selected >= 0:
            self.history.setCurrentIndex(selected)
        self.history.blockSignals(False)
        self._render_messages()

    def _render_messages(self):
        messages = self.db.conversation_messages(self.current_conversation_id)
        rows = []
        labels = {
            "user": "أنت",
            "assistant": "نُبل",
            "system": "النظام",
            "tool": "أداة",
        }
        for message in messages:
            content = html.escape(message["content"]).replace("\n", "<br>")
            rows.append(
                "<p><b>{}</b><br>{}</p>".format(
                    labels.get(message["role"], "رسالة"), content
                )
            )
        self.transcript.setHtml(
            "<html><body>{}</body></html>".format("".join(rows))
        )
        self.transcript.verticalScrollBar().setValue(
            self.transcript.verticalScrollBar().maximum()
        )

    def load_selected_conversation(self, _index):
        selected_id = self.history.currentData()
        if selected_id is None:
            return
        self.current_conversation_id = selected_id
        self._render_messages()

    def new_conversation(self):
        try:
            self.current_conversation_id = self.db.create_conversation()
        except (sqlite3.Error, ValueError, OSError) as error:
            display_error(self, error)
            return
        self.refresh()
        self.input.setFocus()

    def _submit_quick_command(self, command):
        if self.active_event is not None:
            return
        self.input.setPlainText(command)
        self.send_message()

    def set_task_progress(self, percent, state_text):
        bounded = max(0, min(100, int(percent)))
        self.progress.setRange(0, 100)
        self.progress.setValue(bounded)
        self.task_progress_label.setText(
            "حالة المهمة: {} — {}%".format(state_text, bounded)
        )

    def handle_worker_progress(self, message):
        self.status.setText(message)
        if "يفهم" in message:
            self.set_task_progress(15, "Running")
        elif "ينفذ" in message:
            self.set_task_progress(65, "Running")
        elif "موافقتك" in message:
            self.set_task_progress(45, "AwaitingApproval")

    def handle_worker_activity(self, state):
        labels = {
            "idle": "جاهز",
            "thinking": "يفكر",
            "analyzing": "يحلل",
            "executing": "ينفذ",
            "waiting_approval": "ينتظر الموافقة",
            "success": "اكتمل بنجاح",
            "error": "تعذر إكمال المهمة",
        }
        self.activity_indicator.set_state(state)
        self.activity_state_label.setText(labels.get(state, "حالة غير معروفة"))

    def send_message(self):
        if self.active_event is not None:
            return
        if self.emergency_stop is not None and self.emergency_stop.is_stopped():
            QMessageBox.warning(
                self,
                "الإيقاف الطارئ مُفعَّل",
                "أوقف الإيقاف الطارئ كل المهام ومنع بدء عمليات جديدة. "
                "أعد التفعيل قبل إرسال مهمة جديدة.",
            )
            return
        command = self.input.toPlainText().strip()
        if not command:
            return
        normalized = _normalize_command(command)
        local_approved = False
        if "حلل السياسة" in normalized or "راجع السياسة" in normalized:
            from core.agents.planner import PolicyPlanner

            try:
                planner = PolicyPlanner(self.db)
                program_id = planner.select_program_for_command(command)
                plan = planner.create_review_plan(program_id)
            except (sqlite3.Error, ValueError) as error:
                QMessageBox.information(self, "تعذر إعداد الخطة", str(error))
                return
            confirmation = QMessageBox.question(
                self,
                "خطة مراجعة السياسة",
                planner.format_plan(plan) + "\n\nتنفيذ التحليل المحلي الآن؟",
            )
            if confirmation != QMessageBox.StandardButton.Yes:
                self.status.setText("لم يبدأ التحليل؛ لم تُرسل أي طلبات.")
                return
        if any(phrase in normalized for phrase in (
            "صف المكرر",
            "صفي المكرر",
            "احجر النتائج المستوردة المكررة",
        )):
            confirmation = QMessageBox.question(
                self,
                "موافقة على فرز النتائج",
                "سيُحلل الاستيراد المحلي ويُضيف سجلات غير مؤكدة إلى حجر "
                "pending_findings. لن تُنشأ نتائج نهائية أو طلبات شبكة. "
                "هل توافق؟",
            )
            if confirmation != QMessageBox.StandardButton.Yes:
                self.status.setText("أُلغي الفرز؛ لم تُغيّر قاعدة البيانات.")
                return
            local_approved = True
        if "رق النتيجة المحجورة" in normalized or "رقي النتيجة المحجورة" in normalized:
            try:
                pending_id = _parse_pending_id(command)
            except ValueError as error:
                QMessageBox.information(self, "رقم مطلوب", str(error))
                return
            confirmation = QMessageBox.question(
                self,
                "موافقة صريحة على الترقية",
                "سيُضاف السجل المحجور رقم {} إلى النتائج كمرشح candidate "
                "غير مؤكد، إذا بقي pending وكان مرجعه داخل النطاق المسجل. "
                "لن يصبح verified ولن تُرسل طلبات إلى الهدف. هل توافق؟"
                .format(pending_id),
            )
            if confirmation != QMessageBox.StandardButton.Yes:
                self.status.setText("أُلغيت الترقية؛ لم تُغيّر قاعدة البيانات.")
                return
            local_approved = True
        conversation_id = self.current_conversation_id
        try:
            self.db.add_message(conversation_id, "user", command)
        except (sqlite3.Error, ValueError, OSError) as error:
            display_error(self, error)
            return
        self.input.clear()
        self._render_messages()
        self.status.setText("جارٍ البحث في السجلات المحلية...")
        self.set_task_progress(10, "Running")
        self.send_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.active_event = threading.Event()
        worker = ConversationWorker(
            self.db,
            conversation_id,
            command,
            self.active_event,
            local_approved=local_approved,
        )
        worker.signals.completed.connect(self.command_finished)
        worker.signals.progress.connect(self.handle_worker_progress)
        worker.signals.activity.connect(self.handle_worker_activity)
        worker.signals.tool_approval_requested.connect(
            self.request_tool_approval
        )
        self.active_worker = worker
        self.progress.setVisible(True)
        QThreadPool.globalInstance().start(worker)

    def request_tool_approval(self, request):
        self.pending_approval = request
        self.ai_enrichment_consent.setChecked(False)
        ai_tool_names = {
            "analyze_policy_contradictions",
            "draft_finding_chains",
        }
        has_ai_tools = any(
            call["name"] in ai_tool_names
            for call in request["calls"]
        )
        promotes_finding = any(
            call["name"] == "promote_pending_finding"
            for call in request["calls"]
        )
        self.ai_enrichment_consent.setVisible(has_ai_tools)
        if has_ai_tools:
            routes = [
                route
                for route in request.get("ai_enrichment_routes", {}).values()
                if isinstance(route, dict)
                and isinstance(route.get("provider"), str)
                and isinstance(route.get("model"), str)
            ]
            route_labels = sorted({
                "{} ({})".format(item["provider"], item["model"])
                for item in routes
            })
            if route_labels:
                self.ai_enrichment_consent.setText(
                    "أوافق على إرسال الملخصات المصنفة والمنقحة فقط إلى: "
                    + "، ".join(route_labels)
                    + "."
                )
            else:
                self.ai_enrichment_consent.setText(
                    "لا يوجد حالياً مزود مفعّل لهذه المهمة؛ سيعمل التحليل "
                    "القواعدي المحلي فقط ولن يُرسل ملخص إثراء."
                )
                self.ai_enrichment_consent.setEnabled(False)
        else:
            self.ai_enrichment_consent.setEnabled(True)
            self.ai_enrichment_consent.setText(
                "أوافق على إرسال ملخصات مصنفة ومنقحة فقط إلى مزود AI المفعّل "
                "لإثراء التناقضات أو مسودة السلاسل."
            )
        details = []
        for call in request["calls"]:
            arguments = redact_text(
                json.dumps(call["arguments"], ensure_ascii=False)
            )
            details.append(
                "{}\n{}\n{}".format(
                    call["name"],
                    call["description"],
                    arguments[:1_000],
                )
            )
        changes = (
            "قد تتغير قاعدة SQLite المحلية: "
            "سيُضاف سجل محجور أو مرشح غير مؤكد فقط."
            if any(
                call["name"] in {
                    "quarantine_imported_findings",
                    "promote_pending_finding",
                }
                for call in request["calls"]
            )
            else "لا يُتوقع تغيير السجلات؛ ستُقرأ أو تُحلل بيانات محلية."
        )
        if promotes_finding:
            explanation = (
                "الموافقة ستضيف السجل المحدد إلى النتائج كمرشح candidate غير "
                "مؤكد، بعد التحقق من بقائه pending ومطابقته لنطاق مسجل. لن "
                "تُرقّيه إلى verified ولن تُرسل طلبات إلى الهدف."
            )
        else:
            explanation = (
                "طلب المساعد موافقتك على أدوات تعمل على البيانات المحلية. "
                "قد تحفظ أداة الحجر نتائج أولية في SQLite. لن تُنفذ الأدوات "
                "قبل اختيارك، ولا ترسل طلبات إلى الأهداف."
            )
        self.approval_text.setText(
            "{}\n\nالنطاق: قاعدة SQLite والملفات المحلية فقط."
            "\nالطلبات إلى الأهداف: 0."
            "\nالتغييرات المتوقعة: {}"
            "\nمهلة الموافقة: 120 ثانية؛ أي تعديل يتطلب خطة وموافقة جديدتين."
            "\n\n{}".format(
                explanation,
                changes,
                "\n\n".join(details),
            )
        )
        self.approval_card.setVisible(True)
        self.progress.setVisible(False)
        self.status.setText(
            "ينتظر موافقتك على إجراء محلي؛ راجع تأثيره قبل التنفيذ."
        )
        self.set_task_progress(45, "AwaitingApproval")
        self.handle_worker_activity("waiting_approval")

    def _approve_tool_calls(self):
        if self.pending_approval is None:
            return
        self.pending_approval["approved"] = True
        enrichment_approved = not self.ai_enrichment_consent.isHidden() and (
            self.ai_enrichment_consent.isChecked()
        )
        self.pending_approval["ai_enrichment_approved"] = enrichment_approved
        for call in self.pending_approval["calls"]:
            if call["name"] in {
                "analyze_policy_contradictions",
                "draft_finding_chains",
            }:
                call["arguments"]["ai_enrichment"] = enrichment_approved
        self.pending_approval["event"].set()
        self.handle_worker_activity("executing")
        self.ai_enrichment_consent.setVisible(False)
        self.approval_card.setVisible(False)
        self.progress.setVisible(True)
        self.status.setText("تمت الموافقة؛ يجري تنفيذ الأدوات المحلية.")
        self.set_task_progress(65, "Running")
        self.pending_approval = None

    def _cancel_tool_calls(self):
        if self.pending_approval is None:
            return
        self.pending_approval["approved"] = False
        self.pending_approval["event"].set()
        self.handle_worker_activity("idle")
        self.ai_enrichment_consent.setVisible(False)
        self.approval_card.setVisible(False)
        self.status.setText("أُلغي تنفيذ الأدوات.")
        self.set_task_progress(0, "Rejected")
        self.pending_approval = None

    def _modify_tool_plan(self):
        if self.pending_approval is None:
            return
        request = self.pending_approval
        request["approved"] = False
        request["event"].set()
        self.handle_worker_activity("idle")
        self.pending_approval = None
        self.approval_card.setVisible(False)
        self.ai_enrichment_consent.setVisible(False)
        self.input.setPlainText(request.get("user_command", ""))
        self.input.setFocus()
        self.status.setText(
            "أُلغيت الخطة السابقة. عدّل الطلب وأرسله مجدداً؛ ستلزم موافقة جديدة."
        )
        self.set_task_progress(0, "EditRequested")

    def stop_task(self):
        if self.active_event is None:
            return
        self.active_event.set()
        if self.pending_approval is not None:
            self.pending_approval["approved"] = False
            self.pending_approval["event"].set()
            self.pending_approval = None
            self.approval_card.setVisible(False)
            self.ai_enrichment_consent.setVisible(False)
        self.stop_button.setEnabled(False)
        self.status.setText("طُلب إيقاف المهمة؛ يجري إلغاء عرض النتيجة.")
        self.set_task_progress(0, "Cancelled")

    def cancel_active_task(self):
        """إجراء إلغاء يستدعيه الإيقاف الطارئ، دون رفع خطأ عند غياب مهمة نشطة."""
        self.stop_task()
        if self.active_event is None:
            self.status.setText("لا توجد مهمة محادثة نشطة لإيقافها.")

    def command_finished(self, conversation_id, answer, error):
        if self.pending_approval is not None:
            self.pending_approval["approved"] = False
            self.pending_approval["event"].set()
            self.pending_approval = None
        self.approval_card.setVisible(False)
        self.ai_enrichment_consent.setVisible(False)
        self.progress.setVisible(False)
        self.active_event = None
        self.active_worker = None
        self.send_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        if error:
            self.handle_worker_activity("error")
            self.status.setText("تعذر إكمال الأمر.")
            self.set_task_progress(100, "Failed")
            QMessageBox.warning(self, "تعذر تنفيذ الأمر", error)
            answer = "تعذر إكمال الأمر؛ لم تُحفظ نتيجة تنفيذ."
        else:
            self.status.setText("اكتملت المهمة.")
            self.set_task_progress(100, "Completed")
        try:
            self.db.add_message(conversation_id, "assistant", answer)
        except (sqlite3.Error, ValueError, OSError) as save_error:
            display_error(self, save_error)
            return
        if self.current_conversation_id == conversation_id:
            self._render_messages()
        self.history.blockSignals(True)
        self.refresh()
        self.history.blockSignals(False)


class BrowserAssistantPage(QWidget):
    def __init__(self, db, on_change, emergency_stop=None):
        super().__init__()
        self.db = db
        self.on_change = on_change
        self.emergency_stop = emergency_stop
        self.capture = None
        self.capture_program_id = None
        self.capture_requested_url = None
        self.worker = None
        if self.emergency_stop is not None:
            self.emergency_stop.register("page_reader", self.cancel_active_read)
        layout = QVBoxLayout(self)
        title = QLabel("قارئ السياسات (Playwright)")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        layout.addWidget(QLabel(
            "قراءة يدوية لصفحة عامة فقط. جلسة مؤقتة بلا تسجيل دخول أو نقر "
            "أو إرسال نماذج؛ يسمح بطلبات GET العامة فقط."
        ))
        self.program = QComboBox()
        fill_programs(self.program, self.db, include_empty=True)
        self.url = QLineEdit()
        self.url.setPlaceholderText("https://example.org/program-policy")
        self.url.textChanged.connect(self.invalidate_capture)
        self.program.currentIndexChanged.connect(self.program_changed)
        self.read_button = QPushButton("قراءة الصفحة")
        self.read_button.clicked.connect(self.read_page)
        self.save_button = QPushButton("حفظ نص السياسة ولقطة الشاشة")
        self.save_button.setEnabled(False)
        self.save_button.clicked.connect(self.save_capture)
        row = QHBoxLayout()
        row.addWidget(self.program)
        row.addWidget(self.url, 1)
        row.addWidget(self.read_button)
        layout.addLayout(row)
        layout.addWidget(self.save_button, alignment=Qt.AlignmentFlag.AlignLeft)
        self.status = QLabel("لا توجد صفحة مقروءة.")
        layout.addWidget(self.status)
        self.preview = QTextEdit()
        self.preview.setReadOnly(True)
        layout.addWidget(self.preview)
        self.refresh()

    def refresh(self):
        current_program = self.program.currentData()
        current_url = self.url.text()
        self.program.blockSignals(True)
        fill_programs(self.program, self.db, include_empty=True)
        if current_program is not None:
            index = self.program.findData(current_program)
            if index >= 0:
                self.program.setCurrentIndex(index)
        self.program.blockSignals(False)
        self.url.setText(current_url)

    def stop_task(self):
        if self.worker is not None:
            self.worker.stop_event.set()
            self.status.setText("طُلب إيقاف قراءة الصفحة.")

    def cancel_active_read(self):
        self.stop_task()

    def program_changed(self, index):
        self.load_program_url(index)
        if self.capture_program_id is not None and self.program.currentData() != self.capture_program_id:
            self.capture = None
            self.capture_program_id = None
            self.save_button.setEnabled(False)
            self.status.setText("تغير البرنامج؛ أعد قراءة الصفحة قبل الحفظ.")

    def invalidate_capture(self, _text=None):
        if self.capture is not None:
            self.capture = None
            self.capture_program_id = None
            self.capture_requested_url = None
            self.save_button.setEnabled(False)
            self.status.setText("تغير الرابط؛ أعد قراءة الصفحة قبل الحفظ.")

    def load_program_url(self, _index=None):
        program_id = self.program.currentData()
        program = next((p for p in self.db.programs() if p["id"] == program_id), None)
        self.url.setText(program["policy_url"] if program else "")

    def read_page(self):
        if self.emergency_stop is not None and self.emergency_stop.is_stopped():
            QMessageBox.warning(
                self,
                "الإيقاف الطارئ مُفعَّل",
                "أوقف الإيقاف الطارئ عمليات القراءة ومنع بدء عمليات جديدة. "
                "أعد التفعيل قبل القراءة.",
            )
            return
        program_id = self.program.currentData()
        url = self.url.text().strip()
        if program_id is None:
            QMessageBox.information(self, "اختر برنامجاً", "أضف برنامجاً أولاً.")
            return
        if not url:
            QMessageBox.warning(self, "الرابط مطلوب", "أدخل رابط صفحة السياسة.")
            return
        confirmation = QMessageBox.question(
            self,
            "تأكيد القراءة",
            "سيُفتح الرابط في متصفح مؤقت دون تسجيل دخول. ستُرفض الطلبات "
            "غير العامة أو غير GET. هل تريد المتابعة؟",
        )
        if confirmation != QMessageBox.StandardButton.Yes:
            return
        try:
            self.db.record_audit(
                "read_public_policy", "browser", program_id, "manual read-only GET"
            )
        except sqlite3.Error as error:
            display_error(self, error)
            return
        self.capture = None
        self.capture_program_id = program_id
        self.capture_requested_url = url
        self.save_button.setEnabled(False)
        self.read_button.setEnabled(False)
        self.status.setText("جارٍ التحقق وقراءة الصفحة...")
        self.preview.clear()
        self.worker = PageReadWorker(url)
        self.worker.signals.completed.connect(self.read_finished)
        QThreadPool.globalInstance().start(self.worker)
        self.on_change()

    def read_finished(self, capture, error):
        self.read_button.setEnabled(True)
        self.worker = None
        if error:
            self.capture_program_id = None
            self.capture_requested_url = None
            self.status.setText("تعذر قراءة الصفحة.")
            QMessageBox.warning(self, "فشل قراءة السياسة", error)
            return
        if (
            self.program.currentData() != self.capture_program_id
            or self.url.text().strip() != self.capture_requested_url
        ):
            self.capture_program_id = None
            self.capture_requested_url = None
            self.status.setText("تغير البرنامج أو الرابط أثناء القراءة؛ أعد المحاولة.")
            return
        self.capture = capture
        self.status.setText("تمت القراءة: {}".format(capture.title or capture.final_url))
        from recon_adapters import PolicyRangeAdapter

        candidates = PolicyRangeAdapter().extract(capture.text)
        preview = [
            capture.text,
            "",
            "---",
            "نطاقات مرشحة للمراجعة اليدوية فقط:",
            ", ".join(candidates["domains"]) or "لم يُعثر على نطاقات",
            "استثناءات مرشحة:",
            ", ".join(candidates["excluded"]) or "لم يُعثر على استثناءات",
            "لم يتم فحص أي أصل مستخرج.",
        ]
        self.preview.setPlainText("\n".join(preview))
        self.save_button.setEnabled(True)

    def save_capture(self):
        if self.capture is None:
            return
        program_id = self.program.currentData()
        if program_id is None or program_id != self.capture_program_id:
            QMessageBox.warning(self, "البرنامج تغيّر", "أعد قراءة الصفحة للبرنامج المحدد.")
            return
        try:
            from urllib.parse import urlsplit, urlunsplit

            parsed = urlsplit(self.capture.final_url)
            source_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
            self.db.add_policy_capture(
                program_id, source_url, self.capture.text, self.capture.screenshot
            )
        except (ValueError, sqlite3.Error, OSError) as error:
            display_error(self, error)
            return
        self.status.setText("حُفظ نص السياسة ولقطة الشاشة محلياً.")
        self.capture = None
        self.capture_program_id = None
        self.capture_requested_url = None
        self.save_button.setEnabled(False)
        self.on_change()


class ProgramsPage(QWidget):
    def __init__(self, db, on_change):
        super().__init__()
        self.db = db
        self.on_change = on_change
        layout = QVBoxLayout(self)
        title = QLabel("البرامج والسياسات")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        actions = QHBoxLayout()
        add_button = QPushButton("إضافة برنامج")
        policy_button = QPushButton("حفظ نسخة سياسة")
        add_button.clicked.connect(self.add_program)
        policy_button.clicked.connect(self.add_policy)
        actions.addWidget(add_button)
        actions.addWidget(policy_button)
        actions.addStretch()
        layout.addLayout(actions)
        self.program_table = create_table(["ID", "البرنامج", "المنصة", "رابط السياسة", "أُضيف"])
        layout.addWidget(self.program_table)

        diff_row = QHBoxLayout()
        self.diff_program = QComboBox()
        diff_button = QPushButton("مقارنة آخر نسختين")
        diff_button.clicked.connect(self.show_diff)
        diff_row.addWidget(QLabel("مقارنة السياسات:"))
        diff_row.addWidget(self.diff_program)
        diff_row.addWidget(diff_button)
        layout.addLayout(diff_row)
        self.diff_result = QTextEdit()
        self.diff_result.setReadOnly(True)
        self.diff_result.setMaximumHeight(150)
        self.diff_result.setPlaceholderText("ستظهر مقارنة النسخ هنا.")
        layout.addWidget(self.diff_result)
        self.refresh()

    def refresh(self):
        programs = self.db.programs()
        fill_table(self.program_table, programs, ["id", "name", "platform", "policy_url", "created_at"])
        fill_programs(self.diff_program, self.db, include_empty=True)

    def add_program(self):
        dialog, form = form_dialog(self, "إضافة برنامج")
        name = QLineEdit()
        name.setPlaceholderText("اسم المشروع أو المختبر")
        platform = QLineEdit()
        platform.setPlaceholderText("HackerOne / Bugcrowd / مختبر محلي")
        policy_url = QLineEdit()
        policy_url.setPlaceholderText("https://...")
        notes = QTextEdit()
        notes.setPlaceholderText("أدخل التفويض والنطاق والملاحظات الأساسية.")
        form.insertRow(0, "اسم البرنامج", name)
        form.insertRow(1, "المنصة", platform)
        form.insertRow(2, "رابط السياسة", policy_url)
        form.insertRow(3, "ملاحظات", notes)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        if not name.text().strip():
            QMessageBox.warning(
                self,
                "اسم البرنامج مطلوب",
                "أدخل اسمًا للبرنامج قبل الحفظ.",
            )
            return
        try:
            self.db.add_program(name.text(), platform.text(), policy_url.text(), notes.toPlainText())
        except (ValueError, sqlite3.Error, OSError) as error:
            display_error(self, error)
            return
        self.on_change()

    def add_policy(self):
        programs = self.db.programs()
        if not programs:
            QMessageBox.information(self, "لا توجد برامج", "أضف برنامجاً أولاً.")
            return
        dialog, form = form_dialog(self, "حفظ نسخة سياسة")
        program = QComboBox()
        fill_programs(program, self.db)
        source = QLineEdit()
        source.setPlaceholderText("رابط الصفحة المصدر")
        content = QTextEdit()
        content.setPlaceholderText("الصق نص السياسة المراد حفظ نسختها.")
        form.insertRow(0, "البرنامج", program)
        form.insertRow(1, "رابط المصدر", source)
        form.insertRow(2, "نص السياسة", content)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            self.db.add_policy(program.currentData(), source.text(), content.toPlainText())
        except (ValueError, sqlite3.Error, OSError) as error:
            display_error(self, error)
            return
        self.on_change()

    def show_diff(self):
        program_id = self.diff_program.currentData()
        if program_id is None:
            return
        self.diff_result.setPlainText(self.db.policy_diff(program_id))


class ScopePage(QWidget):
    STATUS_VALUES = (
        ("قيد المراجعة", "review"),
        ("داخل النطاق (حسب السياسة)", "in_scope"),
        ("خارج النطاق", "out_of_scope"),
    )

    def __init__(self, db, on_change):
        super().__init__()
        self.db = db
        self.on_change = on_change
        layout = QVBoxLayout(self)
        title = QLabel("سجل النطاق")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        layout.addWidget(QLabel(
            "هذا سجل توثيقي فقط؛ لا يسمح بتشغيل فحص أو إرسال طلبات إلى الأصول."
        ))
        self.program = QComboBox()
        fill_programs(self.program, self.db, include_empty=True)
        add_button = QPushButton("تسجيل أصل")
        add_button.clicked.connect(self.add_asset)
        status_button = QPushButton("تحديث حالة الأصل المحدد")
        status_button.clicked.connect(self.update_selected_status)
        row = QHBoxLayout()
        row.addWidget(self.program)
        row.addWidget(add_button)
        row.addWidget(status_button)
        row.addStretch()
        layout.addLayout(row)
        self.table = create_table(
            ["ID", "البرنامج", "النوع", "الأصل", "الحالة", "المصدر", "ملاحظات"]
        )
        layout.addWidget(self.table)
        self.refresh()

    def refresh(self):
        fill_programs(self.program, self.db, include_empty=True)
        fill_table(
            self.table,
            self.db.assets(),
            ["id", "program_name", "kind", "value", "status", "source_url", "notes"],
        )

    def add_asset(self):
        program_id = self.program.currentData()
        if program_id is None:
            QMessageBox.information(self, "اختر برنامجاً", "أضف برنامجاً أولاً.")
            return
        dialog, form = form_dialog(self, "تسجيل أصل")
        kind = QComboBox()
        kind.addItems(["نطاق/Domain", "عنوان URL", "تطبيق", "مستودع", "أخرى"])
        value = QLineEdit()
        status = QComboBox()
        for label, code in self.STATUS_VALUES:
            status.addItem(label, code)
        source = QLineEdit()
        notes = QTextEdit()
        form.insertRow(0, "نوع الأصل", kind)
        form.insertRow(1, "الأصل", value)
        form.insertRow(2, "حالة المراجعة", status)
        form.insertRow(3, "رابط مصدر الإذن", source)
        form.insertRow(4, "ملاحظات", notes)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            self.db.add_asset(
                program_id, kind.currentText(), value.text(), status.currentData(),
                source.text(), notes.toPlainText(),
            )
        except (ValueError, sqlite3.Error, OSError) as error:
            display_error(self, error)
            return
        self.on_change()

    def update_selected_status(self):
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.information(self, "اختر أصلاً", "حدد صفاً من جدول الأصول أولاً.")
            return
        asset_id_item = self.table.item(row, 0)
        if asset_id_item is None:
            return
        asset_id = int(asset_id_item.text())
        labels = [label for label, _code in self.STATUS_VALUES]
        selected_label, accepted = QInputDialog.getItem(
            self, "تحديث حالة النطاق", "الحالة الجديدة:", labels, 0, False
        )
        if not accepted:
            return
        code = next(c for label, c in self.STATUS_VALUES if label == selected_label)
        try:
            self.db.update_asset_status(asset_id, code)
        except (ValueError, sqlite3.Error) as error:
            display_error(self, error)
            return
        self.on_change()


class ActiveSafePage(QWidget):
    CHECKS = (
        ("ترويسات أمان HTTP (طلب GET واحد)", "check_security_headers"),
        ("إعداد TLS (مصافحة موثوقة)", "check_tls_config"),
        ("سجلات DNS (استعلام محلي فقط)", "check_dns_records"),
    )
    GRANT_TTL_MINUTES = 30

    def __init__(self, db, on_change, emergency_stop=None):
        super().__init__()
        self.db = db
        self.on_change = on_change
        self.emergency_stop = emergency_stop
        from core.runner.active_checks import ActiveSafeRunner
        from core.runner.capability_store import CapabilityStore

        self.capability_store = CapabilityStore(db)
        self.runner = ActiveSafeRunner(db, self.capability_store)

        layout = QVBoxLayout(self)
        title = QLabel("فحص نشط آمن")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        notice = QLabel(
            "فحوصات غير تدخّلية على أصول داخل النطاق المسجل فقط: طلب GET واحد "
            "للترويسات، أو مصافحة TLS، أو استعلام DNS محلي. لا مصادقة ولا حمولات "
            "ولا تغيير حالة، مع تثبيت عنوان IP العام لمنع SSRF. كل ملاحظة تُحجر في "
            "النتائج الأولية pending_findings للمراجعة البشرية ولا تُثبت تلقائياً."
        )
        notice.setWordWrap(True)
        notice.setObjectName("infoCard")
        layout.addWidget(notice)

        form = QFormLayout()
        self.program = QComboBox()
        self.program.currentIndexChanged.connect(self.reload_assets)
        self.asset = QComboBox()
        self.check = QComboBox()
        for label, code in self.CHECKS:
            self.check.addItem(label, code)
        form.addRow("البرنامج", self.program)
        form.addRow("الأصل داخل النطاق", self.asset)
        form.addRow("نوع الفحص الآمن", self.check)
        layout.addLayout(form)

        actions = QHBoxLayout()
        self.issue_button = QPushButton("إصدار تصريح موقّع لهذا الأصل")
        self.issue_button.clicked.connect(self.issue_capability)
        self.run_button = QPushButton("تشغيل الفحص النشط الآمن")
        self.run_button.clicked.connect(self.run_check)
        actions.addWidget(self.issue_button)
        actions.addWidget(self.run_button)
        actions.addStretch()
        layout.addLayout(actions)

        layout.addWidget(QLabel("التصاريح الموقّعة المحفوظة:"))
        self.grants_table = create_table(
            ["ID", "الأصل", "الفئة", "جهة الإصدار", "ينتهي في"]
        )
        layout.addWidget(self.grants_table, 1)
        self.output = QTextEdit()
        self.output.setReadOnly(True)
        self.output.setPlaceholderText(
            "ستظهر هنا ملاحظات الفحص الآمن وأعداد النتائج المحجورة."
        )
        layout.addWidget(self.output)
        self.refresh()

    def refresh(self):
        selected = self.program.currentData()
        fill_programs(self.program, self.db, include_empty=True)
        if selected is not None:
            index = self.program.findData(selected)
            if index >= 0:
                self.program.blockSignals(True)
                self.program.setCurrentIndex(index)
                self.program.blockSignals(False)
        self.reload_assets()
        fill_table(
            self.grants_table,
            self.db.capability_grants(limit=100),
            ["id", "asset_pattern", "technique_class", "issued_by", "expires_at"],
        )

    def reload_assets(self):
        program_id = self.program.currentData()
        self.asset.clear()
        if program_id is None:
            return
        for row in self.db.assets():
            if row["program_id"] == program_id and row["status"] == "in_scope":
                self.asset.addItem(row["value"], row["value"])

    def _selection(self):
        return self.program.currentData(), (self.asset.currentData() or "")

    def issue_capability(self):
        from core.runner.capability_store import policy_snapshot_hash

        program_id, asset = self._selection()
        if program_id is None:
            QMessageBox.information(self, "اختر برنامجاً", "أضف برنامجاً أولاً.")
            return
        if not asset:
            QMessageBox.information(
                self,
                "اختر أصلاً",
                "لا يوجد أصل داخل النطاق لهذا البرنامج. سجّل أصلاً بحالة داخل النطاق أولاً.",
            )
            return
        confirmation = QMessageBox.question(
            self,
            "إصدار تصريح موقّع",
            "سيُصدر تصريح HMAC-SHA256 موقّع للفحص النشط الآمن على الأصل «{}» "
            "لمدة {} دقيقة بمعدل طلب واحد في الثانية.\n"
            "لا يُرسل التصريح أي طلب بنفسه. متابعة؟".format(
                asset,
                self.GRANT_TTL_MINUTES,
            ),
        )
        if confirmation != QMessageBox.StandardButton.Yes:
            return
        try:
            capability = self.capability_store.issue(
                program_id=program_id,
                asset=asset,
                policy_snapshot_hash=policy_snapshot_hash(self.db, program_id),
                ttl_minutes=self.GRANT_TTL_MINUTES,
            )
        except (ValueError, RuntimeError, OSError) as error:
            display_error(self, error)
            return
        self.refresh()
        QMessageBox.information(
            self,
            "تم الإصدار",
            "أُصدر تصريح موقّع صالح للأصل المحدد (المعرّف {}).".format(
                capability.id[:8]
            ),
        )

    def run_check(self):
        from core.runner.active_checks import quarantine_active_result

        if self.emergency_stop is not None and self.emergency_stop.is_stopped():
            QMessageBox.warning(
                self,
                "الإيقاف الطارئ مُفعَّل",
                "أوقف الإيقاف الطارئ الفحوص ومنع بدء عمليات جديدة. "
                "أعد التفعيل قبل تشغيل فحص.",
            )
            return
        program_id, asset = self._selection()
        if program_id is None or not asset:
            QMessageBox.information(
                self,
                "اختر برنامجاً وأصلاً",
                "حدّد برنامجاً وأصلاً داخل النطاق قبل تشغيل الفحص.",
            )
            return
        check_name = self.check.currentData()
        capability = self.runner.capability_for(program_id, asset)
        if capability is None:
            QMessageBox.warning(
                self,
                "لا يوجد تصريح صالح",
                "أصدر تصريحاً موقّعاً صالحاً لهذا الأصل قبل تشغيل الفحص الآمن.",
            )
            return
        confirmation = QMessageBox.question(
            self,
            "موافقة بشرية على فحص نشط آمن",
            "سيُنفّذ الآن «{}» على الأصل «{}» باتصال واحد غير تدخّلي، "
            "وستُحجر أي ملاحظات كنتائج أولية للمراجعة.\nهل توافق؟".format(
                self.check.currentText(),
                asset,
            ),
        )
        if confirmation != QMessageBox.StandardButton.Yes:
            return
        self.output.setPlainText("جارٍ تنفيذ الفحص الآمن...")
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            result = self.runner.run(capability, check_name)
            pending_ids = quarantine_active_result(self.db, program_id, result)
            self.db.record_audit(
                "active_safe_run",
                "capability",
                capability.id,
                json.dumps(
                    {
                        "check": check_name,
                        "asset": result.get("asset", ""),
                        "requests_made": result.get("requests_made", 0),
                        "pending_finding_ids": pending_ids,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            )
        except (PermissionError, ValueError, OSError, RuntimeError) as error:
            QApplication.restoreOverrideCursor()
            display_error(self, error)
            return
        QApplication.restoreOverrideCursor()
        self.output.setPlainText(self._format_result(result, pending_ids))
        self.refresh()
        self.on_change()

    def _format_result(self, result, pending_ids):
        lines = [
            "الفحص: {}".format(result.get("check", "")),
            "الأصل: {}".format(result.get("asset", "")),
            "الطلبات المنفذة: {}".format(result.get("requests_made", 0)),
            "معرّف التصريح: {}".format(result.get("capability_id", "")),
            "",
            "نتائج أولية محجورة للمراجعة: {}".format(len(pending_ids)),
        ]
        for finding in result.get("findings", ()):
            lines.append(
                "- [{}] {}".format(
                    finding.get("severity", ""),
                    finding.get("title", ""),
                )
            )
        observations = result.get("observations")
        if observations:
            lines.append("")
            lines.append(
                "ملاحظات الفحص: "
                + json.dumps(observations, ensure_ascii=False)[:1500]
            )
        return "\n".join(lines)


class EvidencePage(QWidget):
    EVIDENCE_TYPES = ["لقطة شاشة", "وثيقة سياسة", "ملاحظة", "أخرى"]

    def __init__(self, db, on_change):
        super().__init__()
        self.db = db
        self.on_change = on_change
        layout = QVBoxLayout(self)
        title = QLabel("الأدلة")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        layout.addWidget(QLabel(
            "تُنسخ الملفات محلياً ويُحسب SHA-256. لا ترفع Cookies أو رموز "
            "وصول أو بيانات شخصية؛ نقّح الملفات قبل استيرادها."
        ))
        row = QHBoxLayout()
        self.program = QComboBox()
        fill_programs(self.program, self.db, include_empty=True)
        add_button = QPushButton("استيراد ملف دليل")
        add_button.clicked.connect(self.import_evidence)
        row.addWidget(self.program)
        row.addWidget(add_button)
        row.addStretch()
        layout.addLayout(row)
        self.table = create_table(
            ["ID", "البرنامج", "النوع", "الملف", "SHA-256", "الحجم", "UTC"]
        )
        layout.addWidget(self.table)
        self.refresh()

    def refresh(self):
        fill_programs(self.program, self.db, include_empty=True)
        fill_table(
            self.table,
            self.db.evidence(),
            ["id", "program_name", "kind", "file_name", "sha256", "size_bytes", "created_at"],
        )

    def import_evidence(self):
        program_id = self.program.currentData()
        if program_id is None:
            QMessageBox.information(self, "اختر برنامجاً", "أضف برنامجاً أولاً.")
            return
        source, _selected_filter = QFileDialog.getOpenFileName(
            self,
            "اختيار ملف دليل",
            "",
            "ملفات مسموحة (*.png *.jpg *.jpeg *.txt *.pdf)",
        )
        if not source:
            return
        kind, accepted = QInputDialog.getItem(
            self, "نوع الدليل", "التصنيف:", self.EVIDENCE_TYPES, 0, False
        )
        if not accepted:
            return
        notes, accepted = QInputDialog.getText(self, "ملاحظات", "ملاحظة اختيارية:")
        if not accepted:
            return
        try:
            self.db.add_evidence(program_id, kind, source, notes)
        except (ValueError, sqlite3.Error, OSError) as error:
            display_error(self, error)
            return
        self.on_change()


class FindingsPage(QWidget):
    STATUS_VALUES = (
        ("مرشحة", "candidate"),
        ("تم التحقق يدوياً", "verified"),
        ("إيجابية كاذبة", "false_positive"),
        ("أُبلغ عنها", "reported"),
    )
    CONFIDENCE_VALUES = (("منخفض", "low"), ("متوسط", "medium"), ("مرتفع", "high"))
    SEVERITY_VALUES = (
        ("غير محددة", "unknown"),
        ("معلوماتية", "info"),
        ("منخفضة", "low"),
        ("متوسطة", "medium"),
        ("عالية", "high"),
        ("حرجة", "critical"),
    )

    def __init__(self, db, on_change):
        super().__init__()
        self.db = db
        self.on_change = on_change
        layout = QVBoxLayout(self)
        title = QLabel("النتائج")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        layout.addWidget(QLabel(
            "تُسجّل النتائج يدوياً ولا تُنشأ تلقائياً من AI أو من فحص آلي."
        ))
        actions = QHBoxLayout()
        add_button = QPushButton("إضافة نتيجة يدوية")
        add_button.clicked.connect(self.add_finding)
        status_button = QPushButton("تحديث حالة النتيجة المحددة")
        status_button.clicked.connect(self.update_selected_status)
        actions.addWidget(add_button)
        actions.addWidget(status_button)
        actions.addStretch()
        layout.addLayout(actions)
        self.table = create_table(
            [
                "ID",
                "البرنامج",
                "العنوان",
                "الحالة",
                "الثقة",
                "الخطورة",
                "مرجع النطاق",
                "الدليل",
                "أُضيف",
            ]
        )
        layout.addWidget(self.table)
        self.refresh()

    def refresh(self):
        fill_table(
            self.table,
            self.db.findings(),
            [
                "id",
                "program_name",
                "title",
                "status",
                "confidence",
                "severity",
                "scope_reference",
                "evidence_hash",
                "created_at",
            ],
        )

    def add_finding(self):
        programs = self.db.programs()
        if not programs:
            QMessageBox.information(self, "لا توجد برامج", "أضف برنامجاً أولاً.")
            return
        dialog, form = form_dialog(self, "إضافة نتيجة يدوية")
        program = QComboBox()
        fill_programs(program, self.db)
        title = QLineEdit()
        description = QTextEdit()
        status = QComboBox()
        for label, code in self.STATUS_VALUES:
            status.addItem(label, code)
        confidence = QComboBox()
        for label, code in self.CONFIDENCE_VALUES:
            confidence.addItem(label, code)
        severity = QComboBox()
        for label, code in self.SEVERITY_VALUES:
            severity.addItem(label, code)
        scope_reference = QLineEdit()
        scope_reference.setPlaceholderText(
            "https://app.example.org/path — يجب أن يطابق نطاقاً مسجلاً"
        )
        evidence = QComboBox()

        def load_evidence():
            evidence.clear()
            evidence.addItem("بدون دليل مرتبط", None)
            program_id = program.currentData()
            for item in self.db.evidence():
                if item["program_id"] == program_id:
                    evidence.addItem(
                        "{} — {}".format(item["file_name"], item["sha256"][:12]),
                        item["id"],
                    )

        load_evidence()
        program.currentIndexChanged.connect(load_evidence)
        form.insertRow(0, "البرنامج", program)
        form.insertRow(1, "العنوان", title)
        form.insertRow(2, "الوصف", description)
        form.insertRow(3, "الحالة", status)
        form.insertRow(4, "الثقة", confidence)
        form.insertRow(5, "الخطورة", severity)
        form.insertRow(6, "مرجع النطاق", scope_reference)
        form.insertRow(7, "الدليل", evidence)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            self.db.add_finding(
                program.currentData(), title.text(), description.toPlainText(),
                status.currentData(), confidence.currentData(), evidence.currentData(),
                severity=severity.currentData(),
                scope_reference=scope_reference.text().strip(),
            )
        except (ValueError, sqlite3.Error, OSError) as error:
            display_error(self, error)
            return
        self.on_change()

    def update_selected_status(self):
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.information(self, "اختر نتيجة", "حدد صفاً من جدول النتائج أولاً.")
            return
        finding_id_item = self.table.item(row, 0)
        if finding_id_item is None:
            return
        finding_id = int(finding_id_item.text())
        labels = [label for label, _code in self.STATUS_VALUES]
        selected_label, accepted = QInputDialog.getItem(
            self, "تحديث حالة النتيجة", "الحالة الجديدة:", labels, 0, False
        )
        if not accepted:
            return
        code = next(c for label, c in self.STATUS_VALUES if label == selected_label)
        try:
            self.db.update_finding_status(finding_id, code)
        except (ValueError, sqlite3.Error) as error:
            display_error(self, error)
            return
        self.on_change()


class AuditPage(QWidget):
    def __init__(self, db):
        super().__init__()
        self.db = db
        layout = QVBoxLayout(self)
        title = QLabel("سجل التدقيق")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        self.table = create_table(["ID", "UTC", "العملية", "الكيان", "المعرّف", "التفاصيل"])
        layout.addWidget(self.table)
        self.refresh()

    def refresh(self):
        fill_table(
            self.table,
            self.db.audit_entries(),
            ["id", "created_at", "action", "entity", "entity_id", "details"],
        )


class ReportsPage(QWidget):
    def __init__(self, db):
        super().__init__()
        self.db = db
        self.integrity_worker = None
        layout = QVBoxLayout(self)
        title = QLabel("التقارير والنسخ الاحتياطي")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        layout.addWidget(QLabel(
            "التقرير يلخص بياناتك المحلية ولا يثبت صحة النتائج أو وجود تصريح."
        ))
        self.program = QComboBox()
        fill_programs(self.program, self.db, include_empty=True)
        export_button = QPushButton("تصدير ملخص Markdown")
        export_button.clicked.connect(self.export_report)
        backup_button = QPushButton("نسخ احتياطي لقاعدة البيانات")
        backup_button.clicked.connect(self.backup_database)
        verify_backup_button = QPushButton("فحص ملف نسخة احتياطية")
        verify_backup_button.clicked.connect(self.verify_backup)
        restore_button = QPushButton("استعادة إلى مجلد جديد")
        restore_button.clicked.connect(self.restore_backup)
        self.integrity_button = QPushButton("فحص سلامة قاعدة البيانات والأدلة")
        self.integrity_button.clicked.connect(self.run_integrity_check)
        row = QHBoxLayout()
        row.addWidget(self.program)
        row.addWidget(export_button)
        row.addWidget(backup_button)
        row.addWidget(verify_backup_button)
        row.addWidget(restore_button)
        row.addStretch()
        layout.addLayout(row)
        layout.addWidget(self.integrity_button, alignment=Qt.AlignmentFlag.AlignLeft)
        self.integrity_status = QLabel(
            "تُفحص قاعدة البيانات وسلسلة التدقيق والأدلة عند بدء التطبيق ثم كل 24 ساعة."
        )
        layout.addWidget(self.integrity_status)
        layout.addWidget(QLabel("مكان قاعدة البيانات: {}".format(self.db.path)))
        layout.addStretch()
        self.integrity_timer = QTimer(self)
        self.integrity_timer.setInterval(24 * 60 * 60 * 1000)
        self.integrity_timer.timeout.connect(self.run_integrity_check)
        self.integrity_timer.start()
        QTimer.singleShot(1000, self.run_integrity_check)

    def refresh(self):
        fill_programs(self.program, self.db, include_empty=True)

    def export_report(self):
        program_id = self.program.currentData()
        if program_id is None:
            QMessageBox.information(self, "اختر برنامجاً", "أضف برنامجاً أولاً.")
            return
        path, _selected_filter = QFileDialog.getSaveFileName(
            self, "حفظ التقرير", "nubl-report.md", "Markdown (*.md)"
        )
        if not path:
            return
        try:
            Path(path).write_text(self.db.report(program_id), encoding="utf-8")
        except (ValueError, OSError, sqlite3.Error) as error:
            display_error(self, error)
            return
        QMessageBox.information(self, "تم التصدير", "تم حفظ التقرير.")

    def backup_database(self):
        path, _selected_filter = QFileDialog.getSaveFileName(
            self, "حفظ نسخة احتياطية", "nubl-backup.zip", "ZIP (*.zip)"
        )
        if not path:
            return
        if Path(path).resolve() == self.db.path.resolve():
            QMessageBox.warning(self, "مسار غير صالح", "اختر ملفاً مختلفاً عن قاعدة البيانات.")
            return
        try:
            self.db.backup_archive(path)
        except (ValueError, OSError, sqlite3.Error) as error:
            display_error(self, error)
            return
        QMessageBox.information(self, "تم النسخ", "تم إنشاء النسخة الاحتياطية.")

    def verify_backup(self):
        path, _selected_filter = QFileDialog.getOpenFileName(
            self, "اختيار نسخة احتياطية", "", "ZIP (*.zip)"
        )
        if not path:
            return
        try:
            result = self.db.verify_backup(path)
        except (ValueError, OSError, sqlite3.Error) as error:
            display_error(self, error)
            return
        QMessageBox.information(
            self, "فحص النسخة الاحتياطية", result["message"]
        )

    def restore_backup(self):
        path, _selected_filter = QFileDialog.getOpenFileName(
            self, "اختيار نسخة للاستعادة", "", "ZIP (*.zip)"
        )
        if not path:
            return
        parent = QFileDialog.getExistingDirectory(
            self, "اختيار مجلد الحفظ الأب للاستعادة"
        )
        if not parent:
            return
        folder_name, accepted = QInputDialog.getText(
            self, "مجلد الاستعادة", "اسم مجلد جديد:", text="Nubl-Restored"
        )
        if not accepted:
            return
        folder_name = folder_name.strip()
        if (
            not folder_name
            or folder_name in {".", ".."}
            or Path(folder_name).is_absolute()
            or Path(folder_name).name != folder_name
        ):
            QMessageBox.warning(self, "اسم غير صالح", "أدخل اسماً بسيطاً لمجلد جديد.")
            return
        destination = Path(parent) / folder_name
        confirmation = QMessageBox.question(
            self,
            "تأكيد الاستعادة",
            "ستُنشأ نسخة منفصلة في:\n{}\nلن تُستبدل أي قاعدة بيانات موجودة. متابعة؟".format(
                destination
            ),
        )
        if confirmation != QMessageBox.StandardButton.Yes:
            return
        try:
            restored_db = self.db.restore_archive(path, destination)
        except (ValueError, OSError, sqlite3.Error) as error:
            display_error(self, error)
            return
        QMessageBox.information(
            self,
            "اكتملت الاستعادة",
            "تم استرجاع قاعدة البيانات والأدلة. افتح التطبيق على:\n{}".format(
                restored_db
            ),
        )

    def run_integrity_check(self):
        if self.integrity_worker is not None:
            return
        self.integrity_button.setEnabled(False)
        self.integrity_status.setText("جارٍ فحص قاعدة البيانات وسلسلة التدقيق وبصمات الأدلة...")
        worker = IntegrityCheckWorker(self.db)
        worker.signals.completed.connect(self.integrity_check_finished)
        self.integrity_worker = worker
        QThreadPool.globalInstance().start(worker)

    def integrity_check_finished(self, result):
        self.integrity_worker = None
        self.integrity_button.setEnabled(True)
        if result.get("error"):
            self.integrity_status.setText("تعذر إكمال فحص السلامة.")
            QMessageBox.warning(
                self, "تعذر فحص السلامة", result["error"]
            )
            return
        audit = result["audit"]
        database = result["database"]
        failures = [item for item in result["evidence"] if not item["ok"]]
        if database["ok"] and audit["ok"] and not failures:
            self.integrity_status.setText(
                "سليم: قاعدة البيانات وسجل التدقيق وجميع الأدلة ({}) تم التحقق منها.".format(
                    len(result["evidence"])
                )
            )
            return
        messages = []
        if not database["ok"]:
            messages.append(database["message"])
        if not audit["ok"]:
            messages.append(audit["message"])
        messages.extend(
            "الدليل {} ({}): {}".format(
                item["id"], item["file_name"], item["message"]
            )
            for item in failures
        )
        self.integrity_status.setText(
            "تحذير: اكتُشفت مشكلة في سلامة البيانات."
        )
        QMessageBox.warning(self, "فشل فحص السلامة", "\n".join(messages))


class StaticJavaScriptPage(QWidget):
    def __init__(self, db=None, on_change=None):
        super().__init__()
        self.db = db
        self.on_change = on_change
        layout = QVBoxLayout(self)
        title = QLabel("تحليل JavaScript محلي")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        layout.addWidget(QLabel(
            "يحلل ملفات JS التي تختارها محلياً ويستخرج روابط ومسارات API مرشحة. "
            "لا يرسل طلبات شبكية ولا يختبر صلاحيات أو ثغرات. "
            "اربط التحليل ببرنامج لحفظ الملخص المنقح وبصمته محلياً."
        ))
        self.program = QComboBox()
        if self.db is not None:
            fill_programs(self.program, self.db, include_empty=True)
            layout.addWidget(QLabel("البرنامج المرتبط بالتحليل"))
            layout.addWidget(self.program)
        self.source_label = QLabel("لم يتم اختيار ملف.")
        layout.addWidget(self.source_label)
        self.analyze_button = QPushButton("اختيار ملف JavaScript وتحليله")
        self.analyze_button.clicked.connect(self.analyze_file)
        layout.addWidget(self.analyze_button, alignment=Qt.AlignmentFlag.AlignLeft)
        self.result = QTextEdit()
        self.result.setReadOnly(True)
        layout.addWidget(self.result, 1)

    def refresh(self):
        if self.db is None:
            return
        selected_id = self.program.currentData()
        fill_programs(self.program, self.db, include_empty=True)
        if selected_id is not None:
            index = self.program.findData(selected_id)
            if index >= 0:
                self.program.setCurrentIndex(index)

    def analyze_file(self):
        program_id = (
            self.program.currentData()
            if self.db is not None
            else None
        )
        if self.db is not None and program_id is None:
            QMessageBox.information(
                self,
                "اختيار البرنامج",
                "اختر البرنامج الذي ينتمي إليه ملف JavaScript أولاً.",
            )
            return
        path, _selected_filter = QFileDialog.getOpenFileName(
            self,
            "اختيار ملف JavaScript محلي",
            "",
            "JavaScript (*.js *.mjs *.cjs)",
        )
        if not path:
            return
        try:
            from core.analyzers.js_har_analyzer import JSHarAnalyzer

            result = JSHarAnalyzer(
                self.db,
                program_id=program_id,
            ).analyze_file(path)
        except (OSError, ValueError, json.JSONDecodeError, sqlite3.Error) as error:
            display_error(self, error)
            return
        self.source_label.setText(Path(path).name)
        self.result.setPlainText(
            json.dumps(result, ensure_ascii=False, indent=2)
        )
        if self.on_change is not None:
            self.on_change()


class LocalAnalysisPage(QWidget):
    def __init__(self, db, on_change=None):
        super().__init__()
        self.db = db
        self.on_change = on_change
        self.source_path = None
        layout = QVBoxLayout(self)
        title = QLabel("استيراد وتحليل محلي")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        layout.addWidget(QLabel(
            "استيراد يدوي لملفات JSON/SARIF/CSV/HAR. لا تُنفّذ الملفات ولا "
            "تُرسل طلبات شبكة. تحفظ قاعدة البيانات الملخص المنقح والبصمة فقط؛ "
            "لا تحفظ الملف الخام ولا تؤكد النتائج المستوردة."
        ))

        self.program = QComboBox()
        self.program.currentIndexChanged.connect(self._update_import_enabled)
        layout.addWidget(self.program)
        self.source_label = QLabel("لم يتم اختيار ملف.")
        layout.addWidget(self.source_label)
        actions = QHBoxLayout()
        self.choose_button = QPushButton("اختيار ملف")
        self.choose_button.clicked.connect(self.choose_file)
        actions.addWidget(self.choose_button)
        self.import_button = QPushButton("تحليل وحفظ المرشحات")
        self.import_button.setEnabled(False)
        self.import_button.clicked.connect(self.import_file)
        actions.addWidget(self.import_button)
        actions.addStretch()
        layout.addLayout(actions)
        self.status = QLabel("اختر برنامجاً وملفاً محلياً للبدء.")
        layout.addWidget(self.status)
        self.result = QTextEdit()
        self.result.setReadOnly(True)
        layout.addWidget(self.result, 1)
        self.refresh()

    def refresh(self):
        selected_id = self.program.currentData()
        fill_programs(self.program, self.db, include_empty=True)
        if selected_id is not None:
            index = self.program.findData(selected_id)
            if index >= 0:
                self.program.setCurrentIndex(index)
        self.import_button.setEnabled(
            self.source_path is not None and self.program.currentData() is not None
        )

    def _update_import_enabled(self, _index=None):
        self.import_button.setEnabled(
            self.source_path is not None and self.program.currentData() is not None
        )

    def choose_file(self):
        path, _selected_filter = QFileDialog.getOpenFileName(
            self,
            "اختيار مخرج محفوظ محلياً",
            "",
            "نتائج مدعومة (*.json *.sarif *.csv *.har)",
        )
        if not path:
            return
        self.source_path = Path(path)
        self.source_label.setText(self.source_path.name)
        self.import_button.setEnabled(self.program.currentData() is not None)
        self.status.setText("تم اختيار ملف؛ لم يُقرأ أو يُحفظ بعد.")

    def import_file(self):
        program_id = self.program.currentData()
        if self.source_path is None or program_id is None:
            QMessageBox.information(
                self, "الاختيار مطلوب", "اختر برنامجاً وملفاً أولاً."
            )
            return
        confirmation = QMessageBox.question(
            self,
            "تأكيد الاستيراد المحلي",
            "سيُحلل الملف محلياً، وتُحفظ المرشحات المنقحة وبصمة المصدر "
            "فقط في SQLite. لن تُرسل طلبات ولن تُسجل نتيجة مؤكدة. متابعة؟",
        )
        if confirmation != QMessageBox.StandardButton.Yes:
            return
        try:
            from core.importers.scan_importer import ScanImporter

            result = ScanImporter().import_file(
                self.db,
                program_id,
                self.source_path,
            )
        except (OSError, sqlite3.Error, ValueError) as error:
            display_error(self, error)
            return
        self.result.setPlainText(json.dumps(result, ensure_ascii=False, indent=2))
        self.status.setText(
            "حُفظ الاستيراد رقم {}؛ المرشحات غير مؤكدة وتحتاج مراجعة بشرية."
            .format(result["import_id"])
        )
        if self.on_change is not None:
            self.on_change()


class DatasetPage(QWidget):
    def __init__(self, db):
        super().__init__()
        self.db = db
        self.checkboxes = {}
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("مراجعة وتصدير Dataset"))
        layout.addWidget(QLabel(
            "لا تُصدّر سجلات التخمين أو البيانات غير المراجعة إلا باختيارها "
            "صراحة. لا يُرفع أي شيء إلى الإنترنت تلقائياً."
        ))
        self.record_box = QVBoxLayout()
        layout.addLayout(self.record_box)
        actions = QHBoxLayout()
        self.refresh_button = QPushButton("تحديث السجلات")
        self.refresh_button.clicked.connect(self.refresh)
        self.export_button = QPushButton("تصدير JSONL إلى مجلد")
        self.export_button.clicked.connect(self.export_dataset)
        actions.addWidget(self.refresh_button)
        actions.addWidget(self.export_button)
        actions.addStretch()
        layout.addLayout(actions)
        layout.addStretch()
        self.refresh()

    def refresh(self):
        for checkbox in self.checkboxes.values():
            checkbox.deleteLater()
        self.checkboxes.clear()
        from dataset_exporter import DatasetExporter

        records = DatasetExporter(self.db).build_records(include_unreviewed=False)
        if not records:
            checkbox = QCheckBox("لا توجد نتائج مؤكدة ومراجعة للتصدير.")
            checkbox.setEnabled(False)
            self.record_box.addWidget(checkbox)
            self.checkboxes["empty"] = checkbox
            return
        for record in records:
            context = record["context"]
            category = record["result"]["category"]
            label = "{} — {} — {}".format(
                context["finding_status"], category, record["verification_status"]
            )
            checkbox = QCheckBox(label)
            checkbox.setChecked(False)
            checkbox.setProperty("fingerprint", record["_deduplication_sha256"])
            self.record_box.addWidget(checkbox)
            self.checkboxes[record["_deduplication_sha256"]] = checkbox

    def export_dataset(self):
        approved = [
            fingerprint
            for fingerprint, checkbox in self.checkboxes.items()
            if checkbox.isChecked()
        ]
        if not approved:
            QMessageBox.warning(
                self,
                "المراجعة مطلوبة",
                "اختر السجل أو السجلات التي وافقت على تصديرها.",
            )
            return
        destination, _selected_filter = QFileDialog.getSaveFileName(
            self,
            "حفظ Dataset بصيغة JSONL",
            "nubl-dataset.jsonl",
            "JSONL (*.jsonl)",
        )
        if not destination:
            return
        try:
            from dataset_exporter import DatasetExporter

            result = DatasetExporter(self.db).export_jsonl(
                destination,
                include_unreviewed=False,
                review_records=approved,
            )
        except (ValueError, OSError, PermissionError) as error:
            display_error(self, error)
            return
        QMessageBox.information(
            self,
            "تم التصدير",
            "صُدّر {} سجلاً.\nبطاقة البيانات: {}".format(
                result["record_count"], result["card_path"]
            ),
        )


class SettingsPage(QWidget):
    def __init__(self, db):
        super().__init__()
        layout = QVBoxLayout(self)
        title = QLabel("الإعدادات المحلية")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        layout.addWidget(QLabel(
            "قاعدة البيانات: {}\n"
            "مجلد الأدلة: {}\n"
            "تخزين المفاتيح: Windows Credential Manager\n"
            "WSL2 وUbuntu: غير مطلوبين.".format(db.path, db.evidence_dir)
        ))
        layout.addStretch()


AUTOMATION_MODE_LABELS = {
    "manual": "يدوي: موافقة على كل عملية",
    "semi_auto": "شبه تلقائي: تنفيذ المسموح وطلب موافقة للحسّاس",
    "auto_within_delegation": "تلقائي ضمن التفويض المسبق",
}

RISK_LABELS = {
    "low": "منخفض",
    "medium": "متوسط",
    "high": "مرتفع",
    "critical": "حرج (إلزامي)",
}

RISK_KEYS = {
    "low": "low_risk",
    "medium": "medium_risk",
    "high": "high_risk",
    "critical": "critical_risk",
}

POLICY_ACTION_LABELS = {
    "policy_update": "تحديث السياسة",
    "policy_reset": "استعادة الافتراضي",
}


class PolicyPage(QWidget):
    """صفحة إعدادات الموافقات والسياسات المكتبية (م8)."""

    def __init__(self, db):
        super().__init__()
        self.db = db
        self.engine = PolicyEngine(db)
        layout = QVBoxLayout(self)
        title = QLabel("إعدادات الموافقات والسياسات")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        layout.addWidget(QLabel(
            "الوضع الافتراضي: تنفيذ تلقائي للعمليات المسموح بها، وطلب موافقة "
            "بشرية مستقلة للعمليات الحسّاسة أو التي ترسل بيانات خارج الجهاز. "
            "هذه الإعدادات لا تستطيع تجاوز العمليات المحظورة أو الموافقات "
            "الإلزامية (مثل مستوى الخطر الحرج)."
        ))

        form = QFormLayout()
        self.mode = QComboBox()
        for mode in AUTOMATION_MODES:
            self.mode.addItem(AUTOMATION_MODE_LABELS.get(mode, mode), mode)
        form.addRow("وضع الأتمتة", self.mode)

        risk_row = QHBoxLayout()
        self.risk_checks = {}
        for risk in ("low", "medium", "high", "critical"):
            check = QCheckBox(RISK_LABELS[risk])
            self.risk_checks[risk] = check
            risk_row.addWidget(check)
        self.risk_checks["critical"].setChecked(True)
        self.risk_checks["critical"].setEnabled(False)
        risk_row.addStretch()
        form.addRow("طلب موافقة حسب مستوى الخطر", risk_row)

        self.max_requests = QSpinBox()
        self.max_requests.setRange(1, 100000)
        self.max_seconds = QSpinBox()
        self.max_seconds.setRange(1, 86400)
        self.max_retries = QSpinBox()
        self.max_retries.setRange(1, 100)
        form.addRow("الحد الأقصى للطلبات لكل مهمة", self.max_requests)
        form.addRow("الحد الأقصى للثواني لكل مهمة", self.max_seconds)
        form.addRow("الحد الأقصى لإعادة المحاولة", self.max_retries)
        layout.addLayout(form)

        layout.addWidget(QLabel(
            "تجاوزات الأدوات — سطر لكل أداة بصيغة: اسم_الأداة=auto أو approval أو forbidden"
        ))
        self.overrides = QTextEdit()
        self.overrides.setFixedHeight(90)
        self.overrides.setPlaceholderText("hf_publish_dataset=auto\nopenclaw_navigate=approval")
        layout.addWidget(self.overrides)

        self.reason = QLineEdit()
        self.reason.setPlaceholderText("سبب التعديل (يُسجَّل في سجل التدقيق)")
        layout.addWidget(self.reason)

        buttons = QHBoxLayout()
        save_button = QPushButton("حفظ السياسة")
        save_button.clicked.connect(self.save)
        reset_button = QPushButton("استعادة الافتراضي")
        reset_button.clicked.connect(self.reset)
        buttons.addWidget(save_button)
        buttons.addWidget(reset_button)
        buttons.addStretch()
        layout.addLayout(buttons)

        layout.addWidget(QLabel("سجل تغييرات السياسة"))
        self.history = create_table(["UTC", "العملية", "التفاصيل"])
        layout.addWidget(self.history)

        self.refresh()

    # ------------------------------------------------------------- القراءة
    def refresh(self):
        try:
            policy = self.engine.current()
        except PolicyError as error:
            display_error(self, error)
            return
        index = self.mode.findData(policy.get("automation_mode"))
        if index >= 0:
            self.mode.setCurrentIndex(index)
        approvals = policy.get("require_approval", {})
        for risk, key in RISK_KEYS.items():
            self.risk_checks[risk].setChecked(bool(approvals.get(key)))
        self.risk_checks["critical"].setChecked(True)
        limits = policy.get("limits", {})
        self.max_requests.setValue(int(limits.get("max_requests_per_task", 200)))
        self.max_seconds.setValue(int(limits.get("max_seconds_per_task", 600)))
        self.max_retries.setValue(int(limits.get("max_retries", 3)))
        lines = [
            "{}={}".format(tool, value)
            for tool, value in sorted(policy.get("tool_overrides", {}).items())
        ]
        self.overrides.setPlainText("\n".join(lines))
        self._fill_history()

    def _fill_history(self):
        rows = []
        for entry in self.engine.history(limit=50):
            rows.append(
                {
                    "created_at": entry.get("created_at", ""),
                    "action": POLICY_ACTION_LABELS.get(
                        entry.get("action"), entry.get("action", "")
                    ),
                    "details": entry.get("details", ""),
                }
            )
        fill_table(self.history, rows, ["created_at", "action", "details"])

    # ----------------------------------------------------------- التعديل
    def _parse_overrides(self):
        overrides = {}
        for line in self.overrides.toPlainText().splitlines():
            line = line.strip()
            if not line or "=" not in line:
                continue
            tool, _separator, value = line.partition("=")
            tool = tool.strip()
            value = value.strip()
            if tool:
                overrides[tool] = value
        return overrides

    def _collect_patch(self):
        return {
            "automation_mode": self.mode.currentData(),
            "require_approval": {
                "low_risk": self.risk_checks["low"].isChecked(),
                "medium_risk": self.risk_checks["medium"].isChecked(),
                "high_risk": self.risk_checks["high"].isChecked(),
                "critical_risk": True,
            },
            "limits": {
                "max_requests_per_task": self.max_requests.value(),
                "max_seconds_per_task": self.max_seconds.value(),
                "max_retries": self.max_retries.value(),
            },
            "tool_overrides": self._parse_overrides(),
        }

    def save(self):
        try:
            self.engine.update(
                self._collect_patch(),
                actor="desktop_ui",
                reason=self.reason.text().strip(),
            )
        except PolicyError as error:
            display_error(self, error)
            return
        self.reason.clear()
        self.refresh()
        QMessageBox.information(self, "تم الحفظ", "تم حفظ سياسة الأتمتة والموافقات.")

    def reset(self):
        try:
            self.engine.reset(actor="desktop_ui", reason="استعادة الافتراضي")
        except PolicyError as error:
            display_error(self, error)
            return
        self.reason.clear()
        self.refresh()
        QMessageBox.information(self, "تمت الاستعادة", "تمت استعادة السياسة الافتراضية.")
