import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from keyring.errors import KeyringError
from PySide6.QtCore import (
    QLibraryInfo,
    QLocale,
    QObject,
    QRunnable,
    QSettings,
    QStandardPaths,
    Qt,
    QThreadPool,
    QTranslator,
    QUrl,
    Signal,
)
from PySide6.QtGui import QDesktopServices
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from open_asm_console import OpenAsmConsolePage

from core.integrations.factory import create_integration_services
from core.local_api_bridge import LocalApiBridge
from core.emergency_stop import EmergencyStop
from core.sandbox_guard import SandboxStatus, ensure_sandboxed
from core.single_instance import acquire_single_instance_lock
from storage import Database
from workspace import (
    ActiveSafePage,
    AuditPage,
    BrowserAssistantPage,
    ConversationPage,
    DashboardPage,
    DatasetPage,
    EvidencePage,
    FindingsPage,
    LocalAnalysisPage,
    PolicyPage,
    ProgramsPage,
    ReportsPage,
    ScopePage,
    SettingsPage,
    StaticJavaScriptPage,
)


PROVIDERS = {
    "Claude": "https://api.anthropic.com/v1/models",
    "DeepSeek": "https://api.deepseek.com/models",
    "Gemini": "https://generativelanguage.googleapis.com/v1beta/models",
    "OpenAI": "https://api.openai.com/v1/models",
    "OpenRouter": "https://openrouter.ai/api/v1/models",
    "Ollama": "http://localhost:11434/api/tags",
}
TASKS = (
    ("policy_analysis", "تحليل السياسات"),
    ("evidence_summary", "تلخيص الأدلة"),
    ("hypothesis_suggestions", "اقتراح فرضيات"),
    ("report_drafts", "مسودات التقارير"),
    ("general_chat", "محادثة عامة"),
)
SERVICE_NAME = "Nubl"
OPEN_ASM_CONSOLE_URL = "http://127.0.0.1:3000"


def open_asm_console_available():
    """Require the bundled local OpenASM console before exposing the bridge token."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        request = urllib.request.Request(
            OPEN_ASM_CONSOLE_URL + "/",
            headers={"Accept": "text/html"},
            method="GET",
        )
        with opener.open(request, timeout=3) as response:
            if response.status != 200 or "text/html" not in response.headers.get(
                "Content-Type", ""
            ).lower():
                return False
            html = response.read(512 * 1024 + 1).decode("utf-8", "replace")
        if len(html) > 512 * 1024:
            return False
        match = re.search(r'<script[^>]+src="([^"]+index-[^"]+\.js)"', html)
        if match is None:
            return False
        script_path = match.group(1)
        with opener.open(OPEN_ASM_CONSOLE_URL + script_path, timeout=3) as response:
            bundle = response.read(16 * 1024 * 1024 + 1)
        return len(bundle) <= 16 * 1024 * 1024 and b"Nubl local workspace" in bundle
    except (OSError, urllib.error.URLError):
        return False


def resource_path(relative_path):
    bundle_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return bundle_root / relative_path


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def credential_store():
    if os.name != "nt":
        raise RuntimeError("حفظ المفاتيح متاح عبر Windows Credential Manager فقط.")
    import keyring
    from keyring.backends.Windows import WinVaultKeyring

    keyring.set_keyring(WinVaultKeyring())
    return keyring


def connection_request(provider, api_key):
    endpoint = PROVIDERS[provider]
    parsed = urlsplit(endpoint)
    if provider == "Ollama":
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"localhost", "127.0.0.1"}
            or parsed.port != 11434
            or parsed.path != "/api/tags"
        ):
            raise ValueError("اختبار Ollama المحلي فقط مسموح.")
    elif parsed.scheme != "https" or parsed.hostname not in {
        "api.anthropic.com",
        "api.deepseek.com",
        "generativelanguage.googleapis.com",
        "api.openai.com",
        "openrouter.ai",
    }:
        raise ValueError("نقطة نهاية مزود AI غير معتمدة.")
    headers = {"Accept": "application/json"}
    if provider == "Claude":
        headers.update({"x-api-key": api_key, "anthropic-version": "2023-06-01"})
    elif provider in ("OpenAI", "DeepSeek", "OpenRouter"):
        headers["Authorization"] = "Bearer " + api_key
    elif provider == "Gemini":
        headers["x-goog-api-key"] = api_key

    request = urllib.request.Request(endpoint, headers=headers, method="GET")
    opener = (
        urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler,
        )
        if provider == "Ollama"
        else urllib.request.build_opener(_NoRedirectHandler)
    )
    try:
        with opener.open(request, timeout=12) as response:
            if response.status < 200 or response.status >= 300:
                raise RuntimeError("استجاب المزود برمز HTTP {}.".format(response.status))
            payload = response.read(2 * 1024 * 1024 + 1)
            if len(payload) > 2 * 1024 * 1024:
                raise RuntimeError("استجابة المزود تتجاوز الحد الأقصى.")
    except urllib.error.HTTPError as error:
        raise RuntimeError("رفض المزود الطلب (HTTP {}).".format(error.code)) from error
    except urllib.error.URLError as error:
        raise RuntimeError("تعذر الاتصال بالمزود: {}".format(error.reason)) from error
    try:
        body = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError("أعاد المزود استجابة غير صالحة.") from error
    if not isinstance(body, dict):
        raise RuntimeError("أعاد المزود استجابة غير متوقعة.")
    if provider == "Gemini":
        items = body.get("models", [])
        field = "name"
    elif provider == "Ollama":
        items = body.get("models", [])
        field = "name"
    else:
        items = body.get("data", [])
        field = "id"
    if not isinstance(items, list):
        raise RuntimeError("لم تُعِد استجابة المزود قائمة نماذج صالحة.")
    models = [
        item.get(field, "")
        for item in items
        if isinstance(item, dict) and isinstance(item.get(field, ""), str)
    ]
    if provider == "Gemini":
        models = [model.removeprefix("models/") for model in models]
    return [model for model in models if model]


class CheckSignals(QObject):
    completed = Signal(bool, str, object)


class ConnectionCheck(QRunnable):
    def __init__(self, provider, api_key):
        super().__init__()
        self.provider = provider
        self.api_key = api_key
        self.signals = CheckSignals()

    def run(self):
        try:
            models = connection_request(self.provider, self.api_key)
        except (RuntimeError, OSError, TimeoutError, ValueError) as error:
            self.signals.completed.emit(False, str(error), [])
            return
        message = "تم الاتصال. عُثر على {} نموذجاً؛ لم يُرسل أي محتوى.".format(len(models))
        self.signals.completed.emit(True, message, models)


class ProvidersPage(QWidget):
    def __init__(self):
        super().__init__()
        self.settings = QSettings("Nubl", "Nubl")
        self.active_check = None

        layout = QVBoxLayout(self)
        title = QLabel("مزودو الذكاء الاصطناعي")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        layout.addWidget(QLabel(
            "اختياري. المفتاح لا يُعرض بعد حفظه. عند السماح باستخدام المزود، "
            "قد تُرسل رسائل المحادثة العادية إليه لمعالجتها؛ أوامر السجلات "
            "وتحليل السياسات المحلي لا تُرسل للمزود."
        ))

        form = QFormLayout()
        self.provider = QComboBox()
        self.provider.addItems(PROVIDERS.keys())
        self.model = QComboBox()
        self.model.setEditable(True)
        self.model.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.model.lineEdit().setPlaceholderText("اختر النموذج بعد اختبار الاتصال")
        self.api_key = QLineEdit()
        self.api_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key.setPlaceholderText("اتركه فارغاً للاحتفاظ بالمفتاح المحفوظ")
        self.enabled = QCheckBox("السماح بإرسال رسائل المحادثة إلى هذا المزود")
        self.allowed_tasks = {}
        task_container = QWidget()
        task_layout = QVBoxLayout(task_container)
        task_layout.setContentsMargins(0, 0, 0, 0)
        for task_id, label in TASKS:
            checkbox = QCheckBox(label)
            self.allowed_tasks[task_id] = checkbox
            task_layout.addWidget(checkbox)
        self.daily_limit = QDoubleSpinBox()
        self.daily_limit.setRange(0, 100000)
        self.daily_limit.setDecimals(2)
        self.daily_limit.setPrefix("$ ")
        self.daily_limit.setSpecialValueText("مغلق حتى تحديد سقف")
        form.addRow("المزود", self.provider)
        form.addRow("النموذج", self.model)
        form.addRow("مفتاح API", self.api_key)
        form.addRow("", self.enabled)
        form.addRow("المهام المسموحة", task_container)
        form.addRow("حد التكلفة اليومي", self.daily_limit)
        layout.addLayout(form)

        self.key_status = QLabel()
        layout.addWidget(self.key_status)
        layout.addWidget(QLabel(
            "إعداد سقف التكلفة يُحفظ محلياً في الإعدادات كمرجع لتخطيط الميزانية."
        ))

        actions = QHBoxLayout()
        self.save_button = QPushButton("حفظ الإعدادات")
        self.test_button = QPushButton("اختبار الاتصال")
        actions.addWidget(self.save_button)
        actions.addWidget(self.test_button)
        actions.addStretch()
        layout.addLayout(actions)
        layout.addStretch()

        self.provider.currentTextChanged.connect(self.load_provider)
        self.save_button.clicked.connect(self.save_provider)
        self.test_button.clicked.connect(self.test_connection)
        self.load_provider(self.provider.currentText())

    def setting_key(self, name):
        return "providers/{}/{}".format(self.provider.currentText().lower(), name)

    def load_provider(self, _provider):
        self.model.clear()
        self.model.setEditText(self.settings.value(self.setting_key("model"), ""))
        self.enabled.setChecked(self.settings.value(self.setting_key("enabled"), False, type=bool))
        saved_tasks = self.settings.value(self.setting_key("tasks"), [])
        if isinstance(saved_tasks, str):
            try:
                saved_tasks = json.loads(saved_tasks)
            except json.JSONDecodeError:
                saved_tasks = []
        for task_id, checkbox in self.allowed_tasks.items():
            checkbox.setChecked(task_id in saved_tasks)
        self.daily_limit.setValue(
            self.settings.value(self.setting_key("daily_limit"), 0.0, type=float)
        )
        self.api_key.clear()
        try:
            has_key = bool(credential_store().get_password(SERVICE_NAME, self.provider.currentText()))
            self.key_status.setText("المفتاح محفوظ في Windows Credential Manager." if has_key
                                    else "لا يوجد مفتاح محفوظ.")
        except (ImportError, RuntimeError, KeyringError) as error:
            self.key_status.setText("تعذر الوصول إلى مخزن المفاتيح: {}".format(error))

    def save_provider(self):
        provider = self.provider.currentText()
        try:
            store = credential_store()
            if self.api_key.text():
                store.set_password(SERVICE_NAME, provider, self.api_key.text())
            has_key = bool(store.get_password(SERVICE_NAME, provider))
        except (ImportError, RuntimeError, KeyringError) as error:
            QMessageBox.critical(self, "تعذر حفظ المفتاح", str(error))
            return

        self.settings.setValue(self.setting_key("model"), self.model.currentText().strip())
        self.settings.setValue(self.setting_key("enabled"), self.enabled.isChecked())
        self.settings.setValue(
            self.setting_key("tasks"),
            [task_id for task_id, checkbox in self.allowed_tasks.items() if checkbox.isChecked()],
        )
        self.settings.setValue(self.setting_key("daily_limit"), self.daily_limit.value())
        self.settings.setValue("providers/provider", provider)
        self.settings.sync()
        self.api_key.clear()
        self.key_status.setText(
            "تم حفظ الإعدادات. " + (
                "المفتاح محفوظ في Windows Credential Manager."
                if has_key else "لا يوجد مفتاح محفوظ."
            )
        )

    def test_connection(self):
        provider = self.provider.currentText()
        try:
            api_key = "" if provider == "Ollama" else credential_store().get_password(
                SERVICE_NAME, provider
            )
        except (ImportError, RuntimeError, KeyringError) as error:
            QMessageBox.critical(self, "تعذر الوصول إلى مخزن المفاتيح", str(error))
            return
        if provider != "Ollama" and not api_key:
            QMessageBox.warning(self, "مفتاح مطلوب", "احفظ مفتاح المزود أولاً.")
            return
        self.test_button.setEnabled(False)
        self.provider.setEnabled(False)
        self.model.setEnabled(False)
        self.save_button.setEnabled(False)
        self.key_status.setText("جارٍ اختبار الاتصال...")
        worker = ConnectionCheck(provider, api_key or "")
        worker.signals.completed.connect(self.connection_finished)
        self.active_check = worker
        QThreadPool.globalInstance().start(worker)

    def connection_finished(self, succeeded, message, models):
        self.test_button.setEnabled(True)
        self.provider.setEnabled(True)
        self.model.setEnabled(True)
        self.save_button.setEnabled(True)
        self.key_status.setText(message)
        self.active_check = None
        if succeeded:
            selected = self.model.currentText()
            self.model.clear()
            self.model.addItems(models)
            if selected and selected in models:
                self.model.setCurrentText(selected)
            elif selected:
                self.model.setEditText(selected)
            elif models:
                self.model.setCurrentIndex(0)
        else:
            QMessageBox.warning(self, "فشل اختبار الاتصال", message)


class ComputerControlPage(QWidget):
    def __init__(self, db=None):
        super().__init__()
        self.db = db
        self.settings = QSettings("Nubl", "Nubl")
        layout = QVBoxLayout(self)
        title = QLabel("التحكم بالحاسوب")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        notice = QLabel(
            "هذه الصفحة تحفظ إعدادات محلية فقط؛ لا تربط OpenClaw بالمحادثة "
            "ولا تنفذ تحكماً آلياً بالمواقع.\n\n"
            "• محول OpenClaw محدود بقراءة الشاشة بعد موافقة بشرية؛ التنقل "
            "والنقر وإرسال النماذج وبيانات الاعتماد معطّل.\n"
            "• قارئ Playwright الحالي يقرأ صفحات عامة بطلبات GET فقط.\n"
            "• Tesseract مخصص لاستخراج نص محلي بمهلة محددة.\n\n"
            "لا يُتم التطبيق تسجيل حساب أو قبول شروط أو إرسال بيانات."
        )
        notice.setWordWrap(True)
        notice.setObjectName("infoCard")
        layout.addWidget(notice)
        form = QFormLayout()
        self.openclaw_enabled = QCheckBox("حفظ إعداد OpenClaw المحلي (غير موصول بالمحادثة)")
        self.openclaw_enabled.setChecked(
            self.settings.value("computer/openclaw_enabled", False, type=bool)
        )
        self.openclaw_endpoint = QLineEdit()
        self.openclaw_endpoint.setPlaceholderText("http://127.0.0.1:...")
        self.openclaw_endpoint.setText(
            self.settings.value("computer/openclaw_endpoint", "", type=str)
        )
        form.addRow("", self.openclaw_enabled)
        form.addRow("نقطة OpenClaw المحلية", self.openclaw_endpoint)
        self.ocr_enabled = QCheckBox("حفظ إعداد Tesseract المحلي")
        self.ocr_enabled.setChecked(
            self.settings.value("computer/ocr_enabled", False, type=bool)
        )
        self.ocr_executable = QLineEdit()
        self.ocr_executable.setText(
            self.settings.value("computer/ocr_executable", "", type=str)
        )
        form.addRow("", self.ocr_enabled)
        form.addRow("مسار tesseract.exe", self.ocr_executable)
        layout.addLayout(form)
        actions = QHBoxLayout()
        save_button = QPushButton("حفظ إعدادات التحكم")
        save_button.clicked.connect(self.save_settings)
        actions.addWidget(save_button)
        self.ocr_run_button = QPushButton("تشغيل OCR محلي على صورة")
        self.ocr_run_button.clicked.connect(self.run_local_ocr)
        actions.addWidget(self.ocr_run_button)
        actions.addStretch()
        layout.addLayout(actions)
        self.ocr_output = QTextEdit()
        self.ocr_output.setReadOnly(True)
        self.ocr_output.setPlaceholderText("سيظهر النص المستخرج محلياً عبر Tesseract هنا.")
        layout.addWidget(self.ocr_output, 1)

    def save_settings(self):
        endpoint = self.openclaw_endpoint.text().strip()
        if self.openclaw_enabled.isChecked():
            from urllib.parse import urlsplit

            parsed = urlsplit(endpoint)
            if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
                QMessageBox.warning(
                    self,
                    "نقطة غير مسموحة",
                    "يُسمح بتفعيل OpenClaw لنقطة محلية HTTP فقط.",
                )
                return
        tesseract = self.ocr_executable.text().strip()
        if self.ocr_enabled.isChecked():
            from pathlib import Path

            if not tesseract or not Path(tesseract).is_file():
                QMessageBox.warning(
                    self,
                    "OCR غير موجود",
                    "اختر ملف tesseract.exe موجوداً على الجهاز.",
                )
                return
        self.settings.setValue("computer/openclaw_enabled", self.openclaw_enabled.isChecked())
        self.settings.setValue("computer/openclaw_endpoint", endpoint)
        self.settings.setValue("computer/ocr_enabled", self.ocr_enabled.isChecked())
        self.settings.setValue("computer/ocr_executable", tesseract)
        self.settings.sync()
        QMessageBox.information(
            self,
            "تم الحفظ",
            "حُفظت الإعدادات؛ لم يبدأ أي تحكم أو اتصال.",
        )

    def run_local_ocr(self):
        tesseract = self.ocr_executable.text().strip()
        if not self.ocr_enabled.isChecked() or not tesseract:
            QMessageBox.information(
                self,
                "OCR غير مفعل",
                "فعّل خيار Tesseract المحلي وحدد مسار tesseract.exe واحفظ الإعدادات أولاً.",
            )
            return
        image_path, _ = QFileDialog.getOpenFileName(
            self,
            "اختيار صورة لاستخراج النص محلياً",
            "",
            "صور (*.png *.jpg *.jpeg)",
        )
        if not image_path:
            return
        confirmation = QMessageBox.question(
            self,
            "موافقة صريحة على OCR المحلي",
            "سيُشغَّل Tesseract محلياً دون اتصال شبكي لاستخراج النص من الصورة المحددة. متابعة؟",
        )
        if confirmation != QMessageBox.StandardButton.Yes:
            return
        try:
            from computer_adapters import OCRAdapter

            result = OCRAdapter(executable=tesseract, enabled=True).extract(
                image_path,
                language="eng+ara",
                human_approved=True,
                db=self.db,
            )
        except (OSError, PermissionError, RuntimeError, ValueError) as error:
            QMessageBox.warning(self, "تعذر تشغيل OCR", str(error))
            return
        self.ocr_output.setPlainText(result.get("text", "") or "لم يُستخرج أي نص.")


class NublWindow(QMainWindow):
    def __init__(self, database=None, sandbox_status=None, local_api_bridge=None):
        super().__init__()
        self.setWindowIcon(QIcon(str(resource_path("assets/nubl-icon.ico"))))
        self.db = database or Database()
        self.local_api_bridge = local_api_bridge
        self.emergency_control = EmergencyStop(self.db)
        self.sandbox_status = sandbox_status or SandboxStatus(
            "unknown", "حالة عزل Sandboxie غير معروفة."
        )
        self.setWindowTitle("نبل | مختبر أبحاث المكافآت")
        self.resize(1040, 680)
        self.statusBar().showMessage("محلي — لا توجد مهام نشطة")

        root = QWidget()
        root_layout = QHBoxLayout(root)
        navigation = QVBoxLayout()
        self.sidebar_toggle = QPushButton("☰")
        self.sidebar_toggle.setObjectName("sidebarToggle")
        self.sidebar_toggle.setToolTip("إظهار أو إخفاء القائمة الجانبية")
        navigation.addWidget(self.sidebar_toggle)
        brand = QLabel("نبل")
        brand.setObjectName("brand")
        navigation.addWidget(brand)
        isolation_label = QLabel(
            "العزل: {}".format(self.sandbox_status.message)
        )
        isolation_label.setWordWrap(True)
        isolation_label.setObjectName("isolationStatus")
        navigation.addWidget(isolation_label)
        self.pages = QStackedWidget()
        self.page_instances = [
            ConversationPage(
                self.db,
                self.open_advanced_page,
                emergency_stop=self.emergency_control,
            ),
            DashboardPage(self.db),
            ProgramsPage(self.db, self.refresh_all),
            BrowserAssistantPage(
                self.db,
                self.refresh_all,
                emergency_stop=self.emergency_control,
            ),
            ScopePage(self.db, self.refresh_all),
            EvidencePage(self.db, self.refresh_all),
            FindingsPage(self.db, self.refresh_all),
            ReportsPage(self.db),
            AuditPage(self.db),
            ProvidersPage(),
            ComputerControlPage(self.db),
            DatasetPage(self.db),
            SettingsPage(self.db),
            PolicyPage(self.db),
            StaticJavaScriptPage(self.db, self.refresh_all),
            LocalAnalysisPage(self.db, self.refresh_all),
            ActiveSafePage(
                self.db,
                self.refresh_all,
                emergency_stop=self.emergency_control,
            ),
        ]
        self.pages.addWidget(self.page_instances[0])
        labels = (
            "المحادثة",
            "الرئيسية",
            "البرامج والسياسات",
            "قارئ السياسات",
            "سجل النطاق",
            "الأدلة",
            "النتائج",
            "التقارير والنسخ الاحتياطي",
            "سجل التدقيق",
            "مزودو الذكاء الاصطناعي",
            "التحكم بالحاسوب",
            "مجموعة البيانات",
            "الإعدادات",
            "إعدادات الموافقات",
            "تحليل JavaScript محلي",
            "استيراد وتحليل محلي",
            "فحص نشط آمن",
        )
        self.page_buttons = {}
        self.open_asm_console_page_index = None
        # ملاحظة: نافذة "Nubl Console" (open_asm_console) صفحة اختيارية تابعة
        # لمشروع open-asm-audit الخارجي القائم على Docker/PostgreSQL، ولها
        # نظام حسابات منفصل تماماً عن نُبل. إنشاء هذه الصفحة مشروط فعلياً
        # بوجود local_api_bridge *و* استجابة خادم Docker محلياً؛ غياب أيهما
        # لا يمنع فتح واجهة نُبل الرئيسية أدناه، وزر "Nubl Console" يبقى
        # معطلاً (setEnabled(False)) في تلك الحالة بدل محاولة فتح صفحة فارغة.
        if self.local_api_bridge is not None:
            open_asm_page = OpenAsmConsolePage(
                "http://127.0.0.1:3000/",
                api_url=self.local_api_bridge.url,
                api_token=self.local_api_bridge.browser_token,
            )
            self.open_asm_console_page_index = self.pages.addWidget(open_asm_page)
        self.chat_button = QPushButton("المحادثة")
        self.chat_button.setCheckable(True)
        self.chat_button.setChecked(True)
        self.chat_button.clicked.connect(lambda: self._select_page(0))
        navigation.addWidget(self.chat_button)
        self.chat_button.setVisible(False)
        self.advanced_toggle = QPushButton("التفاصيل المتقدمة")
        self.advanced_toggle.setCheckable(True)
        self.advanced_toggle.toggled.connect(self.toggle_advanced)
        navigation.addWidget(self.advanced_toggle)
        self.web_dashboard_button = QPushButton("لوحة الويب")
        self.web_dashboard_button.setEnabled(self.local_api_bridge is not None)
        self.web_dashboard_button.clicked.connect(self.open_web_dashboard)
        navigation.addWidget(self.web_dashboard_button)
        self.open_asm_button = QPushButton("Nubl Console (اختياري / Docker)")
        self.open_asm_button.setCheckable(True)
        self.open_asm_button.setEnabled(
            self.open_asm_console_page_index is not None
        )
        self.open_asm_button.setToolTip(
            "يتطلب تشغيل open-asm-audit عبر Docker بشكل منفصل (انظر "
            "OPENASM-LOCAL.md). واجهة نُبل الرئيسية لا تحتاج هذه الخدمة "
            "إطلاقاً ولا تملك أي نظام تسجيل دخول خاص بها."
        )
        if self.open_asm_console_page_index is not None:
            self.open_asm_button.clicked.connect(
                lambda: self._select_page(self.open_asm_console_page_index)
            )
        navigation.addWidget(self.open_asm_button)
        for index, (label, page) in enumerate(zip(labels[1:], self.page_instances[1:]), 1):
            self.pages.addWidget(page)
            button = QPushButton(label)
            button.setCheckable(True)
            button.setVisible(False)
            button.clicked.connect(lambda _checked=False, page=index: self._select_page(page))
            navigation.addWidget(button)
            self.page_buttons[index] = button
        navigation.addStretch()
        stop_button = QPushButton("الإيقاف الطارئ")
        stop_button.setObjectName("stopButton")
        stop_button.setToolTip("إيقاف كل العمليات النشطة ومنع بدء عمليات جديدة")
        stop_button.clicked.connect(self.emergency_stop)
        navigation.addWidget(stop_button)

        nav_widget = QWidget()
        nav_widget.setLayout(navigation)
        self.sidebar_widget = nav_widget
        self.sidebar_contents = [
            brand,
            isolation_label,
            self.chat_button,
            self.advanced_toggle,
            self.web_dashboard_button,
            self.open_asm_button,
            stop_button,
        ]
        self.sidebar_collapsed = False
        self.sidebar_toggle.clicked.connect(self.toggle_sidebar)
        root_layout.addWidget(self.sidebar_widget)
        root_layout.addWidget(self.pages, 1)
        self.setCentralWidget(root)
        self.setStyleSheet(
            "QMainWindow, QWidget { background: #101923; color: #e7edf4; }"
            "QPushButton, QLineEdit, QComboBox, QDoubleSpinBox { padding: 9px; "
            "border: 1px solid #344454; border-radius: 6px; background: #1b2936; }"
            "QPushButton:hover { background: #26394a; }"
            "QLabel#pageTitle { font-size: 24px; font-weight: 600; padding: 8px 0; }"
            "QLabel#brand { font-size: 26px; font-weight: 700; padding: 10px; }"
            "QLabel#isolationStatus { font-size: 11px; color: #b7c8d8; padding: 4px; }"
            "QLabel#infoCard, QFrame { background: #1b2936; border-radius: 8px; padding: 16px; }"
            "QPushButton#stopButton { color: #ffffff; background: #9c3434; }"
        )
        self.toggle_sidebar()
        self.refresh_all()
        # يبدأ التطبيق دائماً من صفحة "المحادثة" (الفهرس 0)، وليس من صفحة
        # Nubl Console التابعة لـ Docker. سابقاً كانت القيمة الافتراضية
        # تُفضّل صفحة Docker إن وُجد الجسر المحلي، وهو ما تسبب في ظهور
        # شاشة تسجيل دخول خارجية بدل واجهة نُبل العربية عند فتح التطبيق.
        self._select_page(0)

    def refresh_all(self):
        for page in self.page_instances:
            refresh = getattr(page, "refresh", None)
            if refresh:
                refresh()

    def toggle_advanced(self, visible):
        for button in self.page_buttons.values():
            button.setVisible(visible)
        self.chat_button.setVisible(visible and not self.sidebar_collapsed)
        self.web_dashboard_button.setVisible(
            visible and not self.sidebar_collapsed
        )
        self.advanced_toggle.setText(
            "إخفاء التفاصيل المتقدمة" if visible else "التفاصيل المتقدمة"
        )

    def toggle_sidebar(self):
        self.sidebar_collapsed = not self.sidebar_collapsed
        for widget in self.sidebar_contents:
            widget.setVisible(not self.sidebar_collapsed)
        show_advanced = not self.sidebar_collapsed and self.advanced_toggle.isChecked()
        self.chat_button.setVisible(show_advanced)
        self.web_dashboard_button.setVisible(show_advanced)
        for button in self.page_buttons.values():
            button.setVisible(
                show_advanced
            )
        self.sidebar_widget.setFixedWidth(54 if self.sidebar_collapsed else 210)
        self.sidebar_toggle.setText("☰")
        self.sidebar_toggle.setToolTip(
            "إظهار القائمة الجانبية"
            if self.sidebar_collapsed
            else "طي القائمة الجانبية"
        )

    def _select_page(self, index):
        self.pages.setCurrentIndex(index)
        self.chat_button.setChecked(index == 0)
        self.open_asm_button.setChecked(
            index == self.open_asm_console_page_index
        )
        for page_index, button in self.page_buttons.items():
            button.setChecked(page_index == index)

    def open_advanced_page(self, index):
        self.advanced_toggle.setChecked(True)
        self._select_page(index)

    def emergency_stop(self):
        report = self.emergency_control.trigger()
        stopped = report["stopped"]
        failed = report["failed"]
        lines = [
            "تم تفعيل الإيقاف الطارئ ومنع بدء أي عمليات جديدة.",
            "عدد المهام الجارية التي حُفظت كملغاة: {}".format(
                report["runs_cancelled"]
            ),
        ]
        if stopped:
            lines.append("تم إيقاف: {}.".format("، ".join(stopped)))
        else:
            lines.append("لم تكن هناك موارد نشطة لإيقافها.")
        if failed:
            lines.append(
                "تعذّر إيقاف: {}.".format(
                    "؛ ".join(
                        "{} ({})".format(item["name"], item["error"])
                        for item in failed
                    )
                )
            )
        self.statusBar().showMessage(
            "الإيقاف الطارئ مُفعَّل — بدء العمليات الجديدة ممنوع."
        )
        box = QMessageBox(self)
        box.setWindowTitle("الإيقاف الطارئ")
        box.setIcon(QMessageBox.Icon.Warning)
        box.setText("\n".join(lines))
        resume = box.addButton("إعادة التفعيل", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("إبقاء الإيقاف", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() is resume:
            self.emergency_control.reset()
            self.statusBar().showMessage(
                "أُعيد تفعيل نُبل؛ يمكن بدء مهام جديدة."
            )

    def open_web_dashboard(self):
        if self.local_api_bridge is None:
            QMessageBox.warning(
                self,
                "واجهة الويب غير متاحة",
                "تعذر بدء جسر الويب المحلي؛ بقية واجهة Nubl ما زالت متاحة.",
            )
            return
        if not QDesktopServices.openUrl(QUrl(self.local_api_bridge.url)):
            QMessageBox.warning(
                self,
                "تعذر فتح المتصفح",
                "تعذر فتح واجهة Nubl المحلية في المتصفح الافتراضي.",
            )

    def closeEvent(self, event):
        if self.local_api_bridge is not None:
            self.local_api_bridge.stop()
        super().closeEvent(event)


class NublOpenAsmWindow(QMainWindow):
    """Primary desktop shell for the customized OpenASM console."""

    def __init__(self, local_api_bridge, database):
        super().__init__()
        self.local_api_bridge = local_api_bridge
        self.setWindowTitle("نُبل | منصة أبحاث المكافآت")
        self.setWindowIcon(QIcon(str(resource_path("assets/nubl-icon.ico"))))
        self.resize(1280, 820)
        shell = QWidget(self)
        layout = QVBoxLayout(shell)
        self.pages = QStackedWidget(shell)
        self.integration_services = create_integration_services(database)
        local_api_bridge.register_integration_services(
            self.integration_services
        )
        self.openasm_page = OpenAsmConsolePage(
            OPEN_ASM_CONSOLE_URL + "/",
            api_url=local_api_bridge.url,
            api_token=local_api_bridge.browser_token,
        )
        self.pages.addWidget(self.openasm_page)
        layout.addWidget(self.pages, 1)
        self.setCentralWidget(shell)

    def open_targets(self):
        self.pages.setCurrentWidget(self.openasm_page)
        self.openasm_page.view.setUrl(QUrl(OPEN_ASM_CONSOLE_URL + "/targets"))

    def open_integrations(self):
        self.pages.setCurrentWidget(self.openasm_page)
        self.openasm_page.view.setUrl(QUrl(OPEN_ASM_CONSOLE_URL + "/integrations"))

    def closeEvent(self, event):
        if self.local_api_bridge is not None:
            self.local_api_bridge.stop()
        super().closeEvent(event)


def _install_qt_translations(app):
    """يحمّل ترجمة Qt العربية الرسمية (qtbase) لتعريب أزرار الحوارات
    القياسية (OK/Cancel/Yes/No وما شابه) الصادرة من QMessageBox/QFileDialog
    حين لا يُستبدل نصها صراحةً في الكود. فشل التحميل (ملف qm غير موجود في
    توزيعة PySide6 الحالية) لا يُسقط التطبيق؛ تبقى الأزرار الإنجليزية
    الافتراضية من Qt كحالة احتياطية صامتة.
    """
    translators = []
    locale = QLocale(QLocale.Language.Arabic)
    translations_path = QLibraryInfo.path(
        QLibraryInfo.LibraryPath.TranslationsPath
    )
    for base_name in ("qtbase", "qt"):
        translator = QTranslator(app)
        if translator.load(locale, base_name, "_", translations_path):
            app.installTranslator(translator)
            translators.append(translator)
    # نُبقي مرجعاً على المترجمات كي لا يجمعها Python GC أثناء عمل QApplication.
    app._nubl_translators = translators


def main():
    sandbox_status = ensure_sandboxed()
    if sandbox_status.state == "relaunching":
        return 0
    app = QApplication(sys.argv)
    app.setApplicationName("Nubl")
    app.setWindowIcon(QIcon(str(resource_path("assets/nubl-icon.ico"))))
    app.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
    _install_qt_translations(app)
    local_app_data = os.getenv("LOCALAPPDATA")
    lock_directory = (
        Path(local_app_data)
        if local_app_data
        else Path(
            QStandardPaths.writableLocation(
                QStandardPaths.StandardLocation.AppLocalDataLocation
            )
        )
    ) / "Nubl"
    try:
        lock_directory.mkdir(parents=True, exist_ok=True)
        single_instance_lock = acquire_single_instance_lock(
            lock_directory / "nubl.lock"
        )
        if single_instance_lock is None:
            QMessageBox.information(
                None,
                "نُبل يعمل بالفعل",
                "يوجد تطبيق نُبل مفتوح بالفعل. استخدم النافذة المفتوحة.",
            )
            return 0
    except OSError as error:
        QMessageBox.critical(
            None,
            "تعذّر بدء نُبل",
            "تعذر التحقق من تشغيل نسخة أخرى:\n{}".format(error),
        )
        return 1
    if not open_asm_console_available():
        QMessageBox.critical(
            None,
            "خدمات OpenASM المحلية غير متاحة",
            "لم أجد واجهة OpenASM المحلية المحدثة على 127.0.0.1:3000.\n\n"
            "شغّل خدمات open-asm-audit في Docker Desktop ثم افتح نُبل مجدداً.",
        )
        return 1
    try:
        database = Database()
    except Exception as error:  # noqa: BLE001 - أي فشل فتح يجب أن يُعرض بوضوح لا أن يُسقط التطبيق
        QMessageBox.critical(
            None,
            "تعذّر فتح قاعدة البيانات",
            "تعذّر تهيئة قاعدة البيانات المحلية:\n{}\n\n"
            "تحقّق من مسار البيانات والأذونات، أو استعد نسخة احتياطية.".format(error),
        )
        return 1
    try:
        local_api_bridge = LocalApiBridge(
            database,
            open_asm_ui_root=resource_path("assets/openasm-ui"),
            nubl_ui_root=resource_path("assets/ui_web"),
            port=0,
        )
    except OSError as error:
        QMessageBox.critical(
            None,
            "واجهة الويب المحلية غير متاحة",
            "تعذر تشغيل واجهة Nubl الموحدة: {}".format(error),
        )
        return 1
    # نافذة واحدة: واجهة OpenASM المعدلة، وصفحات Nubl ضمن قائمتها.
    try:
        window = NublOpenAsmWindow(local_api_bridge, database)
        window.showMaximized()
    except Exception as error:  # noqa: BLE001 - واجهة PyInstaller بلا console
        local_api_bridge.stop()
        QMessageBox.critical(
            None,
            "تعذر فتح واجهة OpenASM",
            "تعذر تهيئة واجهة OpenASM المضمنة:\n{}".format(error),
        )
        return 1
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
