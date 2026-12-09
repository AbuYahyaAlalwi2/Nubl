"""Initial Arabic desktop shell for Nubl. Network research is intentionally disabled."""
from __future__ import annotations

import sqlite3
import threading
import uuid
import math
from datetime import datetime, timedelta, timezone
from pathlib import Path

from shiboken6 import delete as delete_qt_object
from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog,
    QApplication, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QMainWindow, QMessageBox,
    QPlainTextEdit, QPushButton, QTabWidget, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from nubl.core.database import Database
from nubl.core.capability_source import validate_policy_source_url
from nubl.core.derivation import DerivationEngine
from nubl.core.evidence import EvidenceStore
from nubl.core.evidence_catalog_snapshot import CatalogSnapshotError
from nubl.core.backup import create_backup
from nubl.core.feedback_outcomes import FeedbackOutcomeError, FeedbackOutcomeStore, OUTCOMES
from nubl.core.finding_promotion import FindingPromotionService, PromotionError
from nubl.core.jobs import JobManager
from nubl.core.parser_lab import DifferentialReport, run_differential
from nubl.core.policy_diff import compare_policy_texts
from nubl.core.policies import extract_scope_candidates
from nubl.core.report_export import ReportExportError, build_local_report
from nubl.core.system_resources import ResourceSnapshot, collect_snapshot
from nubl.ui.report_manifest_dialog import ReportManifestDialog
from nubl.ui.running_runs import MAX_PAGE_SIZE, MAX_TOTAL, RunningRunsPage, read_running_runs
from nubl.ui.evidence_snapshot_worker import (
    SnapshotBusyError,
    SnapshotWorkerState,
    run_snapshot_worker,
)
from nubl.ui.evidence_import_worker import (
    EvidenceImportWorkerState,
    ImportCancelledError,
    run_evidence_import_worker,
)


class _ResourceState:
    """Python-only handoff record shared by one daemon resource thread."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.done = False
        self.result: object = None

    def finish(self, result: object) -> None:
        with self._lock:
            self.result = result
            self.done = True


def _collect_resource_snapshot(state: _ResourceState, limit: int) -> None:
    """Run outside Qt; the target deliberately receives no QWidget/QObject."""
    try:
        snapshot = collect_snapshot(limit=limit)
    except Exception as exc:  # defensive boundary for optional OS APIs
        snapshot = exc
    state.finish(snapshot)


class MainWindow(QMainWindow):
    def __init__(self, data_dir: Path):
        super().__init__()
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db = Database(data_dir / "nubl.sqlite3")
        self.evidence_store = EvidenceStore(data_dir / "evidence", self.db)
        self.evidence_catalog_snapshot = None
        self.derivation_engine = DerivationEngine(self.db, self.evidence_store)
        # This service only records an explicit human selection. It never confirms
        # a finding and does not perform network research or authorization.
        self.finding_promotion_service = FindingPromotionService(self.db)
        # The feedback store owns only its append-only schema and transactions;
        # findings remain the existing database records and are never duplicated.
        # A legacy/incomplete feedback schema must not prevent the rest of the
        # local application from starting; importantly, do not mutate it here.
        self.feedback_store: FeedbackOutcomeStore | None = None
        self._feedback_disabled_reason: str | None = None
        try:
            self.feedback_store = FeedbackOutcomeStore(self.db._conn)
        except (FeedbackOutcomeError, sqlite3.DatabaseError) as exc:
            self._feedback_disabled_reason = str(exc)
        self.jobs = JobManager(self.db)
        self._evidence_snapshot_state: SnapshotWorkerState | None = None
        self._evidence_snapshot_thread: threading.Thread | None = None
        self._evidence_snapshot_generation = 0
        self._evidence_snapshot_pending_generation: int | None = None
        self._evidence_snapshot_closed = False
        self._evidence_snapshot_timer = QTimer(self)
        self._evidence_snapshot_timer.setInterval(50)
        self._evidence_snapshot_timer.timeout.connect(self._poll_evidence_snapshot)
        self._evidence_import_state: EvidenceImportWorkerState | None = None
        self._evidence_import_thread: threading.Thread | None = None
        self._evidence_import_timer = QTimer(self)
        self._evidence_import_timer.setInterval(50)
        self._evidence_import_timer.timeout.connect(self._poll_evidence_import)
        self._evidence_import_closed = False
        self.setWindowTitle("Nubl — مختبر أبحاث المكافآت")
        self.resize(1100, 850)
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)

        tabs = QTabWidget()
        tabs.addTab(self._dashboard(), "لوحة المختبر")
        tabs.addTab(self._programs(), "البرامج والنطاق")
        tabs.addTab(self._capabilities(), "التصاريح المحلية")
        tabs.addTab(self._evidence(), "الأدلة")
        tabs.addTab(self._feedback_outcomes(), "نتائج التقارير")
        tabs.addTab(self._security(), "الأمان والإعدادات")
        tabs.addTab(self._parser_lab(), "مختبر اختلاف المحللات")
        self.setCentralWidget(tabs)
        self._resource_thread: threading.Thread | None = None
        self._resource_state: _ResourceState | None = None
        self._resource_closed = False
        self._resource_timer = QTimer(self)
        self._resource_timer.setInterval(2000)
        self._resource_timer.timeout.connect(self._refresh_resources)
        self._resource_timer.start()
        self._refresh_resources()
        self.statusBar().showMessage(f"بيانات محلية فقط — {data_dir}")

    def _dashboard(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        heading = QLabel("مرحباً بك في Nubl")
        heading.setStyleSheet("font-size: 24px; font-weight: 600; padding: 10px")
        layout.addWidget(heading)
        layout.addWidget(QLabel(
            "نسخة محلية لإدارة البرامج، حفظ نسخ السياسات، تسجيل الأصول للمراجعة، "
            "وتخزين الأدلة ببصمة SHA-256."
        ))
        warning = QLabel(
            "الفحوصات الشبكية وجلب السياسات والذكاء الاصطناعي والمتصفح غير مفعّلة. "
            "استيراد السياسة يقرأ ملفاً محلياً فقط، ولا يرسل بيانات إلى الإنترنت. "
            "مرشحات النطاق لا تصبح مصرحاً بها تلقائياً."
        )
        warning.setWordWrap(True)
        warning.setStyleSheet("background:#fff3cd; color:#664d03; padding:14px; border-radius:6px")
        layout.addWidget(warning)
        resource_heading = QLabel("استهلاك الجهاز والعمليات (قراءة محلية فقط)")
        resource_heading.setStyleSheet("font-size: 16px; font-weight: 600; padding-top: 10px")
        layout.addWidget(resource_heading)
        self.resource_memory_label = QLabel("RAM: جارٍ القياس…")
        self.resource_memory_label.setWordWrap(True)
        layout.addWidget(self.resource_memory_label)
        self.resource_warning_label = QLabel("")
        self.resource_warning_label.setWordWrap(True)
        self.resource_warning_label.setStyleSheet("color:#664d03; background:#fff3cd; padding:6px")
        layout.addWidget(self.resource_warning_label)
        self.resource_process_table = QTableWidget(0, 3)
        self.resource_process_table.setHorizontalHeaderLabels(["PID", "العملية", "RAM"])
        self.resource_process_table.horizontalHeader().setStretchLastSection(True)
        self.resource_process_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.resource_process_table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        layout.addWidget(self.resource_process_table, 1)
        refresh_resources = QPushButton("تحديث قياس الموارد")
        refresh_resources.clicked.connect(self._refresh_resources)
        layout.addWidget(refresh_resources)
        stop = QPushButton("إيقاف طارئ للمهام")
        stop.clicked.connect(self._emergency_stop)
        layout.addWidget(stop)
        self.job_status_label = QLabel("حالة المهام: لا يوجد طلب إيقاف طارئ.")
        self.job_status_label.setObjectName("jobEmergencyStatusLabel")
        self.job_status_label.setWordWrap(True)
        self.job_status_label.setStyleSheet("background:#f8f9fa; padding:8px")
        layout.addWidget(self.job_status_label)
        layout.addWidget(self._running_runs(), 1)
        self._refresh_job_status()
        layout.addStretch(1)
        return page

    def _refresh_job_status(self) -> None:
        if not hasattr(self, "job_status_label"):
            return
        status = self.jobs.status_snapshot()
        if not status["emergency_stop_requested"]:
            self.job_status_label.setText("حالة المهام: لا يوجد طلب إيقاف طارئ.")
            return
        active = int(status["active_count"])
        finished = int(status["emergency_finished"])
        total = int(status["emergency_total"])
        failed = int(status["emergency_failed"])
        if failed:
            self.job_status_label.setText(
                f"فشل حفظ الحالة النهائية لـ {failed} من أصل {total} مهمة بعد طلب الإيقاف. "
                f"انتهت العمال فعلياً لـ {finished} فقط؛ لا يُعد الطلب مكتملاً ولا يمكن إعادة ضبطه. "
                "راجع سجل التشغيل/قاعدة البيانات قبل أي معالجة، ولا يعني الإيقاف التعاوني شفاء هذا الفشل."
            )
            return
        if active:
            self.job_status_label.setText(
                "تم طلب الإيقاف التعاوني؛ ما زالت هناك "
                f"{active} مهمة قيد التصريف (تعمل: {status['running_count']}، "
                f"في الانتظار: {status['queued_count']}، قيد البدء: {status['starting_count']}). "
                "لم تُقتل الخيوط ولم يُفرض إيقاف فوري. "
                "قد يحجب إغلاق التطبيق حتى تعود العمال المتعاونة."
            )
        else:
            self.job_status_label.setText(
                f"اكتمل تصريف طلب الإيقاف التعاوني: انتهت {finished} من أصل {total} مهمة. "
                "تم حفظ الحالات النهائية بنجاح؛ لم تُقتل الخيوط ولم يُفرض إيقاف فوري."
            )

    def _running_runs(self) -> QWidget:
        """Show persisted ``running`` rows without claiming worker liveness."""
        page = QWidget()
        layout = QVBoxLayout(page)
        heading = QLabel("سجلات التشغيل الجاري — قراءة فقط")
        heading.setStyleSheet("font-size: 18px; font-weight: 600; padding: 8px")
        layout.addWidget(heading)
        notice = QLabel(
            "هذه قائمة لسجلات SQLite التي تحمل الحالة running عند فتح التطبيق أو عند طلب التحديث، مع حد لعدد السجلات المعروضة في الصفحة. "
            "قد تكون المهمة جارية فعلاً، أو عالقة بعد عطل/فشل تخزين؛ السجل لا يثبت أن العامل ما زال حياً. "
            "لا يغيّر هذا العرض الحالات، ولا يعيد تشغيل المهام، ولا يفترض الحصرية بين عمليات التطبيق. "
            "أعمدة الهدف والتفاصيل والاستثناءات الخام غير معروضة هنا؛ وقد يتضمن المعرّف أو الاسم بيانات حساسة، "
            "وهما يُعرضان كما حُفظا دون تنقيح."
        )
        notice.setObjectName("runningRunsSafetyNotice")
        notice.setWordWrap(True)
        notice.setStyleSheet("background:#fff3cd; color:#664d03; padding:12px")
        layout.addWidget(notice)

        self.running_runs_table = QTableWidget(0, 3)
        self.running_runs_table.setObjectName("runningRunsTable")
        self.running_runs_table.setHorizontalHeaderLabels(["المعرّف", "اسم التشغيل", "بدأ (UTC)"])
        self.running_runs_table.horizontalHeader().setStretchLastSection(True)
        self.running_runs_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.running_runs_table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        layout.addWidget(self.running_runs_table, 1)

        controls = QHBoxLayout()
        self.running_runs_previous_button = QPushButton("السابقة")
        self.running_runs_previous_button.clicked.connect(
            lambda: self._set_running_runs_page(self.running_runs_page - 1)
        )
        controls.addWidget(self.running_runs_previous_button)
        self.running_runs_page_label = QLabel("صفحة 1 من 1")
        controls.addWidget(self.running_runs_page_label, 1)
        self.running_runs_next_button = QPushButton("التالية")
        self.running_runs_next_button.clicked.connect(
            lambda: self._set_running_runs_page(self.running_runs_page + 1)
        )
        controls.addWidget(self.running_runs_next_button)
        self.running_runs_refresh_button = QPushButton("تحديث السجل")
        self.running_runs_refresh_button.setObjectName("runningRunsRefreshButton")
        self.running_runs_refresh_button.clicked.connect(self._refresh_running_runs)
        controls.addWidget(self.running_runs_refresh_button)
        layout.addLayout(controls)

        self.running_runs_count_label = QLabel("")
        self.running_runs_count_label.setObjectName("runningRunsCountLabel")
        self.running_runs_count_label.setWordWrap(True)
        self.running_runs_count_label.setStyleSheet("color:#664d03; background:#f8f9fa; padding:6px")
        layout.addWidget(self.running_runs_count_label)
        self.running_runs_page = 1
        self.running_runs_page_size = min(25, MAX_PAGE_SIZE)
        self._refresh_running_runs()
        return page

    def _normalize_running_runs_page(self, page: object) -> int | None:
        """Return a bounded page number, or reject an invalid page value."""
        page_size = getattr(self, "running_runs_page_size", min(25, MAX_PAGE_SIZE))
        if (
            isinstance(page_size, bool)
            or not isinstance(page_size, int)
            or not 1 <= page_size <= MAX_PAGE_SIZE
        ):
            page_size = min(25, MAX_PAGE_SIZE)
        max_page = max(1, math.ceil(MAX_TOTAL / page_size))
        if isinstance(page, bool) or not isinstance(page, int):
            return None
        return min(max(1, page), max_page)

    def _set_running_runs_page(self, page: int) -> None:
        if not hasattr(self, "running_runs_page"):
            return
        normalized_page = self._normalize_running_runs_page(page)
        if normalized_page is None:
            return
        self.running_runs_page = normalized_page
        self._refresh_running_runs()

    def _refresh_running_runs(self) -> RunningRunsPage | None:
        if not hasattr(self, "running_runs_table"):
            return None
        page = self._normalize_running_runs_page(getattr(self, "running_runs_page", 1))
        if page is None:
            page = 1
        self.running_runs_page = page

        def safe_read(page: int) -> RunningRunsPage:
            try:
                return read_running_runs(
                    self.db, page=page, page_size=self.running_runs_page_size
                )
            except Exception:
                # Startup and manual refresh must not be taken down by a legacy or
                # concurrently altered SQLite schema; never expose raw exception text.
                return RunningRunsPage(
                    (), 0, page, self.running_runs_page_size,
                    "تعذر قراءة سجل التشغيل المحلي",
                )

        result = safe_read(page)
        result_page = self._normalize_running_runs_page(result.page)
        if result_page is None:
            result_page = page
        if result.page != result_page:
            result = RunningRunsPage(
                result.items,
                result.total,
                result_page,
                result.page_size,
                result.error,
                result.total_truncated,
            )
        if result.error:
            # An error carries no trustworthy pagination state. Keep the UI on a
            # safe first page and do not expose misleading page/count metadata.
            self.running_runs_page = 1
            result = RunningRunsPage(
                result.items,
                result.total,
                1,
                result.page_size,
                result.error,
                result.total_truncated,
            )
        # COUNT and SELECT are separate reads, so concurrent changes can still make
        # a page empty or stale. Re-read once at the bounded last page when COUNT
        # shows the requested page no longer exists; a later refresh may be needed.
        if not result.error and result.page > result.page_count:
            self.running_runs_page = result.page_count
            result = safe_read(self.running_runs_page)
        else:
            self.running_runs_page = result.page
        if result.error:
            # The bounded-page retry may fail after the first read succeeded;
            # normalize again after all reads so error state never leaks page 2+.
            self.running_runs_page = 1
            result = RunningRunsPage(
                result.items,
                result.total,
                1,
                result.page_size,
                result.error,
                result.total_truncated,
            )
        self.running_runs_table.setRowCount(len(result.items))
        for row, item in enumerate(result.items):
            for column, value in enumerate((item.run_id, item.name, item.started_at)):
                self.running_runs_table.setItem(row, column, QTableWidgetItem(value))
        if result.error:
            self.running_runs_count_label.setText(
                f"{result.error}. لم تُحذف أو تُعدّل أي بيانات؛ جرّب التحديث لاحقاً."
            )
        else:
            if result.total_truncated:
                self.running_runs_count_label.setText(
                    f"المعروض {len(result.items)} من السجلات running (حد العرض {MAX_PAGE_SIZE} لكل صفحة). "
                    f"العدد على الأقل {MAX_TOTAL} سجل؛ توجد نتائج إضافية غير قابلة للتصفح."
                )
            else:
                self.running_runs_count_label.setText(
                    f"المعروض {len(result.items)} من أصل {result.total} سجل running "
                    f"(حد العرض {MAX_PAGE_SIZE} لكل صفحة)."
                )
        if result.error:
            self.running_runs_page_label.setText("التنقل غير متاح")
            self.running_runs_previous_button.setEnabled(False)
            self.running_runs_next_button.setEnabled(False)
        else:
            self.running_runs_page_label.setText(f"صفحة {result.page} من {result.page_count}")
            self.running_runs_previous_button.setEnabled(result.page > 1)
            self.running_runs_next_button.setEnabled(result.page < result.page_count)
        return result

    def _refresh_resources(self) -> None:
        """Refresh metrics in a worker; a slow OS API must not block the UI thread."""
        self._refresh_job_status()
        if not hasattr(self, "resource_process_table"):
            return
        if self._resource_closed:
            return
        state = self._resource_state
        if state is not None:
            if not state.done:
                return
            self._apply_resource_snapshot(state.result)
            self._resource_state = None
            self._resource_thread = None
            return
        state = _ResourceState()
        thread = threading.Thread(
            target=_collect_resource_snapshot,
            args=(state, 50),
            name="nubl-resource-snapshot",
            daemon=True,
        )
        self._resource_state = state
        self._resource_thread = thread
        thread.start()

    def _apply_resource_snapshot(self, result: object) -> None:
        if self._resource_closed or not hasattr(self, "resource_process_table"):
            return
        if isinstance(result, Exception):
            exc = result
            self.resource_memory_label.setText("RAM: تعذر القياس")
            self.resource_warning_label.setText(f"تعذر قياس الموارد محلياً: {type(exc).__name__}")
            self.resource_process_table.setRowCount(0)
            return
        snapshot: ResourceSnapshot = result
        if snapshot.memory:
            memory = snapshot.memory
            self.resource_memory_label.setText(
                f"RAM: {memory.used_percent:.1f}% مستخدمة — "
                f"{memory.used_bytes / 1024**3:.2f} من {memory.total_bytes / 1024**3:.2f} GiB "
                f"(المتاح {memory.available_bytes / 1024**3:.2f} GiB) — {snapshot.backend}"
            )
        else:
            self.resource_memory_label.setText(f"RAM: غير متاحة — {snapshot.backend}")
        self.resource_warning_label.setText(snapshot.warning or "")
        self.resource_process_table.setRowCount(len(snapshot.processes))
        for row, process in enumerate(snapshot.processes):
            values = (process.pid, process.name, f"{process.rss_bytes / 1024**2:.1f} MiB")
            for col, value in enumerate(values):
                self.resource_process_table.setItem(row, col, QTableWidgetItem(str(value)))

    def _programs(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(QLabel("البرامج"))
        self.program_table = QTableWidget(0, 3)
        self.program_table.setHorizontalHeaderLabels(["المعرّف", "اسم البرنامج", "رابط السياسة"])
        self.program_table.horizontalHeader().setStretchLastSection(True)
        self.program_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        layout.addWidget(self.program_table, 1)

        program_buttons = QHBoxLayout()
        add_program = QPushButton("إضافة برنامج")
        add_program.clicked.connect(self._add_program)
        program_buttons.addWidget(add_program)
        import_policy = QPushButton("استيراد نسخة سياسة محلية")
        import_policy.clicked.connect(self._import_policy)
        program_buttons.addWidget(import_policy)
        add_asset = QPushButton("تسجيل أصل")
        add_asset.clicked.connect(self._add_asset)
        program_buttons.addWidget(add_asset)
        layout.addLayout(program_buttons)

        layout.addWidget(QLabel("الأصول المسجلة للبرنامج المحدد"))
        self.asset_table = QTableWidget(0, 3)
        self.asset_table.setHorizontalHeaderLabels(["الأصل", "الحالة", "ملاحظات المراجعة"])
        self.asset_table.horizontalHeader().setStretchLastSection(True)
        self.asset_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        layout.addWidget(self.asset_table, 1)
        review_asset = QPushButton("مراجعة حالة الأصل المحدد")
        review_asset.clicked.connect(self._review_asset)
        layout.addWidget(review_asset)

        layout.addWidget(QLabel("نسخ السياسات المحفوظة للبرنامج المحدد"))
        self.policy_table = QTableWidget(0, 4)
        self.policy_table.setHorizontalHeaderLabels(["#", "SHA-256", "التوقيت (UTC)", "حالة المراجعة"])
        self.policy_table.horizontalHeader().setStretchLastSection(True)
        self.policy_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        layout.addWidget(self.policy_table, 1)
        view_policy = QPushButton("عرض النص الأصلي ومراجعته")
        view_policy.clicked.connect(self._open_policy)
        layout.addWidget(view_policy)
        compare_policy = QPushButton("مقارنة أحدث نسختين")
        compare_policy.clicked.connect(self._compare_policies)
        layout.addWidget(compare_policy)

        self.program_table.itemSelectionChanged.connect(self._refresh_assets)
        self.policy_table.itemDoubleClicked.connect(self._open_policy)
        self._refresh_programs()
        return page

    def _capabilities(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        warning = QLabel(
            "التصريح هنا سجل محلي تجريبي للمراجعة فقط، ولا يمنح تصريحاً قانونياً. "
            "الإلغاء يسجل الحالة فقط ولا يوقف أي مهمة قائمة. الفحص الشبكي معطّل، "
            "ولا يوجد تكامل يفتح فحصاً نشطاً أو ينفذه. لا تُقبل الفئات intrusive أو state-changing."
        )
        warning.setWordWrap(True)
        warning.setStyleSheet("background:#fff3cd; color:#664d03; padding:10px")
        layout.addWidget(warning)
        self.capability_table = QTableWidget(0, 7)
        self.capability_table.setHorizontalHeaderLabels(
            ["المعرّف", "البرنامج", "الفئة", "الحالة", "الاعتماد", "الفترة UTC", "النطاق/الإجراءات"]
        )
        self.capability_table.horizontalHeader().setStretchLastSection(True)
        self.capability_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.capability_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.capability_table, 1)
        buttons = QHBoxLayout()
        create = QPushButton("إنشاء تصريح للمراجعة")
        create.clicked.connect(self._create_capability)
        buttons.addWidget(create)
        approve = QPushButton("مراجعة واعتماد صريح")
        approve.clicked.connect(self._approve_capability)
        buttons.addWidget(approve)
        revoke = QPushButton("إلغاء التصريح")
        revoke.clicked.connect(self._revoke_capability)
        buttons.addWidget(revoke)
        refresh = QPushButton("تحديث")
        refresh.clicked.connect(self._refresh_capabilities)
        buttons.addWidget(refresh)
        layout.addLayout(buttons)
        self._refresh_capabilities()
        return page

    def _selected_capability_id(self) -> str | None:
        row = self.capability_table.currentRow()
        item = self.capability_table.item(row, 0) if row >= 0 else None
        return item.text() if item else None

    def _refresh_capabilities(self) -> None:
        if not hasattr(self, "capability_table"):
            return
        programs = {item["id"]: item["name"] for item in self.db.list_programs()}
        items = self.db.list_capabilities()
        self.capability_table.setRowCount(len(items))
        for row, item in enumerate(items):
            period = f"{item['starts_at']} ← {item['expires_at']}"
            scope = f"{', '.join(item['allowed_hosts'])} / {', '.join(item['allowed_actions'])}"
            values = (item["id"], programs.get(item["program_id"], "غير معروف"), item["category"],
                      "ملغى" if item["status"] == "revoked" else "نشط",
                      "معتمد" if item["approved"] else "بانتظار الاعتماد", period, scope)
            for col, value in enumerate(values):
                self.capability_table.setItem(row, col, QTableWidgetItem(str(value)))

    def _create_capability(self) -> None:
        programs = self.db.list_programs()
        if not programs:
            QMessageBox.information(self, "أضف برنامجاً", "أنشئ برنامجاً أولاً قبل إنشاء تصريح محلي.")
            return
        labels = [f"{item['name']} (#{item['id']})" for item in programs]
        selection, ok = QInputDialog.getItem(self, "البرنامج", "اختر البرنامج:", labels, 0, False)
        if not ok:
            return
        program = programs[labels.index(selection)]
        hosts, ok = QInputDialog.getText(self, "المضيفون المسموحون", "قائمة DNS مفصولة بفواصل (يدعم *.example.com):")
        if not ok:
            return
        excluded, ok = QInputDialog.getText(self, "المضيفون المستثنون", "قائمة DNS مستثناة مفصولة بفواصل (اختياري):")
        if not ok:
            return
        actions, ok = QInputDialog.getText(self, "الإجراءات", "قائمة إجراءات passive/active-safe مفصولة بفواصل:")
        if not ok:
            return
        category, ok = QInputDialog.getItem(self, "الفئة", "الفئة المسموحة:", ["passive", "active-safe"], 0, False)
        if not ok:
            return
        now = datetime.now(timezone.utc).replace(microsecond=0)
        starts, ok = QInputDialog.getText(self, "بداية الفترة", "ISO-8601 مع منطقة زمنية:", text=now.isoformat())
        if not ok:
            return
        expires, ok = QInputDialog.getText(self, "نهاية الفترة", "ISO-8601 مع منطقة زمنية:", text=(now + timedelta(days=1)).isoformat())
        if not ok:
            return
        rate, ok = QInputDialog.getText(self, "حد المعدل", "max RPS (موجب):", text="1")
        if not ok:
            return
        concurrency, ok = QInputDialog.getText(self, "حد التوازي", "max concurrency (عدد صحيح موجب):", text="1")
        if not ok:
            return
        source, ok = QInputDialog.getText(self, "مصدر التصريح", "رابط مرجعي HTTP(S) فقط (لا يُفتح ولا يُتحقق من عموميته):", text=program.get("platform_url") or "")
        if not ok:
            return
        try:
            data = {
                "id": f"local-{uuid.uuid4()}", "program_id": program["id"],
                "allowed_hosts": [v.strip() for v in hosts.split(",") if v.strip()],
                "excluded_hosts": [v.strip() for v in excluded.split(",") if v.strip()],
                "allowed_actions": [v.strip() for v in actions.split(",") if v.strip()],
                "category": category, "starts_at": starts.strip(), "expires_at": expires.strip(),
                "max_rps": float(rate), "max_concurrency": int(concurrency),
                # New-input validation only; legacy rows remain readable and untouched.
                "source_url": validate_policy_source_url(source),
                "approved": False, "status": "active",
            }
            self.db.create_capability(data)
        except (TypeError, ValueError, OverflowError, sqlite3.IntegrityError):
            # Do not echo source_url or exception text: it may contain sensitive input.
            QMessageBox.warning(self, "تعذر إنشاء التصريح", "القيمة المدخلة غير صالحة.")
            return
        self._refresh_capabilities()
        QMessageBox.information(self, "تم إنشاء التصريح", "أُنشئ التصريح محلياً بانتظار مراجعة واعتماد صريح. لا يمنح تصريحاً قانونياً.")

    def _approve_capability(self) -> None:
        capability_id = self._selected_capability_id()
        if not capability_id:
            QMessageBox.information(self, "اختر تصريحاً", "حدد تصريحاً للمراجعة أولاً.")
            return
        answer = QMessageBox.question(
            self, "تأكيد الاعتماد المحلي",
            "أؤكد أنني راجعت البرنامج والمضيفين والاستثناءات والإجراءات والفئة والفترة والحدود والمصدر. "
            "هذا اعتماد محلي فقط ولا يمنح تصريحاً قانونياً أو يفعّل الفحص الشبكي.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            changed = self.db.approve_capability(capability_id)
        except (TypeError, ValueError) as exc:
            QMessageBox.warning(self, "رُفض الاعتماد", str(exc))
            return
        if not changed:
            QMessageBox.warning(self, "تعذر الاعتماد", "التصريح غير موجود أو معتمد/ملغى بالفعل.")
        self._refresh_capabilities()

    def _revoke_capability(self) -> None:
        capability_id = self._selected_capability_id()
        if not capability_id:
            QMessageBox.information(self, "اختر تصريحاً", "حدد تصريحاً للإلغاء أولاً.")
            return
        answer = QMessageBox.question(
            self, "تأكيد الإلغاء",
            "سيُسجل إلغاء التصريح في السجل المحلي التجريبي فقط. لا يوقف هذا الإجراء أي مهمة قائمة، "
            "ولا يفتح فحصاً نشطاً أو ينفذه. متابعة؟",
                                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                      QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.db.revoke_capability(capability_id)
        self._refresh_capabilities()

    def _evidence(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        hint = QLabel(
            "استيراد ملف محلي إلى مخزن أدلة للقراءة فقط مع بصمة SHA-256. "
            "يمكن اختيار دليل محفوظ ثم تشغيل قاعدة NUBL-FINDING التجريبية محلياً؛ "
            "الناتج مرشح للمراجعة وليس كشف ثغرة أو تأكيداً تلقائياً. "
            "تنبيه: قد تحتوي metadata المحفوظة على بيانات حساسة؛ لا تُعرض metadata الخام في اللقطة. "
            "البصمة لا تثبت وجود الملفات أو أصالتها، والتعديلات اللاحقة لا تظهر في اللقطة."
        )
        hint.setWordWrap(True)
        layout.addWidget(hint)
        evidence_buttons = QHBoxLayout()
        import_button = QPushButton("استيراد ملف دليل")
        import_button.clicked.connect(self._import_evidence)
        evidence_buttons.addWidget(import_button)
        derive_button = QPushButton("اشتقاق مرشح من المحدد")
        derive_button.clicked.connect(self._derive_selected_evidence)
        evidence_buttons.addWidget(derive_button)
        backup_button = QPushButton("حفظ نسخة SQLite")
        backup_button.clicked.connect(self._save_sqlite_backup)
        evidence_buttons.addWidget(backup_button)
        snapshot_button = QPushButton("إنشاء لقطة مراجعة ثابتة")
        snapshot_button.setObjectName("evidenceSnapshotButton")
        snapshot_button.clicked.connect(self._capture_evidence_snapshot)
        self.evidence_snapshot_button = snapshot_button
        evidence_buttons.addWidget(snapshot_button)
        clear_snapshot_button = QPushButton("العودة للقائمة الحية")
        clear_snapshot_button.clicked.connect(self._clear_evidence_snapshot)
        evidence_buttons.addWidget(clear_snapshot_button)
        layout.addLayout(evidence_buttons)
        self.evidence_table = QTableWidget(0, 5)
        self.evidence_table.setHorizontalHeaderLabels(["النوع", "SHA-256", "الأداة", "التوقيت (UTC)", "الحساسية"])
        self.evidence_table.horizontalHeader().setStretchLastSection(True)
        self.evidence_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.evidence_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.evidence_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.evidence_table, 1)
        self.evidence_page = 1
        self.evidence_page_size = 100
        paging = QHBoxLayout()
        self.evidence_first_button = QPushButton("الأولى")
        self.evidence_first_button.clicked.connect(lambda: self._set_evidence_page(1))
        paging.addWidget(self.evidence_first_button)
        self.evidence_previous_button = QPushButton("السابقة")
        self.evidence_previous_button.clicked.connect(lambda: self._set_evidence_page(self.evidence_page - 1))
        paging.addWidget(self.evidence_previous_button)
        self.evidence_page_label = QLabel("صفحة 1 من 1")
        paging.addWidget(self.evidence_page_label, 1)
        self.evidence_next_button = QPushButton("التالية")
        self.evidence_next_button.clicked.connect(lambda: self._set_evidence_page(self.evidence_page + 1))
        paging.addWidget(self.evidence_next_button)
        self.evidence_last_button = QPushButton("الأخيرة")
        self.evidence_last_button.clicked.connect(self._go_last_evidence_page)
        paging.addWidget(self.evidence_last_button)
        self.evidence_refresh_button = QPushButton("تحديث القائمة")
        self.evidence_refresh_button.clicked.connect(self._refresh_evidence)
        paging.addWidget(self.evidence_refresh_button)
        layout.addLayout(paging)
        self.evidence_count_label = QLabel("")
        self.evidence_count_label.setWordWrap(True)
        self.evidence_count_label.setStyleSheet("color:#664d03; background:#fff3cd; padding:6px")
        layout.addWidget(self.evidence_count_label)
        self._refresh_evidence()
        return page

    def _security(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(QLabel("ضوابط النسخة الحالية"))
        for line in (
            "• لا توجد أداة فحص شبكي أو جلب تلقائي للسياسات.",
            "• نص السياسة المستورد يحفظ محلياً دون تشفير؛ استورد السياسات العامة فقط.",
            "• استخراج أسماء النطاقات يعطي مرشحات تحتاج مراجعة، ولا ينشئ تصريحاً.",
            "• التصاريح يجب أن تكون معتمدة وصالحة ومحددة الأصول والإجراءات.",
            "• إلغاء التصريح سجل محلي تجريبي فقط؛ لا يوقف أي مهمة قائمة ولا يفتح فحصاً نشطاً.",
            "• لا توجد مفاتيح API أو كلمات مرور محفوظة في قاعدة البيانات.",
            "• الإيقاف الطارئ يوقف المهام التعاونية؛ لا يقتل عملية نظام قسراً.",
        ):
            label = QLabel(line)
            label.setWordWrap(True)
            layout.addWidget(label)
        layout.addWidget(QLabel(f"مجلد البيانات: {self.data_dir}"))
        layout.addStretch(1)
        return page

    def _parser_lab(self) -> QWidget:
        """Build the offline parser comparison UI from fixed synthetic cases only."""
        page = QWidget()
        layout = QVBoxLayout(page)
        heading = QLabel("مختبر اختلاف المحللات — حالات اصطناعية محلية")
        heading.setStyleSheet("font-size: 18px; font-weight: 600; padding: 8px")
        layout.addWidget(heading)

        notice = QLabel(
            "هذا فحص حتمي بلا شبكة وبلا قراءة ملفات: الحالات bytes ثابتة داخل التطبيق، "
            "ولا تُفحص أهداف حية. اختلاف parser يعني اختلافاً في التفسير فقط، "
            "وليس إثبات ثغرة ولا تصريحاً قانونياً أو إذناً بالفحص. "
            "لا تُحفظ المواد الأصلية؛ التقرير يحتفظ بنتائج مختصرة وبصمات SHA-256 فقط."
        )
        notice.setObjectName("parserLabSafetyNotice")
        notice.setWordWrap(True)
        notice.setStyleSheet("background:#fff3cd; color:#664d03; padding:12px")
        layout.addWidget(notice)

        self.parser_lab_run_button = QPushButton("تشغيل الحالات الاصطناعية")
        self.parser_lab_run_button.setObjectName("parserLabRunButton")
        self.parser_lab_run_button.clicked.connect(self._run_parser_lab)
        layout.addWidget(self.parser_lab_run_button)

        self.parser_lab_summary = QLabel("لم يُشغّل المختبر بعد.")
        self.parser_lab_summary.setObjectName("parserLabSummary")
        self.parser_lab_summary.setWordWrap(True)
        layout.addWidget(self.parser_lab_summary)

        self.parser_lab_table = QTableWidget(0, 5)
        self.parser_lab_table.setObjectName("parserLabResultsTable")
        self.parser_lab_table.setHorizontalHeaderLabels(
            ["الحالة", "المعرّف", "المحلل الصارم", "المحلل المتسامح", "التفسير"]
        )
        self.parser_lab_table.horizontalHeader().setStretchLastSection(True)
        self.parser_lab_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.parser_lab_table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        layout.addWidget(self.parser_lab_table, 1)
        return page

    @staticmethod
    def _parser_lab_fixtures() -> tuple[tuple[str, bytes], ...]:
        """Return the complete fixture set; never load input from outside the process."""
        return (
            ("سجل-صحيح", b"alpha=one\nbeta=two\n"),
            ("مسافات", b" key = value \n"),
            ("مفتاح-مكرر", b"mode=first\nmode=last\n"),
            ("UTF8-غير-صالح", b"name=ok\xff\n"),
            ("فاصل-مفقود", b"not-a-record\n"),
        )

    @staticmethod
    def _parser_outcome_text(outcome) -> str:
        if not outcome.accepted:
            return f"مرفوض: {outcome.error}"
        return "مقبول: " + ", ".join(f"{key}={value}" for key, value in outcome.records)

    def _run_parser_lab(self) -> DifferentialReport:
        """Run only in-memory fixtures and render no original payload material."""
        report = run_differential(self._parser_lab_fixtures())
        self.parser_lab_table.setRowCount(report.total)
        for row, case in enumerate(report.cases):
            values = (
                "مختلف" if case.status == "disputed" else "متفق",
                case.case_id,
                self._parser_outcome_text(case.left),
                self._parser_outcome_text(case.right),
                "اختلاف تفسير فقط — ليس إثبات ثغرة أو تصريحاً"
                if case.status == "disputed"
                else "نتيجة متكافئة",
            )
            for column, value in enumerate(values):
                self.parser_lab_table.setItem(row, column, QTableWidgetItem(value))
        self.parser_lab_summary.setText(
            f"اكتمل الفحص المحلي: {report.total} حالات، "
            f"{report.disputed} حالة اختلاف. لا توجد أهداف حية ولا مواد أصلية محفوظة."
        )
        return report

    def _feedback_outcomes(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        if self.feedback_store is None:
            message = QLabel(
                "سجل نتائج التقارير معطّل لأن مخططه المحلي غير مكتمل أو تعذر فتحه. "
                "لم تُجرَ أي تغييرات على المخطط أو بيانات المستخدم. "
                f"التفاصيل: {self._feedback_disabled_reason or 'خطأ قاعدة بيانات SQLite'}"
            )
            message.setWordWrap(True)
            message.setStyleSheet("color:#664d03; background:#fff3cd; padding:14px")
            layout.addWidget(message)
            layout.addStretch(1)
            return page
        hint = QLabel(
            "سجل تجريبي محلي لنتائج مراجعة التقارير. تُعرض السجلات الموجودة في findings، "
            "وتُضاف كل نتيجة جديدة كسطر مستقل؛ لا يمكن تعديل أو حذف النتائج السابقة. "
            "هذا الإجراء لا يؤكد التقرير ولا يغيّر حالة finding الأصلية."
        )
        hint.setWordWrap(True)
        layout.addWidget(hint)

        self.feedback_table = QTableWidget(0, 7)
        self.feedback_table.setHorizontalHeaderLabels(
            ["المعرّف", "العنوان", "حالة التقرير", "الثقة", "آخر نتيجة", "وقت التسجيل UTC", "الملاحظة"]
        )
        self.feedback_table.horizontalHeader().setStretchLastSection(True)
        self.feedback_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.feedback_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.feedback_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.feedback_table, 1)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("النتيجة الجديدة:"))
        self.feedback_outcome_combo = QComboBox()
        outcome_labels = {
            "pending": "بانتظار المراجعة", "accepted": "مقبول",
            "duplicate": "مكرر", "invalid": "غير صالح",
            "out_of_scope": "خارج النطاق", "informative": "للمعلومية",
        }
        for outcome in sorted(OUTCOMES):
            self.feedback_outcome_combo.addItem(outcome_labels[outcome], outcome)
        controls.addWidget(self.feedback_outcome_combo)
        controls.addWidget(QLabel("ملاحظة:"))
        self.feedback_note_edit = QPlainTextEdit()
        self.feedback_note_edit.setPlaceholderText("ملاحظة اختيارية (حتى 2000 حرف)")
        self.feedback_note_edit.setMaximumHeight(70)
        controls.addWidget(self.feedback_note_edit, 1)
        save = QPushButton("حفظ النتيجة")
        save.clicked.connect(self._save_feedback_outcome)
        controls.addWidget(save)
        preview = QPushButton("معاينة فهرس metadata للمرشح")
        preview.clicked.connect(self._preview_report_manifest)
        controls.addWidget(preview)
        refresh = QPushButton("تحديث السجل")
        refresh.clicked.connect(self._refresh_feedback_outcomes)
        controls.addWidget(refresh)
        layout.addLayout(controls)
        self._refresh_feedback_outcomes(notify=False)
        return page

    def _feedback_findings(self) -> list[dict]:
        """Read findings without opening a transaction owned by the feedback store."""
        with self.db._lock:
            rows = self.db._conn.execute(
                "SELECT id, title, status, confidence FROM findings ORDER BY created_at DESC, id DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def _refresh_feedback_outcomes(self, *, notify: bool = True) -> bool:
        if not hasattr(self, "feedback_table") or self.feedback_store is None:
            return False
        try:
            findings = self._feedback_findings()
            rows = []
            for finding in findings:
                history = self.feedback_store.list_for_finding(finding["id"])
                latest = history[-1] if history else None
                try:
                    confidence_value = float(finding["confidence"])
                    confidence = (
                        f"{confidence_value:.2f}"
                        if math.isfinite(confidence_value)
                        else "غير صالحة"
                    )
                except (TypeError, ValueError):
                    confidence = "غير صالحة"
                rows.append((
                    finding["id"], finding["title"], finding["status"],
                    confidence,
                    latest["outcome"] if latest else "—",
                    latest["recorded_at"] if latest else "—",
                    latest["note"] if latest else "",
                ))
        except (FeedbackOutcomeError, sqlite3.DatabaseError) as exc:
            self.feedback_table.setRowCount(0)
            if notify:
                QMessageBox.warning(
                    self, "تعذر قراءة سجل النتائج",
                    f"فشلت قراءة feedback من قاعدة البيانات: {exc}. لم تُعرض حالة نجاح.",
                )
            return False
        self.feedback_table.setRowCount(len(rows))
        for row, values in enumerate(rows):
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if col == 0:
                    item.setData(Qt.ItemDataRole.UserRole, values[0])
                self.feedback_table.setItem(row, col, item)
        return True

    def _selected_feedback_finding_id(self) -> str | None:
        row = self.feedback_table.currentRow()
        item = self.feedback_table.item(row, 0) if row >= 0 else None
        return str(item.data(Qt.ItemDataRole.UserRole)) if item else None

    def _save_feedback_outcome(self) -> None:
        finding_id = self._selected_feedback_finding_id()
        if not finding_id:
            QMessageBox.information(self, "اختر تقريراً", "حدد تقريراً موجوداً أولاً لتسجيل النتيجة.")
            return
        outcome = str(self.feedback_outcome_combo.currentData())
        note = self.feedback_note_edit.toPlainText()
        try:
            self.feedback_store.record(finding_id, outcome, note=note)
        except (FeedbackOutcomeError, sqlite3.DatabaseError) as exc:
            QMessageBox.warning(self, "تعذر حفظ النتيجة", str(exc))
            return
        # The write is committed before the subsequent read. If the read-back
        # fails, do not retry implicitly: the outcome may already be present.
        if not self._refresh_feedback_outcomes(notify=False):
            QMessageBox.warning(
                self,
                "تم الحفظ لكن تعذر تحديث القائمة",
                "تم تنفيذ حفظ النتيجة في قاعدة البيانات، لكن تعذر تحديث القائمة. "
                "قد يكون الحفظ قد تم بالفعل؛ حدّث القائمة قبل محاولة إعادة الحفظ لتجنب التكرار.",
            )
            return
        self.feedback_note_edit.clear()
        QMessageBox.information(self, "تم حفظ النتيجة", "أُضيفت النتيجة إلى السجل append-only محلياً.")

    def _preview_report_manifest(self) -> None:
        """Preview a candidate metadata manifest without writing or submitting it."""
        try:
            program = self._selected_program()
            if not program:
                QMessageBox.information(self, "اختر برنامجاً", "حدد البرنامج والـfinding أولاً.")
                return
            finding_id = self._selected_feedback_finding_id()
            if not finding_id:
                QMessageBox.information(self, "اختر finding", "حدد finding أولاً لإنشاء المعاينة.")
                return
            provenance = self.finding_promotion_service.get_provenance(finding_id)
            if provenance is None:
                raise ReportExportError("finding غير موجود أو بلا provenance")
            if provenance.get("program_id") != program["id"]:
                raise ReportExportError("finding لا ينتمي إلى البرنامج المحدد")
            evidence = provenance.get("evidence")
            if not isinstance(evidence, list) or not evidence:
                raise ReportExportError("provenance بلا مراجع أدلة صالحة")
            result = {
                "id": provenance.get("derivation_result_id"),
                "rule_id": provenance.get("rule_id"),
                "rule_version": provenance.get("rule_version"),
                "result_sha256": provenance.get("derivation_result_sha256"),
                "evidence_ids": [item["id"] for item in evidence],
                "evidence_hashes": [item["sha256"] for item in evidence],
            }
            report = build_local_report(result, evidence=evidence)
            dialog = ReportManifestDialog.from_report(report, parent=self)
            dialog.setModal(True)
            dialog.text_edit.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
            dialog.exec()
            dialog.deleteLater()
        except (ReportExportError, PromotionError, sqlite3.DatabaseError, KeyError, TypeError, ValueError) as exc:
            QMessageBox.warning(self, "تعذرت معاينة فهرس التقرير", str(exc))
            return

    def _refresh_programs(self, select_id: int | None = None) -> None:
        items = self.db.list_programs()
        self.program_table.setRowCount(len(items))
        for row, item in enumerate(items):
            for col, value in enumerate((item["id"], item["name"], item["platform_url"] or "")):
                self.program_table.setItem(row, col, QTableWidgetItem(str(value)))
            if select_id is not None and item["id"] == select_id:
                self.program_table.selectRow(row)
                self.program_table.setCurrentCell(row, 0)
        self._refresh_assets()

    def _selected_program(self) -> dict | None:
        row = self.program_table.currentRow()
        if row < 0 or self.program_table.item(row, 0) is None:
            return None
        program_id = int(self.program_table.item(row, 0).text())
        return next((item for item in self.db.list_programs() if item["id"] == program_id), None)

    def _refresh_assets(self) -> None:
        if not hasattr(self, "asset_table"):
            return
        program = self._selected_program()
        assets = self.db.list_assets(program["id"]) if program else []
        policies = self.db.list_policies(program["id"]) if program else []
        labels = {"in_scope": "داخل النطاق (مراجَع يدوياً)",
                  "out_of_scope": "خارج النطاق (مراجَع يدوياً)",
                  "needs_review": "بحاجة إلى مراجعة"}
        self.asset_table.setRowCount(len(assets))
        for row, asset in enumerate(assets):
            values = (asset["host"], labels.get(asset["scope_status"], asset["scope_status"]), asset["notes"])
            for col, value in enumerate(values):
                self.asset_table.setItem(row, col, QTableWidgetItem(str(value)))
        self.policy_table.setRowCount(len(policies))
        for row, policy in enumerate(policies):
            review_status = "تمت مراجعتها يدوياً" if policy["reviewed"] else "بانتظار المراجعة"
            values = (policy["id"], policy["content_sha256"], policy["captured_at"], review_status)
            for col, value in enumerate(values):
                self.policy_table.setItem(row, col, QTableWidgetItem(str(value)))

    def _selected_policy_id(self) -> int | None:
        row = self.policy_table.currentRow()
        if row < 0 or self.policy_table.item(row, 0) is None:
            return None
        return int(self.policy_table.item(row, 0).text())

    def _add_program(self) -> None:
        name, ok = QInputDialog.getText(self, "برنامج جديد", "اسم البرنامج:")
        if not ok or not name.strip():
            return
        url, ok = QInputDialog.getText(self, "رابط السياسة", "رابط السياسة العام (اختياري):")
        if not ok:
            return
        try:
            program_id = self.db.add_program(name, url.strip() or None)
        except Exception as exc:
            QMessageBox.critical(self, "تعذر الحفظ", str(exc))
            return
        self._refresh_programs(select_id=program_id)

    def _add_asset(self) -> None:
        program = self._selected_program()
        if not program:
            QMessageBox.information(self, "اختر برنامجاً", "حدد برنامجاً أولاً لتسجيل الأصل.")
            return
        host, ok = QInputDialog.getText(self, "تسجيل أصل للمراجعة", "اسم DNS أو نمط مثل *.example.com:")
        if not ok or not host.strip():
            return
        options = ["بحاجة إلى مراجعة", "داخل النطاق — بعد مراجعة السياسة", "خارج النطاق — بعد مراجعة السياسة"]
        choice, ok = QInputDialog.getItem(self, "حالة الأصل", "اختر الحالة بناءً على السياسة:", options, 0, False)
        if not ok:
            return
        status = {options[0]: "needs_review", options[1]: "in_scope", options[2]: "out_of_scope"}[choice]
        try:
            self.db.add_asset(program["id"], host, status, "إدخال يدوي؛ راجع نسخة السياسة المحفوظة.")
        except Exception as exc:
            QMessageBox.critical(self, "تعذر تسجيل الأصل", str(exc))
            return
        self._refresh_assets()

    def _review_asset(self) -> None:
        program = self._selected_program()
        row = self.asset_table.currentRow()
        if not program or row < 0 or self.asset_table.item(row, 0) is None:
            QMessageBox.information(self, "اختر أصلاً", "حدد البرنامج والأصل المراد مراجعته أولاً.")
            return
        host = self.asset_table.item(row, 0).text()
        asset = next((a for a in self.db.list_assets(program["id"]) if a["host"] == host), None)
        if not asset:
            return
        options = ["بحاجة إلى مراجعة", "داخل النطاق — بعد مراجعة السياسة", "خارج النطاق — بعد مراجعة السياسة"]
        choice, ok = QInputDialog.getItem(self, "مراجعة الأصل", "اختر حالة الأصل بعد مراجعة السياسة:", options, 0, False)
        if not ok:
            return
        notes, ok = QInputDialog.getText(self, "ملاحظة المراجعة", "اشرح مرجع ومبرر القرار:")
        if not ok:
            return
        status = {options[0]: "needs_review", options[1]: "in_scope", options[2]: "out_of_scope"}[choice]
        try:
            self.db.update_asset_scope(program["id"], asset["id"], status, notes)
        except Exception as exc:
            QMessageBox.warning(self, "تعذر حفظ المراجعة", str(exc))
            return
        self._refresh_assets()

    def _compare_policies(self) -> None:
        program = self._selected_program()
        policies = self.db.list_policies(program["id"]) if program else []
        if len(policies) < 2:
            QMessageBox.information(self, "نسخ غير كافية", "احفظ نسختين على الأقل لمقارنة التغييرات.")
            return
        newest = self.db.get_policy_snapshot(policies[0]["id"])
        previous = self.db.get_policy_snapshot(policies[1]["id"])
        try:
            diff = compare_policy_texts(previous["content"], newest["content"])
        except Exception as exc:
            QMessageBox.warning(self, "تعذرت المقارنة", str(exc))
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("مقارنة أحدث نسختين — لا تعدّل النطاق تلقائياً")
        dialog.resize(900, 650)
        layout = QVBoxLayout(dialog)
        layout.addWidget(QLabel(f"السابقة #{previous['id']} ← الجديدة #{newest['id']}"))
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setPlainText(diff)
        layout.addWidget(text)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()

    def _import_policy(self) -> None:
        programs = self.db.list_programs()
        if not programs:
            QMessageBox.information(self, "أضف برنامجاً", "أنشئ برنامجاً أولاً ثم استورد نسخته المحلية من السياسة.")
            return
        file_name, _ = QFileDialog.getOpenFileName(self, "اختر ملف نص سياسة", "", "Text files (*.txt *.md *.html);;All files (*)")
        if not file_name:
            return
        path = Path(file_name)
        try:
            if path.stat().st_size > 2_000_000:
                raise ValueError("حجم الملف يتجاوز حد 2 MB.")
            content = path.read_bytes().decode("utf-8-sig")
            candidates = extract_scope_candidates(content)
        except UnicodeDecodeError:
            QMessageBox.warning(self, "ترميز غير مدعوم", "تعذر قراءة الملف كـ UTF-8. لم يُحفظ أي محتوى.")
            return
        except Exception as exc:
            QMessageBox.warning(self, "تعذر تحليل الملف", str(exc))
            return

        labels = [f"{item['name']} (#{item['id']})" for item in programs]
        selection, ok = QInputDialog.getItem(self, "البرنامج", "اربط نسخة السياسة ببرنامج:", labels, 0, False)
        if not ok:
            return
        program = programs[labels.index(selection)]
        default_url = program["platform_url"] or ""
        source_url, ok = QInputDialog.getText(self, "مصدر السياسة", "رابط السياسة العام (مرجع فقط؛ لن يُفتح):", text=default_url)
        if not ok:
            return
        answer = QMessageBox.question(
            self,
            "حفظ محلي",
            "سيُحفظ نص السياسة محلياً دون تشفير، وقد يحتوي الملف على معلومات حساسة. "
            "لن يُرسل شيء إلى الإنترنت. تابع فقط إذا كان الملف مناسباً للحفظ المحلي.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            snapshot = self.db.add_policy_snapshot(program["id"], source_url, content)
        except Exception as exc:
            QMessageBox.warning(self, "تعذر حفظ السياسة", str(exc))
            return

        if candidates:
            rendered = "\n".join(f"• {item.host} — السطر {item.line_number}" for item in candidates[:100])
            if len(candidates) > 100:
                rendered += f"\n… وعناصر أخرى ({len(candidates)} مرشحاً إجمالاً)"
            prefix = "تطابق المحتوى مع نسخة محفوظة سابقاً" if snapshot["duplicate"] else "حُفظت نسخة جديدة"
            prompt = (
                f"{prefix} #{snapshot['id']} ببصمة SHA-256:\n{snapshot['content_sha256']}\n\n"
                f"مرشحات مستخرجة (ليست تصريحاً):\n{rendered}\n\n"
                "هل تريد تسجيل هذه المرشحات كأصول «بحاجة إلى مراجعة»؟ لن يُعلّم أي منها داخل النطاق."
            )
            if QMessageBox.question(self, "مراجعة مرشحات النطاق", prompt,
                                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                    QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes:
                inserted = 0
                for candidate in candidates:
                    try:
                        self.db.add_asset(
                            program["id"], candidate.host, "needs_review",
                            f"مرشح من نسخة السياسة #{snapshot['id']}، السطر {candidate.line_number}؛ يحتاج مراجعة بشرية.",
                        )
                        inserted += 1
                    except sqlite3.IntegrityError:
                        continue  # The same asset was already entered for this program.
                    except Exception as exc:
                        QMessageBox.warning(self, "توقف التسجيل", f"أُضيف {inserted} مرشحاً قبل الخطأ:\n{exc}")
                        break
        else:
            QMessageBox.information(
                self, "تم الحفظ",
                f"حُفظت نسخة السياسة #{snapshot['id']} ببصمة SHA-256:\n{snapshot['content_sha256']}\n"
                "لم يُعثر على مرشحات DNS تلقائياً.",
            )
        self._refresh_assets()

    def _open_policy(self, *_args) -> None:
        policy_id = self._selected_policy_id()
        if policy_id is None:
            QMessageBox.information(self, "اختر نسخة", "حدد نسخة سياسة محفوظة أولاً.")
            return
        policy = self.db.get_policy_snapshot(policy_id)
        if not policy:
            QMessageBox.warning(self, "غير موجودة", "لم تعد نسخة السياسة متاحة.")
            return
        dialog = QDialog(self)
        dialog.setWindowTitle(f"نسخة السياسة #{policy_id} — نص أصلي للقراءة فقط")
        dialog.resize(950, 700)
        layout = QVBoxLayout(dialog)
        metadata = QLabel(
            f"المصدر: {policy['source_url']}\nالتاريخ UTC: {policy['captured_at']}\n"
            f"SHA-256: {policy['content_sha256']}"
        )
        metadata.setWordWrap(True)
        layout.addWidget(metadata)
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setPlainText(policy["content"])
        layout.addWidget(text)
        reviewed = QCheckBox("راجعت النص الأصلي وتأكدت من دقته بالنسبة إلى هذا البرنامج")
        reviewed.setChecked(bool(policy["reviewed"]))
        layout.addWidget(reviewed)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()
        if reviewed.isChecked() != bool(policy["reviewed"]):
            self.db.mark_policy_reviewed(policy_id, reviewed.isChecked())
            self._refresh_assets()

    def _import_evidence(self) -> None:
        if self._evidence_import_thread is not None:
            QMessageBox.information(self, "استيراد جارٍ", "يوجد استيراد محلي قيد التنفيذ؛ انتظر نتيجته.")
            return
        programs = self.db.list_programs()
        if not programs:
            QMessageBox.information(self, "أضف برنامجاً", "أنشئ برنامجاً أولاً قبل استيراد دليل وربطه به.")
            return
        labels = [f"{item['name']} (#{item['id']})" for item in programs]
        selection, ok = QInputDialog.getItem(self, "البرنامج", "اربط الدليل بالبرنامج:", labels, 0, False)
        if not ok:
            return
        program = programs[labels.index(selection)]
        file_path, _ = QFileDialog.getOpenFileName(self, "اختر ملف دليل")
        if not file_path:
            return
        kind, ok = QInputDialog.getText(self, "نوع الدليل", "مثال: local_note أو policy_snapshot:")
        if not ok or not kind.strip():
            return
        state = EvidenceImportWorkerState()
        thread = threading.Thread(
            target=run_evidence_import_worker,
            args=(state, file_path, self.evidence_store.root, self.db.path),
            kwargs={"kind": kind.strip(), "program_id": program["id"]},
            name="nubl-evidence-import",
            daemon=True,
        )
        self._evidence_import_state = state
        self._evidence_import_thread = thread
        self._evidence_import_timer.start()
        try:
            thread.start()
        except Exception as exc:
            self._evidence_import_timer.stop()
            self._evidence_import_state = None
            self._evidence_import_thread = None
            QMessageBox.warning(self, "تعذر بدء الاستيراد", f"النوع: {type(exc).__name__}.")

    def _poll_evidence_import(self) -> None:
        state = self._evidence_import_state
        if state is None or not state.done:
            return
        self._evidence_import_timer.stop()
        self._evidence_import_state = None
        self._evidence_import_thread = None
        if self._evidence_import_closed:
            return
        result = state.result
        if isinstance(result, ImportCancelledError):
            QMessageBox.information(self, "أُلغي الاستيراد", "أُلغي الاستيراد قبل نشر الدليل.")
            return
        if isinstance(result, Exception):
            QMessageBox.critical(
                self, "تعذر الاستيراد",
                f"تعذر الاستيراد المحلي (النوع: {type(result).__name__}). لم تُعرض تفاصيل الملف.",
            )
            return
        self._invalidate_evidence_snapshot()
        self._refresh_evidence()
        QMessageBox.information(self, "تم حفظ الدليل", f"SHA-256:\n{result['sha256']}")

    def _capture_evidence_snapshot(self) -> None:
        """Start a bounded, transaction-consistent capture outside the GUI thread."""
        if not hasattr(self, "evidence_table") or self._evidence_snapshot_closed:
            return
        if self._evidence_snapshot_thread is not None:
            return
        self._evidence_snapshot_generation += 1
        self._evidence_snapshot_pending_generation = self._evidence_snapshot_generation
        state = SnapshotWorkerState()
        thread = threading.Thread(
            target=run_snapshot_worker,
            args=(state, self.db.path),
            name="nubl-evidence-snapshot",
            daemon=True,
        )
        self._evidence_snapshot_state = state
        self._evidence_snapshot_thread = thread
        self.evidence_snapshot_button.setEnabled(False)
        self.evidence_count_label.setText(
            "جارٍ إنشاء لقطة محلية متسقة في عامل منفصل… لا تُعرض metadata الخام."
        )
        self._evidence_snapshot_timer.start()
        try:
            thread.start()
        except Exception as exc:
            self._evidence_snapshot_timer.stop()
            self._evidence_snapshot_state = None
            self._evidence_snapshot_thread = None
            self._evidence_snapshot_pending_generation = None
            self.evidence_snapshot_button.setEnabled(True)
            self._refresh_evidence()
            QMessageBox.warning(
                self,
                "تعذر بدء لقطة الأدلة",
                "تعذر بدء العامل المحلي للقطة الأدلة. "
                f"النوع: {type(exc).__name__}.",
            )

    def _invalidate_evidence_snapshot(self) -> None:
        """Invalidate snapshot results without cancelling or replacing workers."""
        self._evidence_snapshot_generation += 1
        self.evidence_catalog_snapshot = None

    def _poll_evidence_snapshot(self) -> None:
        state = self._evidence_snapshot_state
        if state is None or not state.done:
            return
        self._evidence_snapshot_timer.stop()
        self._evidence_snapshot_state = None
        self._evidence_snapshot_thread = None
        pending_generation = self._evidence_snapshot_pending_generation
        self._evidence_snapshot_pending_generation = None
        if self._evidence_snapshot_closed or not hasattr(self, "evidence_table"):
            return
        self.evidence_snapshot_button.setEnabled(True)
        result = state.result
        # The worker is consumed above, but an import or live-view switch may
        # have invalidated its result while it was running.
        if pending_generation != self._evidence_snapshot_generation:
            return
        if isinstance(result, Exception):
            if isinstance(result, SnapshotBusyError):
                self._refresh_evidence()
                QMessageBox.information(
                    self, "لقطة الأدلة مشغولة",
                    "BUSY: توجد لقطة أدلة أخرى قيد التنفيذ في هذه العملية. "
                    "انتظر انتهاءها ثم أعد المحاولة.",
                )
                return
            QMessageBox.warning(
                self, "تعذر إنشاء لقطة الأدلة",
                "تعذر إنشاء اللقطة المحلية (خطأ SQLite أو حد أمان). "
                f"النوع: {type(result).__name__}. لم تُعرض تفاصيل داخلية.",
            )
            self._refresh_evidence()
            return
        self.evidence_catalog_snapshot = result
        self.evidence_page = 1
        self._refresh_evidence()

    def _clear_evidence_snapshot(self) -> None:
        """Return to the live database-backed evidence list."""
        self._invalidate_evidence_snapshot()
        self.evidence_page = 1
        self._refresh_evidence()

    def _refresh_evidence(self, requested_page: int | None = None, *, page=None) -> bool:
        if not hasattr(self, "evidence_table"):
            return False
        snapshot = self.evidence_catalog_snapshot
        try:
            if snapshot is not None:
                requested_page = self.evidence_page if requested_page is None else requested_page
                if type(requested_page) is not int or requested_page < 1:
                    raise ValueError("page must be a positive integer")
                page_count = max(1, math.ceil(snapshot.total / self.evidence_page_size))
                if requested_page > page_count:
                    requested_page = page_count
                snapshot_page = snapshot.page(
                    offset=(requested_page - 1) * self.evidence_page_size,
                    limit=self.evidence_page_size,
                )
                items = list(snapshot_page.records)
                total = snapshot.total
                current_page = requested_page
                page_size = self.evidence_page_size
                has_previous = current_page > 1
                has_next = current_page < page_count
                snapshot_digest = snapshot.sha256
            else:
                if page is None:
                    requested_page = self.evidence_page if requested_page is None else requested_page
                    page = self.db.list_evidence_page(requested_page, self.evidence_page_size)
                # A delete can make the current page empty or out of range. Clamp and
                # re-read only when the first result proves that clamping is needed.
                if page.page > page.page_count and page.total:
                    page = self.db.list_evidence_page(page.page_count, self.evidence_page_size)
                elif page.page > 1 and not page.items and not page.total:
                    page = self.db.list_evidence_page(1, self.evidence_page_size)
                items = page.items
                total = page.total
                current_page = page.page
                page_size = page.page_size
                has_previous = page.has_previous
                has_next = page.has_next
                snapshot_digest = None
        except (sqlite3.DatabaseError, ValueError, CatalogSnapshotError) as exc:
            QMessageBox.warning(
                self, "تعذر تحديث قائمة الأدلة",
                "تعذر تحديث القائمة المحلية. لم تُعرض تفاصيل داخلية؛ "
                f"نوع الخطأ: {type(exc).__name__}.",
            )
            return False
        self.evidence_table.setRowCount(len(items))
        for row, item in enumerate(items):
            values = (item["kind"], item["sha256"], item["tool_name"], item["captured_at"], item["sensitivity"])
            for col, value in enumerate(values):
                table_item = QTableWidgetItem(str(value))
                if col == 0:
                    table_item.setData(Qt.ItemDataRole.UserRole, item["id"])
                self.evidence_table.setItem(row, col, table_item)
        self.evidence_page = current_page
        page_count = max(1, math.ceil(total / page_size))
        first = (self.evidence_page - 1) * page_size + 1 if total else 0
        last = min(self.evidence_page * page_size, total)
        self.evidence_page_label.setText(f"صفحة {self.evidence_page} من {page_count}")
        if snapshot_digest:
            message = (
                f"عرض {first}–{last} من {total} دليلاً — لقطة ثابتة للمراجعة. "
                f"SHA-256: {snapshot_digest}"
            )
        else:
            message = (
                f"عرض {first}–{last} من {total} دليلاً — الحد {page_size}. "
                "القائمة حيّة وليست لقطة ثابتة؛ قد تتغير الصفحات عند إضافة أو حذف أدلة، فاضغط «تحديث القائمة»."
            )
        self.evidence_count_label.setText(message)
        self.evidence_first_button.setEnabled(has_previous)
        self.evidence_previous_button.setEnabled(has_previous)
        self.evidence_next_button.setEnabled(has_next)
        self.evidence_last_button.setEnabled(has_next)
        return True

    def _set_evidence_page(self, page: int) -> None:
        try:
            if self.evidence_catalog_snapshot is not None:
                self._refresh_evidence(page)
                return
            # Validate through the database contract before changing UI state.
            # This also rejects bools, floats, strings, and oversized pages.
            page_result = self.db.list_evidence_page(page, self.evidence_page_size)
            self._refresh_evidence(page, page=page_result)
        except (TypeError, ValueError, sqlite3.DatabaseError) as exc:
            QMessageBox.warning(
                self, "تعذر عرض صفحة الأدلة",
                "تعذر عرض الصفحة المحلية. لم تُعرض تفاصيل داخلية؛ "
                f"نوع الخطأ: {type(exc).__name__}.",
            )

    def _go_last_evidence_page(self) -> None:
        try:
            if self.evidence_catalog_snapshot is not None:
                self._refresh_evidence(max(1, math.ceil(
                    self.evidence_catalog_snapshot.total / self.evidence_page_size
                )))
                return
            page = self.db.list_evidence_page(1, self.evidence_page_size)
            self._set_evidence_page(page.page_count)
        except (TypeError, ValueError, sqlite3.DatabaseError) as exc:
            QMessageBox.warning(
                self, "تعذر عرض صفحة الأدلة",
                "تعذر عرض الصفحة المحلية. لم تُعرض تفاصيل داخلية؛ "
                f"نوع الخطأ: {type(exc).__name__}.",
            )

    def _selected_evidence_ids(self) -> list[str]:
        """Return selected evidence IDs, preserving table order and removing duplicates."""
        ids: list[str] = []
        selected_rows = {index.row() for index in self.evidence_table.selectionModel().selectedRows()}
        if not selected_rows and self.evidence_table.currentRow() >= 0:
            selected_rows.add(self.evidence_table.currentRow())
        for row in sorted(selected_rows):
            item = self.evidence_table.item(row, 0)
            evidence_id = item.data(Qt.ItemDataRole.UserRole) if item else None
            if evidence_id and evidence_id not in ids:
                ids.append(str(evidence_id))
        return ids

    def _derive_selected_evidence(self) -> None:
        evidence_ids = self._selected_evidence_ids()
        if not evidence_ids:
            QMessageBox.information(self, "اختر دليلاً", "حدد دليلاً محفوظاً واحداً على الأقل قبل الاشتقاق.")
            return
        try:
            result = self.derivation_engine.derive(evidence_ids)
        except Exception as exc:
            QMessageBox.warning(self, "تعذر الاشتقاق", str(exc))
            return
        self._present_derivation_result(result)

    def _present_derivation_result(self, result) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("مراجعة مرشح — NUBL-FINDING")
        dialog.resize(760, 520)
        layout = QVBoxLayout(dialog)
        warning = QLabel(
            "هذه نتيجة مرشحة تجريبية من قاعدة NUBL-FINDING المحلية. "
            "ليست كشف ثغرة، وليست تأكيداً تلقائياً، ويجب مراجعة الدليل يدوياً."
        )
        warning.setWordWrap(True)
        warning.setStyleSheet("background:#fff3cd; color:#664d03; padding:12px; border-radius:6px")
        layout.addWidget(warning)
        details = QPlainTextEdit()
        details.setReadOnly(True)
        details.setPlainText(
            f"الحالة: مرشح (غير مؤكد)\n"
            f"القاعدة: {result.rule_id}@{result.rule_version}\n"
            f"العنوان: {result.title}\n"
            f"الثقة الإرشادية: {result.confidence:.2f}\n"
            f"المعرف: {result.id}\n"
            f"الأدلة المحددة (مراجع): {', '.join(result.evidence_ids)}\n"
            f"بصمات الأدلة: {', '.join(result.evidence_hashes)}\n\n"
            f"التفاصيل:\n{result.detail}\n\n"
            f"SHA-256 للنتيجة: {result.result_sha256}"
        )
        layout.addWidget(details)
        reviewed = QCheckBox("راجعت المرشح والدليل والمراجع أعلاه صراحةً؛ اخترت الترقية إلى سجل candidate")
        reviewed.setObjectName("promotionReviewCheckbox")
        layout.addWidget(reviewed)
        reviewer = QLineEdit()
        reviewer.setObjectName("promotionReviewerId")
        reviewer.setPlaceholderText("معرّف المراجع (مطلوب، مثال: alice)")
        layout.addWidget(reviewer)
        note = QPlainTextEdit()
        note.setObjectName("promotionSelectionNote")
        note.setPlaceholderText("ملاحظة المراجعة (اختيارية، حتى 2000 حرف)")
        note.setMaximumHeight(80)
        layout.addWidget(note)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        promote = buttons.addButton("ترقية المرشح بعد المراجعة", QDialogButtonBox.ButtonRole.AcceptRole)
        promote.setObjectName("promoteCandidateButton")
        buttons.rejected.connect(dialog.reject)
        def promote_candidate() -> None:
            if not reviewed.isChecked():
                QMessageBox.warning(dialog, "مراجعة مطلوبة", "فعّل checkbox بعد مراجعة المرشح والدليل والمراجع.")
                return
            try:
                promotion = self.finding_promotion_service.promote(
                    result.id, selected=True, reviewer_id=reviewer.text().strip(),
                    selection_note=note.toPlainText(),
                )
            except (PromotionError, sqlite3.DatabaseError) as exc:
                QMessageBox.warning(dialog, "تعذرت ترقية المرشح", str(exc))
                return
            QMessageBox.information(
                dialog, "تم تسجيل الاختيار البشري",
                f"تم حفظ المرشح في سجل findings بالمعرف:\n{promotion.finding_id}\n\n"
                "الحالة ما زالت candidate وغير مؤكدة. لم تُثبت ثغرة ولم يُجرَ بحث شبكي أو مصادقة تصريح.",
            )
            dialog.accept()
        promote.clicked.connect(promote_candidate)
        layout.addWidget(buttons)
        dialog.exec()
        # The modal loop can be closed by a test or by the user. Destroy this
        # child now rather than deferring it until parent/QApplication teardown.
        delete_qt_object(dialog)

    def _save_sqlite_backup(self) -> None:
        archive_path, _ = QFileDialog.getSaveFileName(
            self, "حفظ نسخة SQLite", str(self.data_dir / "nubl-backup.zip"), "ZIP files (*.zip);;All files (*)"
        )
        if not archive_path:
            return
        answer = QMessageBox.warning(
            self,
            "تحذير قبل حفظ النسخة",
            "ستُحفظ نسخة SQLite محلية غير مشفرة. ملفات الأدلة خارج قاعدة البيانات غير مشمولة في هذه النسخة، "
            "ولا توجد استعادة تلقائية أو استعادة لقاعدة مفتوحة من هذا الحوار. تابع؟",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            archive = create_backup(self.db, archive_path)
        except Exception as exc:
            QMessageBox.warning(self, "تعذر حفظ النسخة", str(exc))
            return
        QMessageBox.information(
            self,
            "تم حفظ نسخة SQLite",
            f"حُفظت النسخة محلياً هنا:\n{archive}\n\n"
            "تنبيه: ملفات الأدلة غير مشمولة، والنسخة غير مشفرة.",
        )

    def _emergency_stop(self) -> None:
        count = self.jobs.emergency_stop()
        self._refresh_job_status()
        QMessageBox.information(self, "الإيقاف الطارئ", f"تم إرسال إشارة الإيقاف إلى {count} مهمة.")

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._evidence_import_closed = True
        self._evidence_import_timer.stop()
        if self._evidence_import_state is not None:
            self._evidence_import_state.cancel()
        # Do not join: the worker owns its DB connection and close must not wait
        # on file I/O. Cancellation is cooperative and cannot undo a publication
        # that has already entered EvidenceStore.save().
        self._evidence_import_state = None
        self._evidence_import_thread = None
        self._evidence_snapshot_closed = True
        self._evidence_snapshot_timer.stop()
        # The worker owns its SQLite connection and is daemonized. Detach it
        # without join: closing the window must never wait on SQLite I/O.
        self._evidence_snapshot_state = None
        self._evidence_snapshot_thread = None
        self._resource_closed = True
        self._resource_timer.stop()
        # Detach immediately. The daemon thread owns only Python state until
        # its OS call returns; it never owns or touches Qt objects.
        self._resource_state = None
        self._resource_thread = None
        self.jobs.close()
        self.db.close()
        event.accept()
