"""Initial Arabic desktop shell for Nubl. Network research is intentionally disabled."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog, QFormLayout, QInputDialog, QLabel, QLineEdit, QMainWindow,
    QMessageBox, QPushButton, QTabWidget, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QWidget,
)

from nubl.core.database import Database
from nubl.core.evidence import EvidenceStore
from nubl.core.jobs import JobManager


class MainWindow(QMainWindow):
    def __init__(self, data_dir: Path):
        super().__init__()
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db = Database(data_dir / "nubl.sqlite3")
        self.evidence_store = EvidenceStore(data_dir / "evidence", self.db)
        self.jobs = JobManager(self.db)
        self.setWindowTitle("Nubl — مختبر أبحاث المكافآت")
        self.resize(1000, 680)
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)

        tabs = QTabWidget()
        tabs.addTab(self._dashboard(), "لوحة المختبر")
        tabs.addTab(self._programs(), "البرامج والنطاق")
        tabs.addTab(self._evidence(), "الأدلة")
        tabs.addTab(self._security(), "الأمان والإعدادات")
        self.setCentralWidget(tabs)
        self.statusBar().showMessage(f"بيانات محلية فقط — {data_dir}")

    def _dashboard(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        heading = QLabel("مرحباً بك في Nubl")
        heading.setStyleSheet("font-size: 24px; font-weight: 600; padding: 10px")
        layout.addWidget(heading)
        layout.addWidget(QLabel(
            "هذه نسخة تأسيسية محلية: إدارة البرامج، تخزين الأدلة مع SHA-256، "
            "والتحقق الأساسي من النطاق والتصاريح."
        ))
        warning = QLabel(
            "الفحوصات الشبكية النشطة، جمع المصادر الخارجية، الذكاء الاصطناعي، "
            "المتصفح، ومختبرات الاختبار المتقدمة غير مفعّلة بعد. لا يبدأ التطبيق "
            "أي اتصال بهدف تلقائياً."
        )
        warning.setWordWrap(True)
        warning.setStyleSheet("background:#fff3cd; color:#664d03; padding:14px; border-radius:6px")
        layout.addWidget(warning)
        stop = QPushButton("إيقاف طارئ للمهام")
        stop.clicked.connect(self._emergency_stop)
        layout.addWidget(stop)
        layout.addStretch(1)
        return page

    def _programs(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        self.program_table = QTableWidget(0, 3)
        self.program_table.setHorizontalHeaderLabels(["المعرّف", "اسم البرنامج", "رابط المنصة"])
        self.program_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.program_table)
        add = QPushButton("إضافة برنامج")
        add.clicked.connect(self._add_program)
        layout.addWidget(add)
        self._refresh_programs()
        return page

    def _evidence(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        hint = QLabel("استيراد ملف محلي إلى مخزن أدلة للقراءة فقط مع بصمة SHA-256. لا تُضف ملفات تحتوي أسراراً أو بيانات شخصية.")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        import_button = QPushButton("استيراد ملف دليل")
        import_button.clicked.connect(self._import_evidence)
        layout.addWidget(import_button)
        self.evidence_table = QTableWidget(0, 5)
        self.evidence_table.setHorizontalHeaderLabels(["النوع", "SHA-256", "الأداة", "التوقيت (UTC)", "الحساسية"])
        self.evidence_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.evidence_table)
        self._refresh_evidence()
        return page

    def _security(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(QLabel("ضوابط النسخة الحالية"))
        for line in (
            "• لا توجد أداة فحص شبكي مدمجة أو تشغيل تلقائي على أهداف.",
            "• التصاريح يجب أن تكون معتمدة وصالحة ومحددة الأصول والإجراءات.",
            "• لا توجد مفاتيح API أو كلمات مرور محفوظة في قاعدة البيانات.",
            "• ملفات الأدلة تحفظ محلياً، وتُسجّل بصماتها وتوقيتاتها.",
            "• الإيقاف الطارئ يوقف المهام التعاونية؛ لا يقتل عملية نظام قسراً.",
        ):
            label = QLabel(line)
            label.setWordWrap(True)
            layout.addWidget(label)
        layout.addWidget(QLabel(f"مجلد البيانات: {self.data_dir}"))
        layout.addStretch(1)
        return page

    def _refresh_programs(self) -> None:
        items = self.db.list_programs()
        self.program_table.setRowCount(len(items))
        for row, item in enumerate(items):
            for col, value in enumerate((item["id"], item["name"], item["platform_url"] or "")):
                self.program_table.setItem(row, col, QTableWidgetItem(str(value)))

    def _add_program(self) -> None:
        name, ok = QInputDialog.getText(self, "برنامج جديد", "اسم البرنامج:")
        if not ok or not name.strip():
            return
        url, ok = QInputDialog.getText(self, "رابط السياسة", "رابط المنصة/السياسة (اختياري):")
        if not ok:
            return
        try:
            self.db.add_program(name, url.strip() or None)
        except Exception as exc:
            QMessageBox.critical(self, "تعذر الحفظ", str(exc))
            return
        self._refresh_programs()

    def _import_evidence(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(self, "اختر ملف دليل")
        if not file_path:
            return
        kind, ok = QInputDialog.getText(self, "نوع الدليل", "مثال: policy_snapshot أو local_note:")
        if not ok or not kind.strip():
            return
        try:
            path = Path(file_path)
            item = self.evidence_store.save(
                path.read_bytes(), kind=kind, tool_name="manual-import", tool_version="0.1.0",
                sensitivity="unclassified", metadata={"source_filename": path.name},
            )
        except Exception as exc:
            QMessageBox.critical(self, "تعذر الاستيراد", str(exc))
            return
        QMessageBox.information(self, "تم حفظ الدليل", f"SHA-256:\n{item['sha256']}")
        self._refresh_evidence()

    def _refresh_evidence(self) -> None:
        if not hasattr(self, "evidence_table"):
            return
        items = self.db.list_evidence()
        self.evidence_table.setRowCount(len(items))
        for row, item in enumerate(items):
            values = (item["kind"], item["sha256"], item["tool_name"], item["captured_at"], item["sensitivity"])
            for col, value in enumerate(values):
                self.evidence_table.setItem(row, col, QTableWidgetItem(str(value)))

    def _emergency_stop(self) -> None:
        count = self.jobs.emergency_stop()
        QMessageBox.information(self, "الإيقاف الطارئ", f"تم إرسال إشارة الإيقاف إلى {count} مهمة.")

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API
        self.jobs.close()
        self.db.close()
        event.accept()
