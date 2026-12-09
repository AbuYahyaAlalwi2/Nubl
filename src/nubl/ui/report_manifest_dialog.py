"""Read-only preview dialog for candidate metadata manifests.

The dialog is intentionally presentation-only: it does not write, send, or copy
text.  Callers may pass text produced by :mod:`nubl.core.report_export`, or use
``from_report`` to have this module obtain it through ``export_markdown``.
"""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QPlainTextEdit,
    QVBoxLayout,
)

from nubl.core.report_export import export_markdown


_WARNING_TEXT = (
    "هذا فهرس metadata لمرشح فقط، وليس تقريراً مكتملاً، "
    "ولا يضمن إزالة الأسرار. قد تكون المعرفات والبصمات حساسة."
)


class ReportManifestDialog(QDialog):
    """Display candidate Markdown metadata without side effects.

    ``markdown_text`` is copied into a read-only editor.  No file, network,
    clipboard, or confirmation action is performed by this dialog.
    """

    def __init__(self, markdown_text: str, parent: Any = None) -> None:
        if not isinstance(markdown_text, str):
            raise TypeError("markdown_text must be a string")
        super().__init__(parent)
        self.setWindowTitle("معاينة فهرس التقرير المرشح")
        self.setModal(False)
        self.setLayoutDirection(Qt.LayoutDirection.RightToLeft)

        warning = QLabel(_WARNING_TEXT, self)
        warning.setWordWrap(True)
        warning.setObjectName("manifestWarning")

        self.text_edit = QPlainTextEdit(self)
        self.text_edit.setObjectName("manifestText")
        self.text_edit.setPlainText(markdown_text)
        self.text_edit.setReadOnly(True)
        self.text_edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.text_edit.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Close,
            parent=self,
        )
        buttons.setObjectName("closeButtons")
        buttons.rejected.connect(self.reject)
        buttons.accepted.connect(self.accept)

        layout = QVBoxLayout(self)
        layout.addWidget(warning)
        layout.addWidget(self.text_edit, 1)
        layout.addWidget(buttons)
        self.resize(780, 560)

    @classmethod
    def from_report(cls, report: Any, parent: Any = None) -> "ReportManifestDialog":
        """Create a preview using only ``nubl.core.report_export`` output."""
        return cls(export_markdown(report), parent)


__all__ = ["ReportManifestDialog"]
