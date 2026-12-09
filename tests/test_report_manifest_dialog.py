from __future__ import annotations

import os
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication, QDialogButtonBox, QPlainTextEdit
    from nubl.ui.report_manifest_dialog import ReportManifestDialog
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is required for this GUI test")
class ReportManifestDialogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_warning_message_identifies_candidate_metadata_and_sensitive_values(self) -> None:
        dialog = ReportManifestDialog("# candidate")
        try:
            warning = dialog.findChild(object, "manifestWarning")
            self.assertIsNotNone(warning)
            warning_text = warning.text()
            self.assertIn("فهرس metadata لمرشح فقط", warning_text)
            self.assertIn("ليس تقريراً مكتملاً", warning_text)
            self.assertIn("لا يضمن إزالة الأسرار", warning_text)
            self.assertIn("المعرفات والبصمات حساسة", warning_text)
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_markdown_is_shown_exactly_and_editor_is_read_only(self) -> None:
        markdown = "# Candidate\n\n| ID | SHA-256 |\n|---|---|\n| `ev-1` | `abc` |\n"
        dialog = ReportManifestDialog(markdown)
        try:
            editor = dialog.findChild(QPlainTextEdit, "manifestText")
            self.assertIsNotNone(editor)
            self.assertEqual(editor.toPlainText(), markdown)
            self.assertTrue(editor.isReadOnly())
            self.assertEqual(editor.toPlainText(), markdown)
            self.assertEqual(
                editor.textInteractionFlags()
                & Qt.TextInteractionFlag.TextEditable,
                Qt.TextInteractionFlag(0),
            )
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_from_report_uses_report_export_and_does_not_modify_text(self) -> None:
        report = object()
        markdown = "# generated\n\nmetadata only"
        with patch(
            "nubl.ui.report_manifest_dialog.export_markdown",
            return_value=markdown,
        ) as export:
            dialog = ReportManifestDialog.from_report(report)
        try:
            export.assert_called_once_with(report)
            self.assertEqual(dialog.text_edit.toPlainText(), markdown)
            self.assertTrue(dialog.text_edit.isReadOnly())
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_close_button_closes_dialog_without_other_actions(self) -> None:
        dialog = ReportManifestDialog("# candidate")
        try:
            dialog.show()
            self.app.processEvents()
            self.assertTrue(dialog.isVisible())
            buttons = dialog.findChild(QDialogButtonBox, "closeButtons")
            self.assertIsNotNone(buttons)
            close_button = buttons.button(QDialogButtonBox.StandardButton.Close)
            self.assertIsNotNone(close_button)
            close_button.click()
            self.app.processEvents()
            self.assertFalse(dialog.isVisible())
            self.assertEqual(dialog.result(), int(dialog.DialogCode.Rejected))
        finally:
            dialog.close()
            dialog.deleteLater()


if __name__ == "__main__":
    unittest.main()
