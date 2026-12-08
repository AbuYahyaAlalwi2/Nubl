from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtWidgets import QApplication, QDialog, QMessageBox
    from nubl.ui.main_window import MainWindow
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is required for this GUI test")
class ArabicGuiFeatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_selected_evidence_derives_candidate_without_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            window = MainWindow(root / "data")
            try:
                item = window.evidence_store.save(
                    b"observation\nNUBL-FINDING: candidate marker\n",
                    kind="local_note", tool_name="test", tool_version="1",
                )
                window._refresh_evidence()
                window.evidence_table.selectRow(0)
                window.evidence_table.setCurrentCell(0, 0)
                with patch.object(window, "_present_derivation_result") as present:
                    window._derive_selected_evidence()
                results = window.derivation_engine.list_results()
                self.assertEqual(len(results), 1)
                self.assertEqual(results[0].status, "candidate")
                self.assertFalse(results[0].confirmed)
                self.assertEqual(results[0].evidence_ids, (item["id"],))
                present.assert_called_once()
            finally:
                window.close()

    def test_derivation_requires_a_selected_saved_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                with patch("nubl.ui.main_window.QMessageBox.information") as information:
                    window._derive_selected_evidence()
                information.assert_called_once()
                self.assertIn("حدد دليلاً", information.call_args.args[2])
                self.assertEqual(window.derivation_engine.list_results(), [])
            finally:
                window.close()

    def test_sqlite_backup_uses_save_dialog_and_warns_about_evidence_and_encryption(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            window = MainWindow(root / "data")
            try:
                archive = root / "backup.zip"
                with patch(
                    "nubl.ui.main_window.QFileDialog.getSaveFileName",
                    return_value=(str(archive), "ZIP files (*.zip)"),
                ), patch(
                    "nubl.ui.main_window.QMessageBox.warning",
                    return_value=QMessageBox.StandardButton.Yes,
                ) as warning, patch(
                    "nubl.ui.main_window.QMessageBox.information",
                ) as information:
                    window._save_sqlite_backup()
                self.assertTrue(archive.is_file())
                warning.assert_called_once()
                warning_text = warning.call_args.args[2]
                self.assertIn("ملفات الأدلة خارج قاعدة البيانات غير مشمولة", warning_text)
                self.assertIn("غير مشفرة", warning_text)
                information.assert_called_once()
                self.assertIn("غير مشفرة", information.call_args.args[2])
                self.assertIn("ملفات الأدلة غير مشمولة", information.call_args.args[2])
            finally:
                window.close()

    def test_sqlite_backup_cancelled_at_warning_does_not_create_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            window = MainWindow(root / "data")
            try:
                archive = root / "cancelled.zip"
                with patch(
                    "nubl.ui.main_window.QFileDialog.getSaveFileName",
                    return_value=(str(archive), "ZIP files (*.zip)"),
                ), patch(
                    "nubl.ui.main_window.QMessageBox.warning",
                    return_value=QMessageBox.StandardButton.No,
                ):
                    window._save_sqlite_backup()
                self.assertFalse(archive.exists())
            finally:
                window.close()


if __name__ == "__main__":
    unittest.main()
