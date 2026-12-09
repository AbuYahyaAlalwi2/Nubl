from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import (
        QApplication, QCheckBox, QDialog, QMessageBox, QPlainTextEdit, QPushButton,
    )
    from nubl.ui.main_window import MainWindow
    from nubl.core.finding_promotion import PromotionError
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is required for this GUI test")
class ArabicGuiFeatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    @classmethod
    def _wait_import(cls, window):
        deadline = time.monotonic() + 3
        while window._evidence_import_thread is not None and time.monotonic() < deadline:
            cls.app.processEvents()
            time.sleep(0.01)
        cls.app.processEvents()
        assert window._evidence_import_thread is None

    @staticmethod
    def _candidate(window):
        program_id = window.db.add_program("GUI promotion fixture")
        window.evidence_store.save(
            b"observation\nNUBL-FINDING: candidate marker\n",
            kind="local_note", tool_name="test", tool_version="1", program_id=program_id,
        )
        item = window.db.list_evidence()[0]
        return window.derivation_engine.derive([item["id"]])

    def test_promotion_form_cancel_does_not_call_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                result = self._candidate(window)
                with patch.object(window.finding_promotion_service, "promote") as promote:
                    QTimer.singleShot(0, lambda: QApplication.activeModalWidget().reject())
                    window._present_derivation_result(result)
                promote.assert_not_called()
            finally:
                window.close()

    def test_import_evidence_requires_program_and_persists_selected_program(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence_file = root / "observation.txt"
            evidence_file.write_bytes(b"local observation")
            window = MainWindow(root / "data")
            try:
                first = window.db.add_program("First program")
                second = window.db.add_program("Second program")
                with patch(
                    "nubl.ui.main_window.QInputDialog.getItem",
                    return_value=(f"Second program (#{second})", True),
                ), patch(
                    "nubl.ui.main_window.QFileDialog.getOpenFileName",
                    return_value=(str(evidence_file), ""),
                ), patch(
                    "nubl.ui.main_window.QInputDialog.getText",
                    return_value=("  local_note  ", True),
                ), patch("nubl.ui.main_window.QMessageBox.information"):
                    window._import_evidence()
                    self._wait_import(window)
                saved = window.db.list_evidence()
                self.assertEqual(len(saved), 1)
                self.assertEqual(saved[0]["program_id"], second)
                self.assertNotEqual(saved[0]["program_id"], first)
                self.assertEqual(saved[0]["kind"], "local_note")
            finally:
                window.close()

    def test_gui_import_derive_and_promote_keeps_second_program_and_candidate_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence_file = root / "finding-marker.txt"
            evidence_file.write_bytes(b"observation\nNUBL-FINDING: second program marker\n")
            window = MainWindow(root / "data")
            try:
                first = window.db.add_program("First GUI program")
                second = window.db.add_program("Second GUI program")
                with patch(
                    "nubl.ui.main_window.QInputDialog.getItem",
                    return_value=(f"Second GUI program (#{second})", True),
                ), patch(
                    "nubl.ui.main_window.QFileDialog.getOpenFileName",
                    return_value=(str(evidence_file), ""),
                ), patch(
                    "nubl.ui.main_window.QInputDialog.getText",
                    return_value=("local_note", True),
                ), patch("nubl.ui.main_window.QMessageBox.information"):
                    window._import_evidence()
                    self._wait_import(window)

                imported = window.db.list_evidence()
                self.assertEqual(len(imported), 1)
                self.assertEqual(imported[0]["program_id"], second)
                self.assertNotEqual(imported[0]["program_id"], first)

                window._refresh_evidence()
                window.evidence_table.selectRow(0)
                window.evidence_table.setCurrentCell(0, 0)

                def submit_promotion():
                    dialog = QApplication.activeModalWidget()
                    dialog.findChild(QCheckBox, "promotionReviewCheckbox").setChecked(True)
                    dialog.findChild(QLineEdit, "promotionReviewerId").setText("alice")
                    dialog.findChild(QPushButton, "promoteCandidateButton").click()

                from PySide6.QtWidgets import QLineEdit
                with patch("nubl.ui.main_window.QMessageBox.information"):
                    QTimer.singleShot(0, submit_promotion)
                    window._derive_selected_evidence()

                promotion = window.db._conn.execute(
                    "SELECT program_id FROM finding_promotions"
                ).fetchone()
                finding = window.db._conn.execute(
                    "SELECT status FROM findings"
                ).fetchone()
                self.assertIsNotNone(promotion)
                self.assertIsNotNone(finding)
                self.assertEqual(promotion["program_id"], second)
                self.assertEqual(finding["status"], "candidate")
            finally:
                window.close()

    def test_import_evidence_cancelled_program_selection_does_not_open_or_save_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence_file = root / "observation.txt"
            evidence_file.write_bytes(b"must not be imported")
            window = MainWindow(root / "data")
            try:
                window.db.add_program("Import target")
                with patch(
                    "nubl.ui.main_window.QInputDialog.getItem",
                    return_value=("", False),
                ), patch(
                    "nubl.ui.main_window.QFileDialog.getOpenFileName",
                ) as file_dialog:
                    window._import_evidence()
                file_dialog.assert_not_called()
                self.assertEqual(window.db.list_evidence(), [])
            finally:
                window.close()

    def test_promotion_form_requires_explicit_checkbox_and_rejects(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                result = self._candidate(window)
                with patch.object(window.finding_promotion_service, "promote") as promote, \
                     patch("nubl.ui.main_window.QMessageBox.warning") as warning:
                    def reject_form():
                        dialog = QApplication.activeModalWidget()
                        dialog.findChild(QPushButton, "promoteCandidateButton").click()
                        dialog.reject()
                    QTimer.singleShot(0, reject_form)
                    window._present_derivation_result(result)
                promote.assert_not_called()
                warning.assert_called_once()
            finally:
                window.close()

    def test_promotion_form_success_calls_service_and_keeps_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                result = self._candidate(window)
                with patch.object(window.finding_promotion_service, "promote", wraps=window.finding_promotion_service.promote) as promote, \
                     patch("nubl.ui.main_window.QMessageBox.information"):
                    def submit_form():
                        dialog = QApplication.activeModalWidget()
                        dialog.findChild(QCheckBox, "promotionReviewCheckbox").setChecked(True)
                        dialog.findChild(QLineEdit, "promotionReviewerId").setText("alice")
                        dialog.findChild(QPlainTextEdit, "promotionSelectionNote").setPlainText("reviewed evidence")
                        dialog.findChild(QPushButton, "promoteCandidateButton").click()
                    from PySide6.QtWidgets import QLineEdit
                    QTimer.singleShot(0, submit_form)
                    window._present_derivation_result(result)
                promote.assert_called_once_with(
                    result.id, selected=True, reviewer_id="alice", selection_note="reviewed evidence"
                )
                row = window.db._conn.execute("SELECT status FROM findings").fetchone()
                self.assertEqual(tuple(row), ("candidate",))
            finally:
                window.close()

    def test_promotion_form_surfaces_service_error_without_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                result = self._candidate(window)
                with patch.object(window.finding_promotion_service, "promote", side_effect=PromotionError("رفض الاختبار")) as promote, \
                     patch("nubl.ui.main_window.QMessageBox.warning") as warning:
                    def submit_then_close():
                        dialog = QApplication.activeModalWidget()
                        dialog.findChild(QCheckBox, "promotionReviewCheckbox").setChecked(True)
                        dialog.findChild(QLineEdit, "promotionReviewerId").setText("alice")
                        dialog.findChild(QPushButton, "promoteCandidateButton").click()
                        dialog.reject()
                    from PySide6.QtWidgets import QLineEdit
                    QTimer.singleShot(0, submit_then_close)
                    window._present_derivation_result(result)
                promote.assert_called_once()
                warning.assert_called_once()
                self.assertEqual(window.db._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)
            finally:
                window.close()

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
