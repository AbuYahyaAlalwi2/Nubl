from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication, QPushButton
    from nubl.core.finding_promotion import PromotionError
    from nubl.ui.main_window import MainWindow
    from nubl.ui.report_manifest_dialog import ReportManifestDialog
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is required for this GUI integration test")
class ReportManifestIntegrationTests(unittest.TestCase):
    """Integration coverage for the real MainWindow manifest action."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    @staticmethod
    def _candidate_and_finding(window: MainWindow, program_id: int) -> tuple[str, str, str]:
        evidence = window.evidence_store.save(
            b"local observation\nNUBL-FINDING: candidate marker\n",
            kind="local_note",
            tool_name="integration-test",
            tool_version="1",
            program_id=program_id,
        )
        result = window.derivation_engine.derive([evidence["id"]])
        promoted = window.finding_promotion_service.promote(
            result.id,
            selected=True,
            reviewer_id="integration-reviewer",
            selection_note="selected for manifest preview test",
        )
        return promoted.finding_id, evidence["id"], evidence["sha256"]

    @staticmethod
    def _select_finding(window: MainWindow, program_id: int, finding_id: str) -> None:
        window._refresh_programs(select_id=program_id)
        window._refresh_feedback_outcomes(notify=False)
        finding_row = next(
            row
            for row in range(window.feedback_table.rowCount())
            if window.feedback_table.item(row, 0).text() == finding_id
        )
        window.feedback_table.selectRow(finding_row)
        window.feedback_table.setCurrentCell(finding_row, 0)

    @staticmethod
    def _preview_button(window: MainWindow):
        return next(
            button
            for button in window.findChildren(QPushButton)
            if button.text() == "معاينة فهرس metadata للمرشح"
        )

    def test_real_button_reaches_read_only_manifest_with_ids_and_hashes_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            captured: dict[str, object] = {}
            try:
                program_id = window.db.add_program("Manifest integration program")
                finding_id, evidence_id, evidence_sha256 = self._candidate_and_finding(window, program_id)
                self._select_finding(window, program_id, finding_id)

                original_from_report = ReportManifestDialog.from_report

                def capture(report, parent=None):
                    dialog = original_from_report(report, parent)
                    captured["dialog"] = dialog
                    return dialog

                with patch("nubl.ui.main_window.ReportManifestDialog.from_report", side_effect=capture), \
                     patch.object(ReportManifestDialog, "exec", return_value=0), \
                     patch.object(ReportManifestDialog, "deleteLater"):
                    self._preview_button(window).click()

                dialog = captured["dialog"]
                markdown = dialog.text_edit.toPlainText()
                self.assertIn(f"`{evidence_id}`", markdown)
                self.assertIn(evidence_sha256, markdown)
                self.assertIn("Candidate metadata only", markdown)
                self.assertIn("not a complete report", markdown)
                self.assertIn("Identifiers and hashes may themselves be sensitive", markdown)
                self.assertTrue(dialog.text_edit.isReadOnly())
                self.assertTrue(dialog.isModal())
                self.assertEqual(dialog.text_edit.textInteractionFlags(), Qt.TextInteractionFlag.NoTextInteraction)
                self.assertNotIn("candidate marker", markdown)
                self.assertNotIn("local observation", markdown)
                self.assertNotIn("integration-reviewer", markdown)
                self.assertNotIn("file_path", markdown)
                self.assertNotIn("source_url", markdown)
            finally:
                window.close()

    def test_selected_program_mismatch_is_rejected_before_manifest_creation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                first_program = window.db.add_program("First manifest program")
                second_program = window.db.add_program("Second manifest program")
                finding_id, _, _ = self._candidate_and_finding(window, first_program)
                self._select_finding(window, second_program, finding_id)
                with patch("nubl.ui.main_window.QMessageBox.warning") as warning, \
                     patch("nubl.ui.main_window.ReportManifestDialog.from_report") as factory:
                    self._preview_button(window).click()
                warning.assert_called_once()
                factory.assert_not_called()
            finally:
                window.close()

    def test_missing_selection_is_reported_without_service_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                window.db.add_program("Selection program")
                with patch("nubl.ui.main_window.QMessageBox.information") as info, \
                     patch.object(window.finding_promotion_service, "get_provenance") as provenance:
                    self._preview_button(window).click()
                info.assert_called_once()
                provenance.assert_not_called()
            finally:
                window.close()

    def test_service_error_is_handled_without_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                program_id = window.db.add_program("Service error program")
                finding_id, _, _ = self._candidate_and_finding(window, program_id)
                self._select_finding(window, program_id, finding_id)
                with patch.object(
                    window.finding_promotion_service,
                    "get_provenance",
                    side_effect=PromotionError("provenance unavailable"),
                ), patch("nubl.ui.main_window.QMessageBox.warning") as warning, \
                     patch("nubl.ui.main_window.ReportManifestDialog.from_report") as factory:
                    self._preview_button(window).click()
                warning.assert_called_once()
                factory.assert_not_called()
            finally:
                window.close()

    def test_program_selection_database_error_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                with patch.object(
                    window,
                    "_selected_program",
                    side_effect=sqlite3.DatabaseError("database is malformed"),
                ), patch("nubl.ui.main_window.QMessageBox.warning") as warning, \
                     patch("nubl.ui.main_window.ReportManifestDialog.from_report") as factory:
                    self._preview_button(window).click()
                warning.assert_called_once()
                self.assertIn("database is malformed", warning.call_args.args[2])
                factory.assert_not_called()
            finally:
                window.close()

    def test_malformed_program_table_id_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                program_id = window.db.add_program("Malformed table ID program")
                finding_id, _, _ = self._candidate_and_finding(window, program_id)
                self._select_finding(window, program_id, finding_id)
                window.program_table.item(window.program_table.currentRow(), 0).setText("not-an-id")
                with patch("nubl.ui.main_window.QMessageBox.warning") as warning, \
                     patch("nubl.ui.main_window.ReportManifestDialog.from_report") as factory:
                    self._preview_button(window).click()
                warning.assert_called_once()
                self.assertIn("invalid literal", warning.call_args.args[2])
                factory.assert_not_called()
            finally:
                window.close()


if __name__ == "__main__":
    unittest.main()
