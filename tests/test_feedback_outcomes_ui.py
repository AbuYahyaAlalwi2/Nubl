from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtWidgets import QApplication, QLabel, QMessageBox
    from nubl.core.feedback_outcomes import FeedbackOutcomeError, SCHEMA
    from nubl.ui.main_window import MainWindow
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is required for this GUI test")
class FeedbackOutcomesGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    @staticmethod
    def _insert_finding(
        window: MainWindow, finding_id: str = "finding-ui-1", confidence: object = 0.5
    ) -> str:
        window.db._conn.execute(
            "INSERT INTO findings "
            "(id,title,status,confidence,rule_id,rule_version,evidence_ids_json,created_at,detail) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (finding_id, "واجهة: تقرير تجريبي", "candidate", confidence, "rule", "1", "[]",
             "2026-01-01T00:00:00Z", "تفاصيل محلية"),
        )
        window.db._conn.commit()
        return finding_id

    def test_existing_findings_are_displayed_and_saved_feedback_is_reflected(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                finding_id = self._insert_finding(window)
                window._refresh_feedback_outcomes()
                self.assertEqual(window.feedback_table.rowCount(), 1)
                self.assertEqual(window.feedback_table.item(0, 0).text(), finding_id)

                window.feedback_table.selectRow(0)
                window.feedback_table.setCurrentCell(0, 0)
                index = window.feedback_outcome_combo.findData("accepted")
                window.feedback_outcome_combo.setCurrentIndex(index)
                window.feedback_note_edit.setPlainText("راجعه الباحث محلياً")
                with patch.object(QMessageBox, "information") as information:
                    window._save_feedback_outcome()
                self.assertEqual(window.feedback_store.count(), 1)
                self.assertEqual(
                    window.feedback_store.list_for_finding(finding_id)[0]["outcome"], "accepted"
                )
                self.assertIn("راجعه الباحث", window.feedback_table.item(0, 6).text())
                information.assert_called_once()
            finally:
                window.close()

    def test_save_without_selection_is_handled_without_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                self._insert_finding(window)
                with patch.object(QMessageBox, "information") as information:
                    window._save_feedback_outcome()
                information.assert_called_once()
                self.assertIn("حدد تقريراً", information.call_args.args[2])
                self.assertEqual(window.feedback_store.count(), 0)
            finally:
                window.close()

    def test_store_validation_error_is_presented_and_does_not_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                self._insert_finding(window)
                window._refresh_feedback_outcomes()
                window.feedback_table.selectRow(0)
                window.feedback_table.setCurrentCell(0, 0)
                window.feedback_note_edit.setPlainText("x" * 2001)
                with patch.object(QMessageBox, "warning") as warning:
                    window._save_feedback_outcome()
                warning.assert_called_once()
                self.assertEqual(window.feedback_store.count(), 0)
            finally:
                window.close()

    def test_existing_valid_feedback_schema_from_old_database_is_opened(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            data_dir.mkdir()
            db_path = data_dir / "nubl.sqlite3"
            # Build the normal legacy database first, then add the already-valid
            # feedback schema as an old database would have done.
            from nubl.core.database import Database
            database = Database(db_path)
            database._conn.executescript(SCHEMA)
            database._conn.commit()
            database.close()
            window = MainWindow(data_dir)
            try:
                self.assertIsNotNone(window.feedback_store)
                self.assertTrue(hasattr(window, "feedback_table"))
            finally:
                window.close()

    def test_incomplete_feedback_schema_disables_only_feedback(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch(
                "nubl.ui.main_window.FeedbackOutcomeStore",
                side_effect=FeedbackOutcomeError("مخطط feedback موجود لكنه غير مكتمل"),
            ):
                window = MainWindow(Path(tmp) / "data")
            try:
                self.assertIsNone(window.feedback_store)
                self.assertFalse(hasattr(window, "feedback_table"))
                feedback_page = window.centralWidget().widget(4)
                message = feedback_page.findChild(QLabel)
                self.assertIsNotNone(message)
                self.assertIn("معطّل", message.text())
            finally:
                window.close()

    def test_sqlite_write_error_keeps_note_and_does_not_report_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                finding_id = self._insert_finding(window)
                window._refresh_feedback_outcomes()
                window.feedback_table.selectRow(0)
                window.feedback_table.setCurrentCell(0, 0)
                window.feedback_note_edit.setPlainText("ملاحظة لا تفقد عند القفل")
                with patch.object(
                    window.feedback_store, "record",
                    side_effect=sqlite3.OperationalError("database is locked"),
                ), patch.object(QMessageBox, "warning") as warning, patch.object(QMessageBox, "information") as information:
                    window._save_feedback_outcome()
                self.assertEqual(window.feedback_note_edit.toPlainText(), "ملاحظة لا تفقد عند القفل")
                warning.assert_called_once()
                information.assert_not_called()
                self.assertEqual(window.feedback_store.count(), 0)
            finally:
                window.close()

    def test_sqlite_read_error_is_reported_and_clears_stale_view(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                self._insert_finding(window)
                window._refresh_feedback_outcomes()
                self.assertEqual(window.feedback_table.rowCount(), 1)
                with patch.object(
                    window, "_feedback_findings",
                    side_effect=sqlite3.DatabaseError("disk I/O error"),
                ), patch.object(QMessageBox, "warning") as warning:
                    self.assertFalse(window._refresh_feedback_outcomes())
                self.assertEqual(window.feedback_table.rowCount(), 0)
                warning.assert_called_once()
            finally:
                window.close()

    def test_invalid_confidence_is_displayed_as_safe_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                self._insert_finding(window, confidence="not-a-number")
                self.assertTrue(window._refresh_feedback_outcomes())
                self.assertEqual(window.feedback_table.item(0, 3).text(), "غير صالحة")
            finally:
                window.close()

    def test_successful_commit_with_failed_readback_warns_before_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                finding_id = self._insert_finding(window)
                window._refresh_feedback_outcomes()
                window.feedback_table.selectRow(0)
                window.feedback_table.setCurrentCell(0, 0)
                window.feedback_outcome_combo.setCurrentIndex(
                    window.feedback_outcome_combo.findData("pending")
                )
                window.feedback_note_edit.setPlainText("حفظ مع تعذر القراءة")
                with patch.object(
                    window, "_refresh_feedback_outcomes", return_value=False
                ), patch.object(QMessageBox, "warning") as warning, patch.object(
                    QMessageBox, "information"
                ) as information:
                    window._save_feedback_outcome()
                warning.assert_called_once()
                message = warning.call_args.args[2]
                self.assertIn("قد يكون الحفظ قد تم بالفعل", message)
                self.assertIn("حدّث القائمة قبل محاولة إعادة الحفظ لتجنب التكرار", message)
                information.assert_not_called()
                self.assertEqual(window.feedback_store.count(), 1)
                self.assertEqual(window.feedback_note_edit.toPlainText(), "حفظ مع تعذر القراءة")
                self.assertEqual(
                    window.feedback_store.list_for_finding(finding_id)[0]["outcome"], "pending"
                )
            finally:
                window.close()


if __name__ == "__main__":
    unittest.main()
