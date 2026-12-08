from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QCheckBox, QDialog, QMessageBox
    from nubl.ui.main_window import MainWindow
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is required for this GUI test")
class ArabicGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_policy_review_and_scope_tables(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp))
            try:
                program = window.db.add_program("واجهة اختبار", "https://example.test/policy")
                window._refresh_programs(select_id=program)
                self.assertEqual(window.program_table.currentRow(), 0)
                snapshot = window.db.add_policy_snapshot(program, "https://example.test/policy", "api.example.test")
                window.db.add_asset(program, "api.example.test", "needs_review", "يراجع يدوياً")
                window._refresh_assets()
                self.assertEqual(window.asset_table.rowCount(), 1)
                self.assertEqual(window.policy_table.rowCount(), 1)
                window.policy_table.setCurrentCell(0, 0)
                def review_and_close():
                    dialog = QApplication.activeModalWidget()
                    if isinstance(dialog, QDialog):
                        dialog.findChild(QCheckBox).setChecked(True)
                        dialog.close()
                QTimer.singleShot(20, review_and_close)
                window._open_policy()
                self.assertEqual(window.db.get_policy_snapshot(snapshot["id"])["reviewed"], 1)
            finally:
                window.close()

    def test_import_from_local_utf8_text_produces_needs_review_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy_file = root / "policy.txt"
            policy_file.write_text("Out of scope: legacy.example.test\n", encoding="utf-8")
            window = MainWindow(root / "data")
            try:
                program = window.db.add_program("Example", "https://example.test/policy")
                window._refresh_programs(select_id=program)
                with patch("nubl.ui.main_window.QFileDialog.getOpenFileName", return_value=(str(policy_file), "")), \
                     patch("nubl.ui.main_window.QInputDialog.getItem", return_value=(f"Example (#{program})", True)), \
                     patch("nubl.ui.main_window.QInputDialog.getText", return_value=("https://example.test/policy", True)), \
                     patch("nubl.ui.main_window.QMessageBox.question", return_value=QMessageBox.StandardButton.Yes):
                    window._import_policy()
                self.assertEqual(len(window.db.list_policies(program)), 1)
                self.assertEqual(window.db.list_assets(program)[0]["scope_status"], "needs_review")
            finally:
                window.close()


if __name__ == "__main__":
    unittest.main()
