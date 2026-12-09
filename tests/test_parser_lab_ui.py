from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtWidgets import QApplication, QLabel, QPushButton
    from nubl.ui.main_window import MainWindow
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is required for this GUI test")
class ParserLabUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_parser_lab_tab_is_arabic_and_explains_safety_and_save_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                tabs = window.centralWidget()
                self.assertEqual(tabs.count(), 7)
                self.assertEqual(tabs.tabText(6), "مختبر اختلاف المحللات")
                page = tabs.widget(6)
                notice = page.findChild(QLabel, "parserLabSafetyNotice")
                self.assertIsNotNone(notice)
                text = notice.text()
                self.assertIn("بلا شبكة", text)
                self.assertIn("لا تُفحص أهداف حية", text)
                self.assertIn("ليس إثبات ثغرة", text)
                self.assertIn("لا تُحفظ المواد الأصلية", text)
                self.assertIsNone(page.findChild(QPushButton, "parserLabSaveButton"))
            finally:
                window.close()

    def test_run_button_renders_each_parser_outcome_and_difference_deterministically(self):
        with tempfile.TemporaryDirectory() as tmp:
            window = MainWindow(Path(tmp) / "data")
            try:
                window.parser_lab_run_button.click()
                self.assertEqual(window.parser_lab_table.rowCount(), 5)
                self.assertIn("مقبول:", window.parser_lab_table.item(0, 2).text())
                self.assertIn("مقبول:", window.parser_lab_table.item(0, 3).text())
                self.assertIn("مختلف", window.parser_lab_table.item(1, 0).text())
                self.assertIn("مرفوض:", window.parser_lab_table.item(1, 2).text())
                self.assertIn("مقبول:", window.parser_lab_table.item(1, 3).text())
                self.assertIn("ليس إثبات ثغرة", window.parser_lab_table.item(1, 4).text())
                self.assertIn("5 حالات", window.parser_lab_summary.text())
                self.assertIn("3 حالة اختلاف", window.parser_lab_summary.text())
            finally:
                window.close()


if __name__ == "__main__":
    unittest.main()
