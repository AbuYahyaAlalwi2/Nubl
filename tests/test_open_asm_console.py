import unittest

from PySide6.QtCore import QUrl
from PySide6.QtWidgets import QApplication

from open_asm_console import _LocalOnlyWebEnginePage


class IntegrationHubNavigationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.application = QApplication.instance() or QApplication([])

    def test_page_allows_only_the_local_web_origin(self):
        class PageStub:
            allowed_origin = ("http", "127.0.0.1", 3000)

        for value, expected in (
            ("http://127.0.0.1:3000/targets", True),
            ("http://127.0.0.1:3000/integrations", True),
            ("http://localhost:3000/integrations", False),
            ("https://127.0.0.1:3000/integrations", False),
            ("http://127.0.0.1:3001/integrations", False),
        ):
            with self.subTest(url=value):
                self.assertEqual(
                    _LocalOnlyWebEnginePage._is_local_origin(
                        PageStub(), QUrl(value)
                    ),
                    expected,
                )


if __name__ == "__main__":
    unittest.main()
