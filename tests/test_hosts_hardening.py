from __future__ import annotations

import unittest

from nubl.core.hosts import normalize_host
from nubl.core.scope_errors import ScopeDenied


class HostHardeningTests(unittest.TestCase):
    def test_urlsplit_errors_are_scope_denied(self):
        for target in (
            "https://[::1",
            "https://example.test:bad",
            "https://example.test：443",
        ):
            with self.subTest(target=target), self.assertRaises(ScopeDenied):
                normalize_host(target)

    def test_bare_host_rejects_path_query_and_fragment(self):
        for target in (
            "example.test/v1",
            "example.test?next=/admin",
            "example.test#fragment",
        ):
            with self.subTest(target=target), self.assertRaises(ScopeDenied):
                normalize_host(target)

    def test_http_url_extracts_host_but_does_not_authorize_path(self):
        self.assertEqual(normalize_host("https://example.test/v1?x=y"), "example.test")
        self.assertEqual(normalize_host("https://example.test"), "example.test")
        self.assertEqual(normalize_host("https://example.test/"), "example.test")
        self.assertEqual(normalize_host("http://example.test/"), "example.test")


if __name__ == "__main__":
    unittest.main()
