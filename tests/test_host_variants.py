from __future__ import annotations

import unittest

from nubl.core.scope import ScopeDenied, normalize_host


class HostVariantTests(unittest.TestCase):
    def test_noncanonical_ipv4_spellings_are_rejected(self):
        for target in ("127.1", "0x7f.1", "0177.0.0.1", "2130706433"):
            with self.subTest(target=target), self.assertRaises(ScopeDenied):
                normalize_host(target)


if __name__ == "__main__":
    unittest.main()
