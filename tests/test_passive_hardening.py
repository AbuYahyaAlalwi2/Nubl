from __future__ import annotations

import json
import threading
import unittest
from unittest.mock import Mock

from nubl.core.passive import PassiveResearchError, PassiveResearcher


class ClosableResponse:
    status_code = 200
    is_redirect = False
    is_permanent_redirect = False

    def __init__(self, chunks, cancel: threading.Event | None = None):
        self._chunks = iter(chunks)
        self._cancel = cancel
        self.closed = False

    def iter_content(self, chunk_size=8192):
        for chunk in self._chunks:
            yield chunk
            if self._cancel is not None:
                self._cancel.set()
                self._cancel = None

    def close(self):
        self.closed = True


class Store:
    def __init__(self):
        self.saved = []

    def save(self, content, **kwargs):
        item = {"content": content, **kwargs}
        self.saved.append(item)
        return item


class PassiveHardeningTests(unittest.TestCase):
    def test_search_many_consumes_only_101_items_before_rejecting(self):
        consumed = 0

        def targets():
            nonlocal consumed
            while True:
                consumed += 1
                yield f"{consumed}.example.test"

        session = Mock()
        researcher = PassiveResearcher(Store(), session=session)
        with self.assertRaises(ValueError):
            researcher.search_many(targets())

        self.assertEqual(consumed, 101)
        session.get.assert_not_called()

    def test_cancellation_during_read_closes_response_and_does_not_save(self):
        cancel = threading.Event()
        response = ClosableResponse(
            [b"[", b'{"name_value":"a.example.test"}]'], cancel=cancel
        )
        session = Mock()
        session.get.return_value = response
        store = Store()

        with self.assertRaises(PassiveResearchError):
            PassiveResearcher(store, session=session).search(
                "example.test", cancel=cancel
            )

        self.assertTrue(response.closed)
        self.assertEqual(store.saved, [])

    def test_request_is_crt_sh_only_and_does_not_use_active_scanner(self):
        response = ClosableResponse([b"[]"])
        session = Mock()
        session.get.return_value = response
        researcher = PassiveResearcher(Store(), session=session)

        researcher.search("example.test")

        args, kwargs = session.get.call_args
        self.assertEqual(args[0], "https://crt.sh/")
        self.assertEqual(kwargs["params"], {"q": "%.example.test", "output": "json"})
        self.assertTrue(response.closed)
        self.assertNotIn("active", json.dumps(kwargs).lower())


if __name__ == "__main__":
    unittest.main()
