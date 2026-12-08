from __future__ import annotations

import json
import threading
import time
import unittest
from unittest.mock import Mock

from nubl.core.passive import CRT_SH_ENDPOINT, PassiveResearchError, PassiveResearcher


class FakeResponse:
    def __init__(self, payload=b"[]", *, status_code=200, redirect=False, chunks=None):
        self.status_code = status_code
        self.is_redirect = redirect
        self.is_permanent_redirect = False
        self.content = payload
        self._chunks = chunks

    def iter_content(self, chunk_size=8192):
        return iter(self._chunks if self._chunks is not None else [self.content])


class Store:
    def __init__(self):
        self.items = []

    def save(self, content, **kwargs):
        item = {"content": content, **kwargs}
        self.items.append(item)
        return item


class PassiveTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.session = Mock()
        self.researcher = PassiveResearcher(self.store, session=self.session, max_response_bytes=512, max_results=3)

    def response_for(self, records):
        self.session.get.return_value = FakeResponse(json.dumps(records).encode())

    def test_explicit_request_uses_only_fixed_endpoint_and_redacts(self):
        self.response_for([{"name_value": "*.Example.test\napi.example.test" , "issuer_name": "PRIVATE"}])
        item = self.researcher.search("Example.test")
        self.session.get.assert_called_once()
        args, kwargs = self.session.get.call_args
        self.assertEqual(args[0], CRT_SH_ENDPOINT)
        self.assertEqual(kwargs["allow_redirects"], False)
        self.assertEqual(kwargs["timeout"], (3.05, 8.0))
        self.assertTrue(kwargs["stream"])
        self.assertEqual(kwargs["params"]["q"], "%.example.test")
        saved = json.loads(item["content"])
        self.assertEqual(saved["candidate_names"], ["api.example.test", "example.test"])
        self.assertNotIn("PRIVATE", item["content"].decode())
        self.assertEqual(item["sensitivity"], "redacted")
        self.assertEqual(item["source_url"], CRT_SH_ENDPOINT)

    def test_invalid_or_ip_targets_are_rejected_without_http(self):
        for target in ("127.0.0.1", "https://user:secret@example.test", "bad host"):
            with self.subTest(target=target):
                with self.assertRaises(PassiveResearchError):
                    self.researcher.search(target)
        self.session.get.assert_not_called()

    def test_redirects_and_network_errors_fail_closed(self):
        self.session.get.return_value = FakeResponse(redirect=True)
        with self.assertRaises(PassiveResearchError):
            self.researcher.search("example.test")
        self.session.get.side_effect = OSError("network")
        with self.assertRaises(PassiveResearchError):
            self.researcher.search("example.test")
        self.assertEqual(len(self.store.items), 0)

    def test_http_status_malformed_json_and_response_limit(self):
        self.session.get.return_value = FakeResponse(b"error", status_code=503)
        with self.assertRaises(PassiveResearchError):
            self.researcher.search("example.test")
        self.session.get.return_value = FakeResponse(b"not-json")
        with self.assertRaises(PassiveResearchError):
            self.researcher.search("example.test")
        self.session.get.return_value = FakeResponse(chunks=[b"x" * 513])
        with self.assertRaises(PassiveResearchError):
            self.researcher.search("example.test")
        self.assertEqual(len(self.store.items), 0)

    def test_result_limit_and_review_classification(self):
        self.response_for([{"name_value": "a.example.test\nb.example.test\nc.example.test\nd.example.test"}])
        item = self.researcher.search("example.test")
        saved = json.loads(item["content"])
        self.assertEqual(len(saved["candidate_names"]), 3)
        self.assertTrue(saved["review_required"])
        self.assertEqual(item["metadata"], {"review_required": True, "source": "crt.sh"})

    def test_cooperative_cancellation_before_request(self):
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(PassiveResearchError):
            self.researcher.search("example.test", cancel=cancel)
        self.session.get.assert_not_called()

    def test_concurrency_is_bounded_and_cancellation_is_cooperative(self):
        active = 0
        peak = 0
        lock = threading.Lock()
        cancel = threading.Event()

        def get(*args, **kwargs):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.02)
            with lock:
                active -= 1
            return FakeResponse(b'[{"name_value":"a.example.test"}]')

        self.session.get.side_effect = get
        results = self.researcher.search_many([f"{x}.example.test" for x in ("one", "two", "three", "four")], max_concurrency=2)
        self.assertEqual(len(results), 4)
        self.assertLessEqual(peak, 2)
        self.assertEqual(len(self.store.items), 4)

        cancel.set()
        with self.assertRaises(PassiveResearchError):
            self.researcher.search_many(["one.example.test", "two.example.test"], cancel=cancel)

    def test_no_raw_certificate_fields_are_saved(self):
        self.response_for([{"name_value": "a.example.test", "serial_number": "SECRET-SERIAL", "email": "x@y.test"}])
        item = self.researcher.search("example.test")
        raw = item["content"].decode()
        self.assertNotIn("SECRET-SERIAL", raw)
        self.assertNotIn("x@y.test", raw)
        self.assertNotIn("name_value", raw)


if __name__ == "__main__":
    unittest.main()
