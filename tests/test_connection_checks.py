import json
import unittest
import urllib.error
from unittest.mock import patch

import main


class Response:
    status = 200

    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit):
        return json.dumps(self.payload).encode("utf-8")


class ConnectionRequestTests(unittest.TestCase):
    @patch("main.urllib.request.build_opener")
    def test_provider_checks_use_read_only_requests(self, build_opener):
        opener = build_opener.return_value
        expected_auth_headers = {
            "Claude": ("X-api-key", "test-key"),
            "DeepSeek": ("Authorization", "Bearer test-key"),
            "Gemini": ("X-goog-api-key", "test-key"),
            "OpenAI": ("Authorization", "Bearer test-key"),
        }

        for provider in main.PROVIDERS:
            with self.subTest(provider=provider):
                if provider == "Gemini":
                    payload = {"models": [{"name": "models/test-model"}]}
                elif provider == "Ollama":
                    payload = {"models": [{"name": "test-model"}]}
                else:
                    payload = {"data": [{"id": "test-model"}]}
                opener.open.return_value = Response(payload)
                models = main.connection_request(provider, "test-key")
                request = opener.open.call_args.args[0]
                self.assertEqual(request.get_method(), "GET")
                self.assertIsNone(request.data)
                self.assertNotIn("test-key", request.full_url)
                self.assertEqual(models, ["test-model"])
                if provider in expected_auth_headers:
                    header_name, header_value = expected_auth_headers[provider]
                    self.assertEqual(
                        request.get_header(header_name), header_value
                    )

    @patch("main.urllib.request.build_opener")
    def test_network_errors_are_reported(self, build_opener):
        build_opener.return_value.open.side_effect = urllib.error.URLError("offline")
        with self.assertRaisesRegex(RuntimeError, "تعذر الاتصال"):
            main.connection_request("OpenAI", "test-key")


if __name__ == "__main__":
    unittest.main()
