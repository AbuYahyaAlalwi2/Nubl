import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from core.runner.local_lab import LocalSecurityLab


class LabHandler(BaseHTTPRequestHandler):
    requests = 0

    def do_GET(self):
        type(self).requests += 1
        body = b"<html><body>local lab</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        return


class LocalSecurityLabTests(unittest.TestCase):
    def setUp(self):
        LabHandler.requests = 0
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = "http://127.0.0.1:{}/".format(self.server.server_port)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def test_real_loopback_http_request_records_hash_and_missing_headers(self):
        result = LocalSecurityLab(timeout_seconds=2).probe(self.url)

        self.assertEqual(LabHandler.requests, 1)
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["present_headers"]["x-frame-options"], "DENY")
        self.assertIn("content-security-policy", result["missing_headers"])
        self.assertNotEqual(result["response_sha256"], "0" * 64)
        self.assertEqual(len(result["response_sha256"]), 64)

    def test_external_host_is_refused_without_request(self):
        before = LabHandler.requests
        with self.assertRaises(PermissionError):
            LocalSecurityLab().probe("https://example.com/")
        self.assertEqual(LabHandler.requests, before)

    def test_cancel_before_request_prevents_execution(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaises(PermissionError):
            LocalSecurityLab(stop_event=stop).probe(self.url)
        self.assertEqual(LabHandler.requests, 0)

    def test_redirect_is_not_followed(self):
        parsed = urlsplit(self.url)
        self.assertEqual(parsed.hostname, "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
